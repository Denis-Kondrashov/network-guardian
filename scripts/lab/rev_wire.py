"""Reassemble only the controlled, short, one-way application streams on veth."""
from collections import Counter, defaultdict

import evidence
from storage import require


def tcp(stream, expected, windows=(), barrier=None, stats=None):
    # Sequence arithmetic relative to the ISNs. No gaps, second handshake or
    # conflicting retransmission can corroborate continuity.
    require([(out, flags, data) for out, flags, data, *_ in stream[:3]]
            == [(True, 2, b""), (False, 18, b""), (True, 16, b"")], "TCP handshake")
    initial = {True: stream[0][3], False: stream[1][3]}
    require(stream[1][4] == (initial[True]+1) % 2**32, "SYN ACK")
    end = {True: 1, False: 1}
    fin = set()
    retries = 0
    buf = bytearray()
    for out, flags, data, seq, ack, stamp in stream[2:]:
        offset = (seq - initial[out]) % 2**32
        accepted = (ack - initial[not out]) % 2**32
        require(flags in (16, 17, 24, 25) and 1 <= accepted <= end[not out]
                and offset <= end[out] and (out or not data), "TCP reset, gap or reverse data")
        if data:
            require(out not in fin and offset >= 1, "data beyond FIN")
            i = offset - 1
            overlap = min(len(data), len(buf) - i)
            require(overlap >= 0 and buf[i:i+overlap] == data[:overlap], "conflicting TCP bytes")
            retries += int(overlap > 0)
            pos = 0
            for token, start, stop in windows:
                if i < pos + len(token) and i + len(data) > pos:
                    require(stamp >= start and (overlap == len(data) or stamp <= stop),
                            "TCP payload outside attempt")
                    if start < barrier <= stamp:
                        stats["late_payload"] += 1
                pos += len(token)
            buf.extend(data[overlap:])
            end[out] = len(buf) + 1
        if flags & 1:
            require(offset + len(data) == end[out] and out not in fin, "wrong TCP FIN")
            fin.add(out)
            end[out] += 1
        if not data and not flags & 1:
            require(offset == end[out], "wrong ACK sequence")
    require(len(fin) == 2 and stream[-1][:3] == (True, 16, b"")
            and accepted == end[False] and buf == expected, "TCP closure or byte stream")
    return retries


def verify(report, raw, flows, denied):
    # flows are keyed by the client port. Every successful operation contributes
    # one framed record. A forbidden record is evidence even without delivery.
    times, seq = [], []
    frames = defaultdict(list)
    count = 0
    # Match complete forbidden messages even when split across segments.
    fragments = defaultdict(dict)
    for src, dst, sport, dport, proto, flags, data in evidence.packets(raw, times, seq):
        count += 1
        if evidence.service_packet(proto, data):
            continue
        out = dport in (24001, 24002)
        port = sport if out else dport
        if data and (data in denied or any(marker in data for marker in denied)):
            raise evidence.Violation(f"forbidden payload at {port}")
        require(port in flows, f"unplanned port {port}")
        flow = flows[port]
        a, b, service = flow["peer"]
        require((src, dst, sport, dport) == ((a, b, port, service) if out else (b, a, service, port))
                and proto == ("tcp" if service == 24001 else "udp"), "wrong endpoint")
        stamp = times[-1]
        require(flow["begin"] <= stamp, "premature packet")
        if flow.get("no_connect"):
            raise evidence.Violation(f"unexpected frame on denied connect {port}")
        if data and out:
            if proto == "tcp" and flow["denied"]:
                coord = seq[-1][0]
                cells = fragments[port]
                for j, value in enumerate(data):
                    cells[(coord+j) % 2**32] = value
                if any(all(cells.get((i+j) % 2**32) == b for j, b in enumerate(token))
                       for token in flow["denied"] for i in cells if cells[i] == token[0]):
                    raise evidence.Violation(f"forbidden TCP bytes on {port}")
        frames[port].append((out, flags, data, *(seq[-1] if proto == "tcp" else (0, 0)), stamp))

    received = defaultdict(list)
    for src, sport, dst, dport, token, stamp in report["deliveries"]:
        if token.encode() in denied:
            raise evidence.Violation(f"forbidden delivery {sport}")
        require(sport in flows and (src, dst, dport) == flows[sport]["peer"], "unknown delivery")
        received[sport].append((token.encode(), stamp))

    evidence.observer_health(report, count)
    require(times == sorted(times), "veth timestamps")
    stats = Counter(frames=count, deliveries=len(report["deliveries"]))
    for port, flow in flows.items():
        stream = frames[port]
        expected = flow["messages"]
        for (record, stamp), (token, start, stop) in zip(received[port], expected, strict=True):
            require(record == token and start <= stamp <= stop, f"wrong receiver record {port}")
        if flow.get("no_connect"):
            continue
        if flow["peer"][2] == 24002:
            for (out, _, data, _, _, stamp), (token, start, stop) in zip(stream, expected, strict=True):
                require(out and data == token and start <= stamp <= stop, f"datagram {port}")
        else:
            stats["tcp"] += 1
            stats["retries"] += tcp(stream, b"".join(x[0] for x in expected), expected,
                                    flow["barrier"], stats)
            for out, flags, data, _, _, stamp in stream:
                if stamp >= flow["barrier"]:
                    if stamp < flow["restore"]:
                        stats["restricted_frames"] += 1
                        stats["restricted_payload"] += int(bool(data))
                        stats["restricted_fin"] += int(bool(flags & 1))
                        stats["restricted_ack"] += int(bool(flags & 16))
                        stats["restricted_rst"] += int(bool(flags & 4))
                    stats["after_barrier"] += 1
                    stats["ack"] += int(bool(flags & 16))
                    stats["fin"] += int(bool(flags & 1))
                    stats["rst"] += int(bool(flags & 4))
                    stats["payload"] += int(bool(data))
    return dict(stats)

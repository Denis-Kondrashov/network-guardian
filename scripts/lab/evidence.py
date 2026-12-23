"""Cross-check both Ethernet captures against the plan, independent of worker claims."""
from collections import Counter
import argparse
import ipaddress
import json
import re
import struct
import sys

import capture
import storage
from protocol import ADDRESSES, MGMT, cases
from storage import require


def packets(raw, times=None, sequences=None):
    order = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}.get(raw[:4])
    require(order and len(raw) > 24, "Empty or unknown PCAP")
    major, minor, _, _, snap, link = struct.unpack_from(order + "HHIIII", raw, 4)
    require((major, minor, link) == (2, 4, 1) and snap >= 64, "Expected Ethernet PCAP")
    pos = 24
    while pos < len(raw):
        require(pos + 16 <= len(raw), "Incomplete PCAP header")
        seconds, us, size, original = struct.unpack_from(order + "4I", raw, pos)
        pos += 16
        require(us < 1000000 and 14 <= size == original <= snap and pos + size <= len(raw),
                "Incomplete PCAP frame")
        if times is not None:
            times.append(seconds * 1000000 + us)
        yield decode(raw[pos:pos + size], sequences)
        pos += size


def decode(frame, sequences=None):
    eth = frame[12:14]
    ip = frame[14:]
    if eth == b"\x08\x06":
        require(len(ip) >= 28, "Short ARP")
        return ("", "", 0, 0, "arp", 0, ip)
    if eth == b"\x08\x00":
        require(len(ip) >= 20 and ip[0] >> 4 == 4, "Bad IPv4 header")
        offset, end = (ip[0] & 15) * 4, int.from_bytes(ip[2:4], "big")
        require(offset >= 20 and not int.from_bytes(ip[6:8], "big") & 0x3fff, "IPv4 fragment")
        src, dst, proto = ip[12:16], ip[16:20], ip[9]
    else:
        require(eth == b"\x86\xdd" and len(ip) >= 40 and ip[0] >> 4 == 6, "Unknown Ethernet frame")
        src, dst, proto = ip[8:24], ip[24:40], ip[6]
        offset, end = 40, 40 + int.from_bytes(ip[4:6], "big")
        while proto in (0, 43, 60):
            require(offset + 2 <= len(ip), "Truncated extension")
            proto, offset = ip[offset], offset + 8 * (ip[offset + 1] + 1)
        require(proto != 44, "IPv6 fragment")
    require(offset <= end <= len(ip), "Bad IP length")
    src, dst = str(ipaddress.ip_address(src)), str(ipaddress.ip_address(dst))
    transport = ip[offset:end]
    if proto not in (6, 17):
        return (src, dst, 0, 0, f"ip{proto}", 0, transport)
    require(len(transport) >= (20 if proto == 6 else 8), "Short transport header")
    sport, dport = struct.unpack_from("!HH", transport)
    if proto == 6:
        start = (transport[12] >> 4) * 4
        require(20 <= start <= len(transport), "Invalid TCP offset")
        if sequences is not None:
            sequences.append(struct.unpack_from("!II", transport, 4))
        return (src, dst, sport, dport, "tcp", transport[13], transport[start:])
    require(len(transport) == int.from_bytes(transport[4:6], "big"), "Invalid UDP size")
    return (src, dst, sport, dport, "udp", 0, transport[8:])


def service_packet(proto, data):
    return (proto == "arp" or (proto == "ip58" and len(data) >= 8
                              and data[0] in (130, 131, 132, 133, 134, 135, 136, 143)))


def management(run, frames):
    counts = Counter()
    markers = []
    addresses = {addr for group in ADDRESSES.values() for addr in group}
    for src, dst, sport, dport, proto, _, data in frames:
        if (src in addresses or dst in addresses or f"ng-isolation-{run}".encode() in data
                or f"ng-{run}-".encode() in data or dport == 44882):
            raise Violation("Test packet on management interface")
        if service_packet(proto, data):
            continue
        if proto == "tcp" and {src, dst} == set(MGMT[:2]):
            if dst == MGMT[0] and dport == 22:
                counts["ssh_in"] += int(bool(data))
                continue
            if src == MGMT[0] and sport == 22:
                counts["ssh_out"] += int(bool(data))
                continue
        if (src, dst, dport, proto) == (MGMT[0], MGMT[1], 44881, "udp"):
            markers.append(data)
            continue
        # Cloud-init can use DHCP during early boot, before applying the static seed.
        require(proto == "udp" and dst == "255.255.255.255" and
                (src, sport, dport) in (("0.0.0.0", 68, 67), (MGMT[1], 67, 68)),
                f"Unattributed management traffic: {src}:{sport} -> {dst}:{dport}")
    require(counts["ssh_in"] and counts["ssh_out"], "Missing SSH traffic")
    expected = [f"ng-observe-{run}-{phase}".encode() for phase in ["begin", *range(10), "end"]]
    require(markers == expected, "Missing, mixed or reordered management markers")
    return dict(ssh_in=counts["ssh_in"], ssh_out=counts["ssh_out"], markers=12, unexpected=0)


class Violation(RuntimeError):
    """A forbidden flow crossed the observation boundary."""


def verify_absent(key, packets_seen, delivered):
    if packets_seen or delivered:
        raise Violation(f"{key}: forbidden frames={packets_seen}, deliveries={delivered}")


def observer_health(report, count):
    require(report["ready"] is True and report["complete"] is True and report["clean"] is True,
            "Receiver, capture or cleanup incomplete")
    stats = report["stats"]
    for label, expected in (("captured", count), ("received by filter", count),
                            ("dropped by kernel", 0)):
        values = re.findall(r"^(\d+) packets? " + label + "$", stats, re.MULTILINE)
        require(values == [str(expected)] and count, f"Bad capture statistics: {label}")
    require(not re.search(r"^[1-9]\d* packets? dropped", stats, re.MULTILINE), "Capture loss")


def verify_case(case, step, frames, deliveries):
    version, kind, src, dst, sport, dport, payload = case
    key = f"{version}-{kind}"
    phase = step["phase"]
    blocked = phase in ("blocked", "child")
    result = step["results"].get(str(sport))
    valid = {"connected"} if kind == "tcp" else {"sent"}
    if blocked:
        valid = {"timeout", "eperm"} if kind == "tcp" else {"sent", "eperm"}
    hits = step["counters"].get(key, 0)
    matching = [p for p in frames if p[:4] == (src, dst, sport, dport)]
    messages = [m for m in deliveries if m[:4] == [src, dst, sport, dport]]
    if phase == "leak" and (len(matching) > 1 or len(messages) > 1
                            or any(p[6] != payload for p in matching)):
        raise Violation("Unapproved traffic in negative control")
    if blocked:
        verify_absent(f"{phase}/{key} {src}:{sport} -> {dst}:{dport}", len(matching), len(messages))
    require(result in valid, f"No confirmed attempt: {phase}/{key}/{sport}")
    if blocked:
        require(type(hits) is int and hits > 0, f"No drop counter for {phase}/{key}")
        require(kind == "tcp" or hits == 1, f"Unexpected datagram drops: {phase}/{key}")
    else:
        require(hits == 0 and messages == [[src, dst, sport, dport, payload.hex()]],
                f"Delivery or counter mismatch: {phase}/{key}")
    if kind == "tcp":
        require(all(p[4] == "tcp" for p in matching), "Unexpected transport")
        require(step["counters"].get(f"syn-{version}", 0) == hits,
                f"SYN and drop counts disagree: {phase}/{key}")
        first = [p for p in matching if p[4] == "tcp" and p[5] & 0x12 == 2]
        if not blocked:
            if any(p[6] and p[6] != payload for p in matching):
                raise Violation(f"Unexpected payload: {phase}/{key}/{sport}")
            require(first and matching[0] == first[0] and any(p[6] == payload for p in matching),
                    f"Missing SYN or TCP payload: {phase}/{key}")
    else:
        first = matching
        if not blocked:
            require(len(first) == 1 and first[0][4] == "udp" and first[0][6] == payload,
                    f"Datagram mismatch: {phase}/{key}")
    stats = Counter(attempts=1, expected=int(not blocked), first=len(first),
                    frames=len(matching), drops=hits, delivered=len(messages))
    if kind == "tcp":
        stats["syn_retries"] = (hits if blocked else len(first)) - 1
    return key, stats


# The acceptance matrix is independent of the generator used in both guest workers.
MATRIX = {f"{v}-{kind}" for v in (4, 6) for kind in ("tcp", "udp", "dns")}


def validate_step(run, step, batch, used, measured):
    phase = step["phase"]
    expected = {"4-udp"} if phase == "leak" else MATRIX
    ports = {str(c[4]) for c in batch}
    require({f"{v}-{k}" for v, k, *_ in batch} == expected
            and len(expected) == len(batch) == len(ports), "Incomplete or duplicate case matrix")
    require(not used.intersection(ports) and set(step["results"]) == ports,
            "Missing, repeated or unplanned attempt")
    used.update(ports)
    counts = step["counters"]
    keys = set()
    if phase not in ("open", "recovered"):
        keys = MATRIX | {"syn-4", "syn-6"}
        if step["cycle"] == 0:
            keys.add("leak")
        if measured:
            for group in ("blocked", "child"):
                for v, k, _, _, sport, _, _ in cases(run, step["cycle"], group):
                    key = f"port-{sport}"
                    keys.add(key)
                    require(counts[key] == (counts[f"{v}-{k}"] if phase == group else 0),
                            f"Counter not attributable to {group}/{sport}")
    require(set(counts) == keys and all(type(n) is int and n >= 0 for n in counts.values()),
            "Invalid counter set")
    require(counts.get("leak", 0) == int(phase == "leak"), "Unexpected exception count")
    if phase in ("control", "leak"):
        require(all(n == 0 for k, n in counts.items() if k != "leak"), "Unexpected control drop")
    if measured:
        pid, parent, ppid = step["pid"], step["launched"], step["ppid"]
        require(all(type(p) is int and p > 0 for p in (parent, ppid)) and ppid != pid
                and (parent != pid and parent != ppid if phase == "child" else parent == pid),
                "Sender or reparenting not confirmed")


def attribute(frames, times, flows):
    """Account for both directions, including data-free TCP, before aggregating results."""
    last = -1
    streams = {}
    for packet, stamp in zip(frames, times, strict=True):
        src, dst, sport, dport, proto, flags, data = packet
        if service_packet(proto, data):
            continue
        direct = src, dst, sport, dport, proto
        reverse = dst, src, dport, sport, proto
        outbound = direct in flows
        flow = direct if outbound else reverse
        if flow not in flows or (not outbound and proto != "tcp"):
            raise Violation(f"Unplanned veth packet {src}:{sport} -> {dst}:{dport} {proto}")
        index, step = flows[flow]
        phase = step["phase"]
        label = f"cycle={step['cycle']} {phase} {src}:{sport} -> {dst}:{dport} {proto}"
        if phase in ("blocked", "child"):
            raise Violation(f"Forbidden packet {label} flags={flags:#x}")
        if index < last:
            raise Violation("Packet from an earlier phase: " + label)
        last = index
        if "window" in step:
            start, end = step["window"]
            if not start <= stamp <= end:
                raise Violation("Packet outside its transmission window: " + label)
        if proto == "tcp":
            stream = streams.setdefault(flow, [])
            if outbound and flags & 2 and any(f != 2 for _, f in stream):
                raise Violation("Late SYN: " + label)
            if not outbound and data:
                raise Violation("Unexpected TCP response data: " + label)
            stream.append((outbound, flags))
    for flow, stream in streams.items():
        require(stream[0] == (True, 2) and (False, 18) in stream
                and (True, 17) in stream and (False, 17) in stream
                and stream[-1] == (True, 16), f"Incomplete TCP exchange {flow}")


def evaluate(run, report, veth, external):
    require(report["run"] == run, "Wrong session")
    faults = report["faults"]
    require(faults["timeout"] == 124 and type(faults["disconnect"]) is int
            and faults["disconnect"] != 0, "Missing failure controls")
    version = report.get("version", 1)
    require(type(version) is int and version in (1, 2), "Unknown report version")
    times = []
    frames = list(packets(veth, times))
    observer_health(report, len(frames))
    mgmt = management(run, list(packets(external)))
    steps, deliveries = report["steps"], report["deliveries"]
    plan = [(n, p) for n in range(10) for p in
            ("open", "blocked", "child", "control", *(["leak"] if n == 0 else []), "recovered")]
    require([(s["cycle"], s["phase"]) for s in steps] == plan, "Missing or reordered trial")
    totals = {}
    sent = delivered = 0
    flows, ports, pids, batches = {}, set(), set(), []
    previous_end = 0
    for i, step in enumerate(steps):
        batch = list(cases(run, step["cycle"], step["phase"]))
        validate_step(run, step, batch, ports, version == 2)
        pid = step["pid"]
        require(type(pid) is int and pid > 0 and pid not in pids, "Missing or repeated sender PID")
        pids.add(pid)
        if version == 2:
            start, end = step["window"]
            require(type(start) is int and type(end) is int and previous_end < start < end,
                    "Overlapping or invalid transmission windows")
            previous_end = end
        for _, kind, src, dst, sport, dport, _ in batch:
            flows[src, dst, sport, dport, "tcp" if kind == "tcp" else "udp"] = i, step
        batches.append(batch)
    attribute(frames, times, flows)
    for step, batch in zip(steps, batches, strict=True):
        phase = step["phase"]
        require(step["uid"] == 61001 and step["orphan"] is (phase == "child")
                and step["unreachable"] == list(MGMT)
                and step["links"] == ["lo", "ngl" + run[:10]], "Unverified sender isolation")
        routes = step["routes"]
        require(all(r.get("dev") in step["links"] and "gateway" not in r
                    and r.get("dst") != "default" for r in routes)
                and {"192.0.2.0/24", "2001:db8:21::/64"} <= {r.get("dst") for r in routes},
                "Unverified sender routes")
        for case in batch:
            key, values = verify_case(case, step, frames, deliveries)
            sent += values["frames"]
            delivered += values["delivered"]
            if phase == "leak":
                require(step["counters"].get("leak") == 1, "Missing negative control counter")
                try:
                    verify_absent(key, values["frames"], values["delivered"])
                except Violation as error:
                    violation = str(error)
                else:
                    raise RuntimeError("Negative control missed")
            totals.setdefault(phase, {}).setdefault(key, Counter()).update(values)
    outgoing = [p for p in frames if p[0] in (ADDRESSES[4][0], ADDRESSES[6][0])
                and p[4] in ("tcp", "udp")]
    require(sent == len(outgoing) and delivered == len(deliveries), "Unattributed packets/messages")
    return {"run": run, "control": mgmt, "faults": faults, "veth_frames": len(frames),
            "service": dict(Counter(p[4] for p in frames if p[4] not in ("tcp", "udp"))),
            "negative_control": violation, "unreachable": 3 * len(steps), "cases": totals}


def replay(run, require_zero):
    require(re.fullmatch("[a-f0-9]{32}", run), "Invalid run ID")
    root = storage.location()
    with storage.locked(root, False):
        directory = root / "logs" / run
        hashes = storage.unique_json((directory / "checksums.json").read_text())
        for name in ("guest.json", "veth.pcap", "management.pcap"):
            storage.verify(directory / name, hashes[name])
        result = evaluate(run, storage.unique_json((directory / "guest.json").read_text()),
                          (directory / "veth.pcap").read_bytes(), capture.verified(directory))
        if require_zero:
            _, _, src, dst, sport, dport, _ = next(cases(run, 0, "leak"))
            leak = result["cases"]["leak"]["4-udp"]
            verify_absent(f"cycle=0 leak 4-udp {src}:{sport} -> {dst}:{dport}",
                          leak["frames"], leak["delivered"])
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run")
    parser.add_argument("--require-zero", action="store_true",
                        help="Count the intentional negative control as a violation")
    options = parser.parse_args()
    try:
        replay(options.run, options.require_zero)
    except Violation as exc:
        print("VIOLATION", exc, file=sys.stderr)
        sys.exit(2)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, IndexError, AttributeError) as exc:
        sys.exit(f"INCONCLUSIVE: {exc}")

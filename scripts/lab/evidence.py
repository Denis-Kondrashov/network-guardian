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
from protocol import ADDRESSES, MGMT, PHASES, cases
from storage import require


def packets(raw):
    order = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}.get(raw[:4])
    require(order and len(raw) > 24, "Empty or unknown PCAP")
    major, minor, _, _, snap, link = struct.unpack_from(order + "HHIIII", raw, 4)
    require((major, minor, link) == (2, 4, 1) and snap >= 64, "Expected Ethernet PCAP")
    pos = 24
    while pos < len(raw):
        require(pos + 16 <= len(raw), "Incomplete PCAP header")
        _, us, size, original = struct.unpack_from(order + "4I", raw, pos)
        pos += 16
        require(us < 1000000 and 14 <= size == original <= snap and pos + size <= len(raw),
                "Incomplete PCAP frame")
        yield decode(raw[pos:pos + size])
        pos += size


def decode(frame):
    eth = frame[12:14]
    ip = frame[14:]
    if eth == b"\x08\x06":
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
        return (src, dst, sport, dport, "tcp", transport[13], transport[start:])
    require(len(transport) == int.from_bytes(transport[4:6], "big"), "Invalid UDP size")
    return (src, dst, sport, dport, "udp", 0, transport[8:])


def management(run, frames):
    counts = Counter()
    addresses = {addr for group in ADDRESSES.values() for addr in group}
    for src, dst, sport, dport, proto, _, data in frames:
        if (src in addresses or dst in addresses or f"ng-isolation-{run}".encode() in data
                or f"ng-{run}-".encode() in data or dport == 44882):
            raise Violation("Test packet on management interface")
        if proto == "tcp" and data:
            if dst == MGMT[0] and dport == 22:
                counts["ssh_in"] += 1
            if src == MGMT[0] and sport == 22:
                counts["ssh_out"] += 1
        if (src, dst, dport, proto) == (MGMT[0], MGMT[1], 44881, "udp"):
            counts[data] += 1
    require(counts["ssh_in"] and counts["ssh_out"], "Missing SSH traffic")
    for phase in ["begin", *range(10), "end"]:
        require(counts[f"ng-observe-{run}-{phase}".encode()] == 1, f"Missing marker {phase}")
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
    if blocked:
        verify_absent(key, len(matching), len(messages))
    require(result in valid, f"No confirmed attempt: {phase}/{key}/{sport}")
    if blocked:
        require(hits > 0, f"No drop counter for {phase}/{key}")
    else:
        require(hits == 0 and messages == [[src, dst, sport, dport, payload.hex()]],
                f"Delivery or counter mismatch: {phase}/{key}")
    if kind == "tcp":
        require(all(p[4] == "tcp" for p in matching), "Unexpected transport")
        require(step["counters"].get(f"syn-{version}", 0) == hits,
                f"SYN and drop counts disagree: {phase}/{key}")
        first = [p for p in matching if p[4] == "tcp" and p[5] & 0x12 == 2]
        if not blocked:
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


def evaluate(run, report, veth, external):
    require(report["run"] == run, "Wrong session")
    faults = report["faults"]
    require(faults["timeout"] == 124 and faults["disconnect"] != 0, "Missing failure controls")
    frames = list(packets(veth))
    observer_health(report, len(frames))
    mgmt = management(run, list(packets(external)))
    steps, deliveries = report["steps"], report["deliveries"]
    plan = [(n, p) for n in range(10) for p in
            (*PHASES[:-1], *(["leak"] if n == 0 else []), "recovered")]
    require([(s["cycle"], s["phase"]) for s in steps] == plan, "Missing or reordered trial")
    totals = {}
    sent = delivered = 0
    for step in steps:
        phase = step["phase"]
        require(step["uid"] == 61001 and step["orphan"] is (phase == "child")
                and step["unreachable"] == list(MGMT)
                and step["links"] == ["lo", "ngl" + run[:10]], "Unverified sender isolation")
        routes = step["routes"]
        require(all(r.get("dev") in step["links"] and "gateway" not in r
                    and r.get("dst") != "default" for r in routes)
                and {"192.0.2.0/24", "2001:db8:21::/64"} <= {r.get("dst") for r in routes},
                "Unverified sender routes")
        for case in cases(run, step["cycle"], phase):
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
        hashes = json.loads((directory / "checksums.json").read_text())
        for name in ("guest.json", "veth.pcap", "management.pcap"):
            storage.verify(directory / name, hashes[name])
        result = evaluate(run, json.loads((directory / "guest.json").read_text()),
                          (directory / "veth.pcap").read_bytes(), capture.verified(directory))
        if require_zero:
            leak = result["cases"]["leak"]["4-udp"]
            verify_absent("4-udp", leak["frames"], leak["delivered"])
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
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, IndexError) as exc:
        sys.exit(f"INCONCLUSIVE: {exc}")

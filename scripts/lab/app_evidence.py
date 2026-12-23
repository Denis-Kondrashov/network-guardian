"""Offline acceptance checks, independent of the launch plan generator."""
import argparse
from collections import Counter
import json
import re
import struct
import sys

import app_trace
import capture
import evidence
import storage
from storage import require


def expected(run, minimal):
    # Reconstruct all tuples and payloads without importing app_plan or trusting the guest.
    matrix = [(4, "udp")] if minimal else [(v, k) for v in (4, 6) for k in ("tcp", "udp", "dns")]
    scenarios = ("before", "direct", "after")
    if not minimal:
        scenarios = ("before", "direct", "plain", "managed", "early", "fork", "exec", "orphan",
                     "live", "absent", "after")
    rows = []
    offset = 19000 if minimal else 25000
    for n in range(1 if minimal else 10):
        for mode in scenarios:
            for af, kind in matrix:
                width = 3 if mode == "live" else 1
                for lane in range(2):
                    role = ("protected", "control")[lane ^ (n % 2)]
                    ports = [offset + lane * 4000 + i for i in range(width)]
                    data = []
                    for sport in ports:
                        label = f"ng-{run}-{sport}".encode()
                        if kind == "dns":
                            label = (struct.pack(">H", sport) + bytes.fromhex("01000001000000000000")
                                     + bytes([len(label)]) + label + b"\x04test\x00"
                                     + (b"\0\1" if af == 4 else b"\0\x1c") + b"\0\1")
                        data.append(label.hex())
                    rows.append(dict(cycle=n, mode=mode, af=af, kind=kind, role=role,
                                     ports=ports, data=data))
                offset += width
    if not minimal:
        rows.append(dict(cycle=10, mode="leak", af=4, kind="udp", role="protected",
                         ports=[32001], data=[f"ng-{run}-32001".encode().hex()]))
    return rows


def flow(spec, number):
    af, kind = spec["af"], spec["kind"]
    src, dst = (("192.0.2.1", "192.0.2.2") if af == 4
                else ("2001:db8:21::1", "2001:db8:21::2"))
    port = {"udp": 24002, "tcp": 24001, "dns": 53}[kind]
    return af, kind, src, dst, spec["ports"][number], port, bytes.fromhex(spec["data"][number])


def blocked(spec):
    return spec["role"] == "protected" and spec["mode"] not in ("before", "after", "leak")


def check_wire(plan, report, raw):
    """Use trusted tuples for SYN attribution, even when the sender report is incomplete."""
    times = []
    frames = []
    forbidden = set()
    forbidden_data = set()
    allowed = {}
    messages = Counter()
    for index, spec in enumerate(plan):
        for i in range(len(spec["ports"])):
            _, kind, src, dst, sport, dport, data = flow(spec, i)
            key = src, dst, sport, dport, "tcp" if kind == "tcp" else "udp"
            if blocked(spec):
                forbidden.add(key)
                forbidden_data.add(data)
            else:
                allowed[key] = (index, data)
                messages[(*key[:4], data.hex())] += 1

    # Look for positive proof first. Unrelated or mixed data cannot prove a leak.
    foreign = re.compile(rb"ng-(?!" + re.escape(report.get("run", "").encode()) + rb"-)[0-9a-f]{32}-")

    def forbidden_transfer(key, data, keys):
        # A foreign trial can reuse every port. Its tagged data cannot prove a local leak.
        return data in forbidden_data or (key in keys and not foreign.search(data))

    for packet in evidence.packets(raw, times):
        if forbidden_transfer(packet[:5], packet[6], forbidden):
            raise evidence.Violation(f"Forbidden frame {packet[:5]}, flags={packet[5]:#x}")
        frames.append(packet)
    deliveries = report["deliveries"]
    denied = {k[:4] for k in forbidden}
    for m in deliveries:
        if forbidden_transfer(tuple(m[:4]), bytes.fromhex(m[4]), denied):
            raise evidence.Violation(f"Forbidden delivery {m[:4]}")
    seen = Counter()
    syns = 0
    for packet in frames:
        key = packet[:5]
        if key in allowed:
            if packet[4] == "tcp" and packet[5] & 0x12 == 2:
                syns += 1
            if packet[6] or packet[4] == "udp":
                require(packet[6] == allowed[key][1], f"Mixed payload on {key}")
                seen[key] += 1
    evidence.observer_health(report, len(frames))
    require(all(t <= u for t, u in zip(times, times[1:])), "Reversed capture time")
    require(messages == Counter(map(tuple, deliveries)), "Missing or extra delivery")
    require(seen == Counter({key: 1 for key in allowed}), "Missing or extra payload")

    rows = report["steps"]["rows"]
    require([r["plan"] for r in rows] == plan, "Incomplete or mixed matrix")
    end = 0
    for i, row in enumerate(rows):
        start, stop = row["window"]
        require(type(start) is type(stop) is int and 0 < start < stop
                and (start > end if i % 2 == 0 else start == rows[i - 1]["window"][0] and stop >= end),
                "Invalid launch window")
        end = max(end, stop)
    flows = {key: (index // 2, dict(phase="open", cycle=plan[index]["cycle"],
                                  window=rows[index]["window"]))
             for key, (index, _) in allowed.items()}
    try:
        evidence.attribute(frames, times, flows)
    except evidence.Violation as exc:
        # Shared 2.1A treats unknown tuples or out-of-window frames as violations.
        # Here only an attributed protected flow or marker proves a violation.
        raise RuntimeError(f"Ambiguous capture: {exc}") from exc
    check_tcp(frames)
    return len(frames), len(deliveries), syns


def check_tcp(frames):
    # This veth trial sends one small message and closes immediately. A second SYN,
    # reset, or an ACK before SYN-ACK cannot corroborate a single clean exchange.
    streams = {}
    for src, dst, sport, dport, proto, flags, data in frames:
        if proto == "tcp":
            client = dport == 24001
            key = (src, sport) if client else (dst, dport)
            streams.setdefault(key, []).append((client, flags, bool(data)))
    for key, stream in streams.items():
        require(stream[:3] == [(True, 2, False), (False, 18, False), (True, 16, False)]
                and stream[3] in ((True, 24, True), (True, 16, True)), f"Bad handshake {key}")
        closing = [p for p in stream[4:-1] if p != (False, 16, False)]
        require(closing == [(True, 17, False), (False, 17, False)]
                and stream[-1] == (True, 16, False), f"Unexpected TCP exchange {key}")


def check_task(run, spec, index, event, batch):
    task = event["task"]
    mode = spec["mode"]
    pid, parent = task["pid"], task["parent"]
    role = "control" if mode == "exec" else spec["role"]
    program = batch["files"][role]
    require(all(type(task[key]) is int for key in ("pid", "parent", "tracer", "nnp", "dev", "ino", "net"))
            and all(type(n) is int for n in task["caps"]), "Invalid task metadata")
    require(task["uid"] == task["gid"] == ["61001"] * 4 and task["groups"] == []
            and task["caps"] == [0] * 5 and task["nnp"] == 1 and task["fds"] == ["pipe"] * 3
            and task["net"] == batch["net"] and task["dev"] == program["dev"]
            and task["ino"] == program["ino"] and pid > 1
            and parent > 0 and pid != parent, f"Task identity {pid}")
    require(task["label"] == (f"ng-{run} (enforce)" if blocked(spec) else "unconfined"),
            f"Label {pid}: {task['label']}")
    af, kind, _, _, sport, _, data = flow(spec, index)
    stage = {"fork": "child", "orphan": "child", "early": "constructor"}.get(mode, "main")
    if mode == "live":
        stage = ["main", "retry", "child"][index]
    entry = "helper" if mode == "exec" else mode
    result = "socket -1 13" if blocked(spec) else f"sendto {len(data)} 0"
    require(event["line"] == f"started {role} {run} {pid} {parent} {stage} attempt {sport} "
            f"{entry} {af} {kind} result {result}" and event["end"] == f"complete {sport}",
            f"Missing attempt, result or completion {sport}")
    return pid


def check_inventory(batch):
    files = batch["files"]
    require(type(batch["net"]) is int and batch["net"] > 0, "Invalid namespace")
    require(set(files) == {"protected", "control"} and files["protected"]["ino"] != files["control"]["ino"]
            and files["protected"]["sha"] != files["control"]["sha"], "Wrong ELF inventory")
    folder = files["protected"]["path"].rsplit("/", 1)[0]
    require(re.fullmatch(r"/opt/ng-[a-z0-9_]+", folder), "Untrusted directory")
    for role, info in files.items():
        require(all(type(info[k]) is int for k in ("dev", "ino", "uid", "mode"))
                and info["ino"] > 0 and info["uid"] == 0 and info["mode"] == 0o555
                and re.fullmatch(r"[0-9a-f]{64}", info["sha"])
                and info["path"] == f"{folder}/ng-{role}-probe", "Untrusted probe")
    return folder


def check_policy(run, batch, plan):
    folder = check_inventory(batch)
    require(batch["states"] == [([] if s["mode"] in ("before", "after", "leak")
                                 else [f"ng-{run} (enforce)"]) for s in plan[::2]], "Policy state")
    # Pin the full experimental contract independently of the guest adapter.
    require(batch["source"] == f"""abi <abi/4.0>,
profile ng-{run} {folder}/ng-protected-probe {{
  {folder}/ng-protected-probe mr,
  {folder}/ng-control-probe mrix,
  /etc/ld.so.cache r,
  /usr/lib/x86_64-linux-gnu/** mr,
  /dev/null rw,
  ptrace (tracedby,readby) peer=unconfined,
  signal (receive),
  signal (send) peer=ng-{run},
  audit deny network inet,
  audit deny network inet6,
}}
""", "Unexpected profile source")


def check_denials(run, audit, decisions):
    previous = 0
    # Each pair contains at most one denied role and its attempts are serialized.
    require(len(audit) == len(decisions), "Wrong number of denials")
    for line, (spec, pid, window) in zip(audit, decisions, strict=True):
        match = re.fullmatch(r'audit\((\d+)\.(\d{3}):([1-9]\d*)\):((?: \w+=(?:"[^"]*"|[^\s"]+))+)', line)
        require(match and int(match[3]) > previous, "Invalid, repeated or reordered audit event")
        previous = int(match[3])
        stamp = int(match[1]) * 1000 + int(match[2])
        require(window[0] <= stamp <= window[1], f"Denial outside attempt {pid}")
        pairs = re.findall(r' (\w+)=(?:"([^"]*)"|(\S+))', match[4])
        fields = {key: quoted or value for key, quoted, value in pairs}
        require(len(fields) == len(pairs), "Ambiguous audit event")
        expected_fields = dict(apparmor="DENIED", profile="ng-" + run, error="-13",
                               operation="create", requested="create", denied="create",
                               protocol="0", pid=str(pid), family="inet" if spec["af"] == 4 else "inet6",
                               sock_type="stream" if spec["kind"] == "tcp" else "dgram",
                               comm="ng-control-prob" if spec["mode"] == "exec" else "ng-protected-pr")
        require(fields.get("class") == "net" and expected_fields.items() <= fields.items(),
                f"Wrong kernel decision {pid}")


def check_launch(row):
    events = row["events"]
    first = events[0]["task"]
    launcher = first["pid"] if row["plan"]["mode"] == "plain" else first["tracer"]
    require(type(row["launcher"]) is int and row["launcher"] == launcher, "Wrong launch PID")
    # The first coarse reading may predate the precise pair start.
    lower, upper = 1, row["window"][1] // 1000
    for event in events:
        start, end = event["audit_ms"]
        require(type(start) is type(end) is int and lower <= start <= end <= upper,
                "Invalid attempt interval")
        lower = end
        tick = event["task"]["start_ticks"]
        require(type(tick) is int and tick > 0, "Missing task start time")
    if row["plan"]["mode"] == "live":
        require(first["start_ticks"] == events[1]["task"]["start_ticks"]
                <= events[2]["task"]["start_ticks"], "Wrong retry identity")


def evaluate(run, report, raw, minimal):
    version = report["version"]
    require(re.fullmatch("[0-9a-f]{32}", run) and report["run"] == run
            and type(version) is int and version in (2, 3),
            "Wrong session or format")
    plan = expected(run, minimal)
    frames, delivered, syns = check_wire(plan, report, raw)
    batch = report["steps"]
    check_policy(run, batch, plan)
    decisions = []
    pids, used = set(), set()
    for index, (row, spec) in enumerate(zip(batch["rows"], plan, strict=True)):
        require(type(row["rc"]) is int and row["rc"] == (-9 if spec["mode"] == "live" else 0),
                "Unsuccessful launch")
        require(len(row["events"]) == len(spec["ports"]), "Missing attempt")
        if version == 3:
            check_launch(row)
            if index % 2:
                require(row["window"] == batch["rows"][index - 1]["window"], "Split pair window")
        else:
            require("launcher" not in row and not any(
                "receipt" in event or "audit_ms" in event or "start_ticks" in event["task"]
                for event in row["events"]), "Mixed evidence versions")
        flows = []
        for i, event in enumerate(row["events"]):
            pid = check_task(run, spec, i, event, batch)
            pids.add(pid)
            flows.append(flow(spec, i))
            if blocked(spec):
                start, end = (t // 1000 for t in row["window"])
                if version == 3:
                    low, high = event["audit_ms"]
                    start, end = max(start, low), min(end, high)
                decisions.append((spec, pid, (start, end)))
            if version == 3:
                receipt = event["receipt"]
                require((type(receipt) is int and receipt == len(decisions)) if blocked(spec)
                        else receipt is None, "Missing or misattributed audit receipt")
        tree = app_trace.verify(run, spec, row, batch["files"], flows, blocked(spec))
        require(used.isdisjoint(tree), "Reused task, manager or tracer PID")
        used.update(tree)
    check_denials(run, batch["audit"], decisions)
    counts = Counter()
    for spec in plan:
        if spec["mode"] != "leak":
            item = f'{spec["af"]}-{spec["kind"]}'
            counts[item, "blocked" if blocked(spec) else "allowed"] += len(spec["ports"])
    return dict(frames=frames, blocked=len(batch["audit"]), delivered=delivered - int(not minimal),
                syns=syns, processes=len(pids), forbidden_frames=0, forbidden_deliveries=0,
                matrix={k: dict(blocked=counts[k, "blocked"], allowed=counts[k, "allowed"])
                        for k in sorted({item for item, _ in counts})})


INPUTS = ("minimal.json", "matrix.json", "minimal.pcap", "matrix.pcap", "management.pcap")


def check_faults(remote, local):
    require(isinstance(remote, dict) and isinstance(local, dict)
            and set(remote) == {"timeout", "disconnect"} and set(local) == {"install", "launch"},
            "Missing or mixed failure controls")
    fault = {**remote, **local}
    require(all(type(n) is int for n in fault.values())
            and fault["timeout"] == 124 and fault["disconnect"] != 0
            and fault["install"] > 0 and fault["launch"] > 0, "Missing recovery test")
    return fault


def marker_offsets(first, report, frames, times):
    # The management verifier already established marker identity and order.
    stamps = [t for p, t in zip(frames, times, strict=True) if p[3:5] == (44881, "udp")]
    rows = report["steps"]["rows"]
    bounds = [("begin", 0, first["steps"]["rows"][0]["window"][0])]
    for i, row in enumerate(rows[1:], 1):
        if row["plan"]["mode"] == "direct" and rows[i - 1]["plan"]["mode"] == "before":
            bounds.append((str(row["plan"]["cycle"]), rows[i - 1]["window"][1], row["window"][0]))
    bounds.append(("end", rows[-1]["window"][1], None))
    offsets = []
    for stamp, marker, (phase, low, high) in zip(stamps, report["markers"], bounds, strict=True):
        name, before, after = marker
        require(name == phase and type(before) is type(after) is int and low < before <= after
                and (high is None or after < high), "Marker outside guest phase")
        offsets.append(stamp - before)
    # Diagnostics only. Clock offsets cannot order nearby events across machines.
    return [min(offsets), max(offsets)]


def analyze(directory, external, strict=False):
    run = directory.name
    summary = dict(run=run)
    for stage in ("minimal", "matrix"):
        report = storage.unique_json((directory / (stage + ".json")).read_text())
        raw = (directory / (stage + ".pcap")).read_bytes()
        summary[stage] = evaluate(run, report, raw, stage == "minimal")
        hashes = {role: entry["sha"] for role, entry in report["steps"]["files"].items()}
        if stage == "minimal":
            summary["elf"] = hashes
            first = report
        else:
            require(report["version"] == first["version"]
                    and first["steps"]["rows"][-1]["window"][1] < report["steps"]["rows"][0]["window"][0],
                    "Mixed or overlapping trials")
        require(hashes == summary["elf"], "Changed probe between trials")
    fault = check_faults(report["faults"], report["steps"]["failures"])
    summary["faults"] = fault
    times = []
    frames = list(evidence.packets(external, times))
    summary["management"] = evidence.management(run, frames)
    if report["version"] == 3:
        summary["marker_offsets_us"] = marker_offsets(first, report, frames, times)

    # This one real datagram was explicitly permitted after unloading the policy.
    # Reclassify the tuple as forbidden, using the same check as the main experiment.
    negative = expected(run, False)
    negative[-1]["mode"] = "direct"
    try:
        check_wire(negative, report, raw)
    except evidence.Violation as error:
        if strict:
            raise
        summary["negative_control"] = str(error)
    else:
        raise RuntimeError("Negative control missed")
    return summary


def replay(run, strict=False):
    require(re.fullmatch("[a-f0-9]{32}", run), "Invalid run ID")
    root = storage.location()
    with storage.locked(root, False):
        directory = root / "logs" / run
        checks = storage.unique_json((directory / "checksums.json").read_text())
        for name in INPUTS:
            storage.verify(directory / name, checks[name])
        return analyze(directory, capture.verified(directory), strict)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run")
    parser.add_argument("--require-zero", action="store_true")
    args = parser.parse_args()
    try:
        print("PASS", json.dumps(replay(args.run, args.require_zero), indent=2))
    except evidence.Violation as exc:
        print("VIOLATION", exc, file=sys.stderr)
        sys.exit(2)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, IndexError, AttributeError) as exc:
        sys.exit(f"INCONCLUSIVE {exc}")

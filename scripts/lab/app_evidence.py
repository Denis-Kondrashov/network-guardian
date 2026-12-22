"""Offline acceptance checks, independent of the launch plan generator."""
import argparse
from collections import Counter
import json
import re
import struct
import sys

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
    frames = list(evidence.packets(raw, times))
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
    for packet in frames:
        if packet[:5] in forbidden or packet[6] in forbidden_data:
            raise evidence.Violation(f"Forbidden frame {packet[:5]}, flags={packet[5]:#x}")
    deliveries = report["deliveries"]
    denied = {k[:4] for k in forbidden}
    denied_hex = {data.hex() for data in forbidden_data}
    for m in deliveries:
        if tuple(m[:4]) in denied or m[4] in denied_hex:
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
    require(messages == Counter(map(tuple, deliveries)), "Missing or extra delivery")
    require(seen == Counter({key: 1 for key in allowed}), "Missing or extra payload")

    rows = report["steps"]["rows"]
    require([r["plan"] for r in rows] == plan, "Incomplete or mixed matrix")
    end = 0
    for i, row in enumerate(rows):
        start, stop = row["window"]
        require(type(start) is type(stop) is int and 0 < start < stop
                and (start > end if i % 2 == 0 else start == rows[i - 1]["window"][0]),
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
    return len(frames), len(deliveries), syns


def check_task(run, spec, index, event, batch):
    task = event["task"]
    mode = spec["mode"]
    pid, parent = task["pid"], task["parent"]
    role = "control" if mode == "exec" else spec["role"]
    program = batch["files"][role]
    require(task["uid"] == task["gid"] == ["61001"] * 4 and task["groups"] == []
            and task["caps"] == [0] * 5 and task["nnp"] == 1 and task["fds"] == ["pipe"] * 3
            and task["net"] == batch["net"] and task["dev"] == program["dev"]
            and task["ino"] == program["ino"] and type(pid) is int and pid > 1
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


def check_trace(run, spec, row, files):
    mode = spec["mode"]
    tasks = [e["task"] for e in row["events"]]
    traces = row["traces"]
    if mode == "plain":
        require(not traces and tasks[0]["tracer"] == 0, "Expected untraced exec")
        return

    def start(role, arg):
        path = files[role]["path"]
        prefix = f'execve("{path}", ["{path}", "{arg}", "{run}", "{spec["af"]}", "{spec["kind"]}",'
        matches = [int(pid) for pid, trace in traces.items() for line in trace.splitlines()
                   if line.startswith(prefix) and line.endswith("= 0")
                   and all(f'"{p}:{d}"' in line
                           for p, d in zip(spec["ports"], spec["data"], strict=True))]
        require(len(matches) == 1, f"Unconfirmed exec {arg}")
        return matches[0]

    def fork(parent, child):
        require(child != parent and any(line.startswith(("clone(", "clone3(", "fork("))
                and line.endswith(f"= {child}") for line in traces[str(parent)].splitlines()),
                f"Missing fork {parent} -> {child}")

    root = start(spec["role"], mode)
    first = tasks[0]
    shell = first["parent"] if mode in ("managed", "live") else root
    require(traces[str(shell)].startswith('execve("/bin/sh",'), "Missing shell launch")
    expected = {shell, root}
    if mode in ("managed", "live"):
        fork(shell, root)
    if mode in ("fork", "exec", "orphan"):
        child = first["pid"]
        expected.add(child)
        fork(root, child)
        require(first["parent"] == (1 if mode == "orphan" else root), "Wrong child parent")
        if mode == "exec":
            require(start("control", "helper") == child, "No helper transition")
        else:
            require("execve(" not in traces[str(child)], "Unexpected child exec")
    else:
        require(root == first["pid"], "Wrong root task")
    if mode == "live":
        require("killed by SIGKILL" in traces[str(shell)] and tasks[1]["pid"] == root
                and tasks[1]["parent"] == 1 and tasks[2]["parent"] == root,
                "Unconfirmed manager death, retry or child")
        fork(root, tasks[2]["pid"])
        expected.add(tasks[2]["pid"])
    require(set(traces) == set(map(str, expected)), "Unexpected process tree")
    for pid in expected:
        if mode != "live" or pid != shell:
            require("exit_group(0)" in traces[str(pid)], f"Missing clean exit {pid}")
    for i, task in enumerate(tasks):
        pid = task["pid"]
        require(task["tracer"] == first["tracer"] > 1, "Missing tracer")
        trace = traces[str(pid)]
        af, kind, src, dst, sport, port, data = flow(spec, i)
        family = "AF_INET" if af == 4 else "AF_INET6"
        sock = "SOCK_STREAM" if kind == "tcp" else "SOCK_DGRAM"
        sockets = [line for line in trace.splitlines() if line.startswith("socket(AF_INET")]
        count = 2 if mode == "live" and i < 2 else 1
        require(len(sockets) == count and all(s.startswith(f"socket({family}, {sock},")
                                              for s in sockets), f"Missing socket {pid}")
        if blocked(spec):
            require(all("= -1 EACCES " in s for s in sockets), f"No syscall denial {pid}")
        else:
            require(any(line.startswith("bind(") and f"htons({sport})" in line
                        and src in line and line.endswith("= 0") for line in trace.splitlines())
                    and any(line.startswith("connect(" if kind == "tcp" else "sendto(")
                            and f"htons({port})" in line and dst in line for line in trace.splitlines())
                    and sum(line.startswith("sendto(") and line.endswith(f"= {len(data)}")
                            for line in trace.splitlines()) == count, f"No bind/send {pid}")


def evaluate(run, report, raw, minimal):
    require(report["run"] == run and report["version"] == 2, "Wrong session or format")
    plan = expected(run, minimal)
    frames, delivered, syns = check_wire(plan, report, raw)
    batch = report["steps"]
    rows = batch["rows"]
    files = batch["files"]
    require(files["protected"]["ino"] != files["control"]["ino"]
            and files["protected"]["sha"] != files["control"]["sha"], "Same ELF")
    for role, info in files.items():
        require(info["uid"] == 0 and info["mode"] == 0o555
                and re.fullmatch(r"[0-9a-f]{64}", info["sha"])
                and info["path"].endswith("/ng-" + role + "-probe"), "Untrusted probe")
    require(batch["states"] == [([] if s["mode"] in ("before", "after", "leak")
                                 else [f"ng-{run} (enforce)"]) for s in plan[::2]], "Policy state")
    require(f'profile ng-{run} {files["protected"]["path"]} {{' in batch["source"].splitlines()
            and all(f"  audit deny network {f}," in batch["source"].splitlines()
                    for f in ("inet", "inet6")), "Missing profile evidence")
    decisions = Counter()
    pids = set()
    for row, spec in zip(rows, plan, strict=True):
        require(row["rc"] == (-9 if spec["mode"] == "live" else 0), "Unsuccessful launch")
        require(len(row["events"]) == len(spec["ports"]), "Missing attempt")
        current = {event["task"]["pid"] for event in row["events"]}
        require(not current.intersection(pids), "Duplicate process")
        pids.update(current)
        for i, event in enumerate(row["events"]):
            pid = check_task(run, spec, i, event, batch)
            if blocked(spec):
                # comm is an extra consistency check, never the basis for selection.
                comm = "ng-control-prob" if spec["mode"] == "exec" else "ng-protected-pr"
                decisions[pid, spec["af"], spec["kind"] == "tcp", comm] += 1
        check_trace(run, spec, row, files)
    serials = set()
    for line in batch["audit"]:
        match = re.match(r"audit\(\d+\.\d+:(\d+)\):", line)
        require(match and match[1] not in serials, "Invalid or repeated audit record")
        serials.add(match[1])
        pairs = re.findall(r'(\w+)=(?:"([^"]*)"|(\S+))', line)
        fields = {key: quoted or value for key, quoted, value in pairs}
        require(len(fields) == len(pairs), "Ambiguous audit event")
        require(fields["apparmor"] == "DENIED" and fields["profile"] == "ng-" + run
                and fields["class"] == "net" and fields["error"] == "-13"
                and fields["operation"] == fields["denied"] == "create", "Wrong denial")
        decisions[int(fields["pid"]), {"inet": 4, "inet6": 6}[fields["family"]],
                  {"dgram": False, "stream": True}[fields["sock_type"]], fields["comm"]] -= 1
    require(not any(decisions.values()), f"Unmatched denials: {len(+decisions)}")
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
        require(hashes == summary["elf"], "Changed probe between trials")
    fault = dict(report["faults"], **report["steps"]["failures"])
    require(set(fault) == {"install", "launch", "timeout", "disconnect"}
            and all(type(n) is int for n in fault.values())
            and fault["timeout"] == 124 and fault["disconnect"] != 0
            and fault["install"] > 0 and fault["launch"] > 0, "Missing recovery test")
    summary["faults"] = fault
    summary["management"] = evidence.management(run, list(evidence.packets(external)))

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

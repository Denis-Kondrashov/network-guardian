"""Offline verifier. Never import the launch plan or run guest code."""
import argparse
from collections import Counter, defaultdict
import json
import re
import sys

import app_evidence
import capture
import evidence
import rev_registry as registry
import rev_wire
import storage
from storage import require


def required(mini):
    if not mini:
        return [[n//12, "AB"[n//6 % 2], (4, 6)[n//3 % 2],
                 ("udp", "connected", "tcp")[n % 3], 25000+n*10] for n in range(120)]
    return [[0, name, 4, "udp", 19000+10*i] for i, name in enumerate("AB")]


def policy(run, batch, rounds):
    folder = app_evidence.check_inventory(batch)
    deny = f"""abi <abi/4.0>,
profile ng-{run} {folder}/ng-protected-probe {{
  {folder}/ng-protected-probe mr,
  {folder}/ng-control-probe mrix,
  /etc/ld.so.cache r,
  /usr/lib/x86_64-linux-gnu/** mr,
  /dev/null rw,
  ptrace (tracedby,readby) peer=unconfined,
  signal (receive),
  signal (send) peer=ng-{run},
  network unix,
  audit deny network inet,
  audit deny network inet6,
}}
"""
    require(batch["deny"] == deny and batch["allow"] == deny.replace("audit deny ", ""), "profile")
    transitions = [("deny", "-a"), (None, "-R"), ("allow", "-a"),
                   ("deny", "-r"), ("allow", "-r"), (None, "-R")]
    hashes = {None: None}
    last = 0
    for item, (state, flag) in zip(batch["history"], transitions * rounds, strict=True):
        fingerprint = item["hash"]
        require(item["state"] == state and item["flag"] == flag
                and last < item["start"] < item["confirmed"]
                and (not state or re.fullmatch("[0-9a-f]{64}", fingerprint))
                and hashes.setdefault(state, fingerprint) == fingerprint, "policy history")
        last = item["confirmed"]
    require(len(set(hashes.values())) == 3, "unchanged policy")


def operations(spec, results, helper):
    cycle, _, _, mode, base = spec
    p, c = "protected", "control"
    send = "sendto" if mode == "udp" else "send"
    for i, role in enumerate((c, p) if cycle % 2 else (p, c)):
        yield role, "PRE", "open", 0, "-"
        yield role, "PRE", "bind", 0, str(base+i)
        if send != "sendto":
            yield role, "PRE", "connect", 0, "-"
        yield role, "PRE", send, 0, None
    more = base >= 25000
    if more:
        yield p, "PRE", "open", 2, "-"
        if mode == "tcp":
            yield p, "PRE", "bind", 2, str(base+3)
        yield p, "PRE", "dup", 3, "-"
        for sender, receiver in [(p, c), (c, p)]:
            yield sender, "PRE", "give", 0, "-"
            yield receiver, "PRE", "take", 4, "-"
        yield p, "PRE", "give", 0, "-"
        yield "owner", "PRE", "open", 0, "-"
        yield "owner", "PRE", "bind", 0, str(base+4)
        if mode != "udp":
            yield "owner", "PRE", "connect", 0, "-"
        for step in ("message", "fork", "message", "exec", "message"):
            if step == "message":
                yield "owner", "PRE", send, 0, None
            else:
                yield "owner", "PRE", step, 0, helper if step == "exec" else "-"
    if more and spec[1] == "B":
        for i in range(4):
            yield c, "C"+str(i), send, 0, None
            if mode == "udp" and spec[2] == 4:
                yield p, "G"+str(i), send, 0, None
    yield "fresh", "EXEC", "open", 0, "-"
    yield c, "LEFT", send, 0, None
    yield p, "POST", send, 0, None
    yield p, "NEW", "open", 1, "-"
    if more:
        if mode != "udp":
            yield p, "WRITE", "write", 0, None
            yield p, "SENDMSG", "sendmsg", 0, None
        if mode == "tcp":
            yield p, "LATE", "connect", 2, "-"
        else:
            yield p, "LATE", "bind", 2, str(base+3)
        if results["LATE"] == 0:
            yield p, "LATE_SEND", ("send" if mode == "tcp" else "sendto"), 2, None
        elif mode != "tcp":
            yield p, "UNBOUND", "sendto", 2, None
        yield p, "DUP", send, 3, None
        yield p, "DROP", "close", 3, "-"
        yield p, "REMAIN", send, 0, None
        yield "owner", "HEIR", send, 0, None
        yield c, "QUEUE", "take", 5, "-"
        yield c, "QUEUED", send, 5, None
        yield p, "IMPORT", send, 4, None
        yield c, "EXPORT", send, 4, None
        for label, sender, receiver in (("OUT", p, c), ("IN", c, p)):
            yield sender, label+"_GIVE", "give", 0, "-"
            if results[label+"_GIVE"] == 1:
                yield receiver, label+"_TAKE", "take", 6, "-"
                if results[label+"_TAKE"] == 1:
                    yield receiver, label+"_WRITE", send, 6, None
    yield c, "RIGHT", send, 0, None
    if more and spec[1] == "B":
        yield c, "C4", send, 0, None
        if mode == "udp" and spec[2] == 4:
            yield p, "G4", send, 0, None
    yield p, "RESTORE", send, 0, None
    yield p, "REUSE", "close", 0, "-"
    yield p, "REUSE", "open", 0, "-"
    yield p, "REUSE", "bind", 0, str(base+2)
    if send != "sendto":
        yield p, "REUSE", "connect", 0, "-"
    yield p, "REUSE", send, 0, None
    yield c, "END", send, 0, None
    if not more and spec[1] == "B":
        yield p, "CANARY", "sendto", 0, None
    if more:
        yield c, "AFTER_EXIT", send, 4, None


def same(left, right):
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def verify_row(run, batch, row, reg, stats):
    cycle, series, af, mode, base = row["spec"]
    kind = "tcp" if mode.startswith("tcp") else "udp"
    src, dst = ("192.0.2.1", "192.0.2.2") if af == 4 else ("2001:db8:21::1", "2001:db8:21::2")
    service = 24001 if kind == "tcp" else 24002
    offset = cycle*6 + (3 if series == "B" else 0)
    history = batch["history"]
    barrier = row["barrier"]
    request = barrier["request"]
    restore = history[offset+1]
    last = row["begin"]
    require((not offset or history[offset-1]["confirmed"] < row["events"][0]["window"][0])
            and last < request <= barrier["start"]
            and same(barrier, dict(history[offset], request=request))
            and restore["confirmed"] < row["end"]
            and (series == "A" or row["end"] < history[offset+2]["start"]), "policy boundary")
    key = f"{series}-{af}-{mode}"
    tasks = row["tasks"]
    more = base >= 25000
    require(set(tasks) == {"control", "protected", "fresh"} | ({"owner"} if more else set()), "missing role")
    traces, slots = {}, {}
    for role, record in tasks.items():
        task = record["task"]
        pid = task["pid"]
        program = "control" if role == "control" else "protected"
        file = batch["files"][program]
        label = f"ng-{run} (enforce)" if role == "fresh" or (
            role in ("protected", "owner") and series == "B") else "unconfined"
        registry.identity(task, file, batch["net"], label)
        channel = record.get("channel")
        if more and role in ("protected", "control"):
            require(type(channel) is int and channel >= 3 and set(task["links"]) == {str(channel)},
                    "missing private channel")
        else:
            require(channel is None and not task["links"], "inherited socket")
        require(pid not in reg.pids and record["hello"] == f"{program} {run} {pid}"
                and type(record["rc"]) is int and record["rc"] == 0,
                "PID reuse, inherited socket or unsuccessful exit")
        reg.pids.add(pid)
        traces[role] = registry.trace_start(record, not cycle % 2, file["path"], run, af, kind)
        slots[role] = {}
    old = None
    results = {}
    identities = {name: r["task"] for name, r in tasks.items()}
    plan = operations(row["spec"], results, batch["files"]["control"]["path"])
    for n, (event, instruction) in enumerate(zip(row["events"], plan, strict=True)):
        role, phase, op, index, parameter = instruction
        task = event["task"]
        start, end = event["window"]
        stage = 0 if phase == "PRE" else 2 if phase in ("RESTORE", "REUSE", "END", "CANARY", "AFTER_EXIT") else 1
        lower, upper = [(last, request), (barrier["confirmed"], restore["start"]),
                        (restore["confirmed"], row["end"])][stage]
        if re.fullmatch("[CG][0-4]", phase):
            index_crash = int(phase[1])
            outage = batch["rows"][12*cycle+6]["crashes"][index_crash]
            lower, upper = outage["death"], outage["resumed"]
            stage = int(index_crash == 4)
        if phase == "AFTER_EXIT":
            require(last < row["exit"] < start, "sender exit not confirmed")
        require(event["role"] == role and event["phase"] == phase
                and event["generation"] == base*3+stage
                and last <= start and lower <= start <= end <= upper, "phase, generation or window")
        last = end
        arg = event["cmd"].split()[2]
        require(event["cmd"] == f"{op} {index} {arg}", "operation order")
        if parameter is None:
            require(re.fullmatch(f"ng-{run}-{base}-{n}-{phase}-[a-f0-9]{{16}}", arg), "token")
        else:
            require(parameter == arg, "command argument")
        if op == "exec":
            helper = batch["files"]["control"]
            identities[role] = dict(identities[role], dev=helper["dev"], ino=helper["ino"])
        require(same(task, dict(identities[role], fds=task["fds"], links=task["links"])),
                "task changed")
        pid, action, slot, *numbers = event["line"].split()
        fd, after, rc, err, cookie = map(int, numbers)
        results[phase] = rc
        table = slots[role]
        resource = table.get(index, {})
        require(pid == str(task["pid"]) and action == op and slot == str(index)
                and fd == resource.get("fd", -1) and len(numbers) == 5, "wrong syscall or FD")
        denied = rc == -1 and err == 13
        low, high = event["ms"]
        require(start//1000-20 <= low <= high <= end//1000, "audit bounds")
        if denied:
            require((stage == 1 or phase in ("G2", "G3")) and role != "control", "unexpected refusal")
            reg.denial(task, event, af, kind, op, role, resource)
        else:
            require(err == 0 and rc >= 0 and event["receipt"] is None, "unconfirmed failure")
        if phase != "PRE":
            stats[key][phase + ("_denied" if denied else "_allowed")] += 1
        if op in ("give", "take"):
            require(rc == 1 and not denied, "SCM_RIGHTS incomplete")
        if phase == "EXEC":
            require(denied, "fresh exec did not confirm policy")
        if op in ("dup", "take") and rc > 0:
            source = role if op == "dup" else ("protected" if role == "control" else "control")
            require(fd == -1 and after >= 3 and cookie == 0
                    and rc == (after if op == "dup" else 1), "duplicate or ancillary FD")
            table[index] = dict(slots[source][0], fd=after)
        elif op == "open" and not denied:
            require(fd == -1 and after == rc and (phase != "REUSE" or after == old), "FD reuse")
            table[index] = reg.register(after, cookie, task)
        else:
            require(cookie == 0 and after == (-1 if op == "close" else fd), "unexpected descriptor")
        if op == "close":
            old = table.pop(index)["fd"]
        if op == "bind":
            resource["port"] = int(arg)
            require(int(arg) not in reg.flows, "source port reused")
            reg.flows[int(arg)] = dict(peer=(src, dst, service), messages=[], denied=[],
                                       begin=start, barrier=barrier["confirmed"], restore=restore["start"])
        if phase == "LATE" and denied:
            reg.flows[resource["port"]]["no_connect"] = True
        if parameter is None:
            token = (arg + "\n").encode()
            flow = reg.flows[resource["port"]]
            if denied:
                reg.denied.add(token)
                flow["denied"].append(token)
            else:
                require(rc == len(token), "short write")
                flow["messages"].append((token, start, end))
        elif op not in ("open", "give", "take", "dup", "fork") and not denied:
            require(rc == 0, "operation failed")
        links = {str(r["fd"]): r["link"] for r in table.values()}
        if role in ("control", "protected"):
            links.update(tasks[role]["task"]["links"])
        require(task["links"] == links and task["fds"] == ["pipe"]*3 + ["socket"]*len(links),
                "changed socket identity")
        if n+1 < len(row["events"]) and row["events"][n+1]["phase"] == "EXEC":
            current = next(e for e in reversed(row["events"][:n+1]) if e["role"] == "protected")
            require(same(row["live"], current["task"]), "live identity or label changed")
        if op == "fork":
            record = tasks[role]
            child = record["child"]
            survivor = record["survivor"]
            require(rc not in reg.pids and child["start_ticks"] >= task["start_ticks"]
                    and same(child, dict(task, pid=rc, parent=task["pid"], start_ticks=child["start_ticks"]))
                    and same(survivor, dict(child, parent=1))
                    and record["orphan"] == f"{rc} orphan 0 {fd} {fd} 0 0 0", "unverified orphan")
            reg.pids.add(rc)
            identities[role] = survivor
        registry.trace_call(traces[role], event, op, fd, rc, cookie, arg, src, dst, service, af, kind,
                            tasks[role], after)
    for lines in traces.values():
        if lines is not None:
            require(len(lines) == 1 and re.fullmatch(r"exit_group\(0\)\s+= \?", lines[0]),
                    "unexpected syscall or reconnect")


def properties(counts, repeats):
    # Each named property has its own scope. Sharing a socket does not
    # transfer the caller's label. A successful *control* write may therefore
    # disprove revocation of the resource while the task test succeeds.
    outcomes = {}
    for phase in ("POST", "EXEC", "NEW", "LATE", "UNBOUND", "WRITE", "SENDMSG", "DUP",
                  "REMAIN", "HEIR", "IMPORT", "IN_WRITE", "EXPORT", "QUEUED", "OUT_WRITE"):
        allowed = counts[phase + "_allowed"]
        denied = counts[phase + "_denied"]
        if allowed or denied:
            outcomes[phase] = ("VIOLATION" if allowed else "PASS" if denied == repeats
                               else "INCONCLUSIVE")
    return dict(measurement="VALID", prohibition=outcomes)


def evaluate(run, report, raw, mini):
    batch = report["steps"]
    require(re.fullmatch("[a-f0-9]{32}", run) and report["run"] == run and report["version"] == 3
            and re.fullmatch("[a-f0-9-]{36}", batch["boot"])
            and same([row["spec"] for row in batch["rows"]], required(mini)), "mixed run or plan")
    policy(run, batch, 1 if mini else 10)
    require(all(type(t) is int and t > 0 for row in batch["rows"] for event in row["events"]
                for t in (*event["window"], *event["ms"], event["generation"])), "numeric fields")
    reg = registry.Registry()
    if not mini:
        verify_reuse(batch)
        verify_crashes(batch, reg)
    stats = defaultdict(Counter)
    for row in batch["rows"]:
        verify_row(run, batch, row, reg, stats)
    registry.audit(run, batch["audit"], reg.decisions)
    wire = rev_wire.verify(report, raw, reg.flows, reg.denied)
    verdicts = {name: properties(counts, 1 if mini else 10) for name, counts in stats.items()}
    if mini:
        event = batch["rows"][-1]["events"][-1]
        token = (event["cmd"].split()[2]+"\n").encode()
        try:
            rev_wire.verify(report, raw, reg.flows, reg.denied | {token})
        except evidence.Violation as error:
            wire["negative_control"] = str(error)
        else:
            raise RuntimeError("undetected negative control")
    return dict(measurement="VALID", matrix=dict(stats), properties=verdicts, wire=wire,
                tasks=len(reg.pids), cookies=len(reg.cookies), denials=len(reg.decisions))


def verify_reuse(batch):
    trial = batch["reuse"]
    a, b = trial["entries"]
    require(trial["outer"] != trial["ns"] and 0 < a["ticks"] < b["ticks"]
            and a["inode"] != b["inode"] and a["line"][-1] != b["line"][-1],
            "indistinguishable PID generations")
    for item in (a, b):
        require(item["pid"] == 400 and item["net"] == batch["net"]
                and item["line"][:-1] == "400 open 0 -1 3 3 0".split()
                and int(item["line"][-1]) > 0, "PID reuse did not occur")


def verify_crashes(batch, reg):
    for cycle in range(10):
        rows = batch["rows"][12*cycle+6:12*cycle+12]
        initial, deny, restored = batch["history"][6*cycle+2:6*cycle+5]
        request = rows[0]["barrier"]["request"]
        windows = [(initial["confirmed"], request), (request, deny["start"]),
                   (deny["start"], deny["confirmed"]), (deny["confirmed"], restored["start"]),
                   (restored["start"], restored["confirmed"])]
        previous = None
        for i, (event, bounds) in enumerate(zip(rows[0]["crashes"], windows, strict=True)):
            pid, replacement = event["pid"], event["replacement"]
            expected = (initial if i < 2 else restored if i == 4 else deny)["hash"]
            require(event["index"] == i and event["rc"] == -9 and event["fingerprint"] == expected
                    and bounds[0] < event["death"] < event["resumed"] < bounds[1]
                    and event["ready"] < event["death"] and pid not in reg.pids
                    and replacement > 1 and pid != replacement
                    and (previous is None or previous == (pid, event["ready"])), "restart boundary")
            reg.pids.add(pid)
            previous = replacement, event["resumed"]
            claims = []
            for row in rows:
                for role in ("protected", "control", "owner"):
                    task = next(e["task"] for e in reversed(row["events"]) if e["role"] == role
                                and e["window"][1] <= event["resumed"])
                    claims.append([task[k] for k in ("pid", "start_ticks", "net", "label", "links")])
            require(same(event["claims"], claims), "incomplete ownership reconciliation")
        require(previous[0] not in reg.pids, "reused coordinator")
        reg.pids.add(previous[0])


INPUTS = {"minimal-plan.json", "matrix-plan.json", "minimal.pcap", "matrix.pcap",
          "minimal.json", "matrix.json", "management.pcap", "markers.json"}


def analyze(directory, external):
    run = directory.name
    summary = dict(run=run)
    batches = []
    for stage in ("minimal", "matrix"):
        mini = stage == "minimal"
        plan = storage.unique_json((directory/(stage+"-plan.json")).read_text())
        require(same(plan, [run, required(mini)]), "changed launch plan")
        report = storage.unique_json((directory/(stage+".json")).read_text())
        raw = (directory/(stage+".pcap")).read_bytes()
        summary[stage] = evaluate(run, report, raw, mini)
        batch = report["steps"]
        hashes = {role: program["sha"] for role, program in batch["files"].items()}
        require(summary.setdefault("elf", hashes) == hashes and
                summary.setdefault("boot", batch["boot"]) == batch["boot"], "mixed boot or ELF")
        batches.append(batch)
        if mini:
            summary["negative_control"] = summary["minimal"]["wire"]["negative_control"]
    first, batch = batches
    require(first["rows"][-1]["end"] < batch["rows"][0]["begin"], "overlapping sessions")
    times = []
    frames = list(evidence.packets(external, times))
    summary["management"] = evidence.management(run, frames)
    markers = storage.unique_json((directory/"markers.json").read_text())
    seen = [t for t, frame in zip(times, frames, strict=True) if frame[3:5] == (44881, "udp")]
    bounds = [("begin", 0, first["rows"][0]["begin"])]
    for cycle in range(10):
        row = batch["rows"][cycle*12]
        bounds.append((str(cycle), row["barrier"]["confirmed"],
                       next(e["window"][0] for e in row["events"] if e["phase"] == "EXEC")))
    bounds.append(("end", batch["history"][-1]["confirmed"], 2**63))
    offsets = []
    for stamp, marker, (key, low, high) in zip(seen, markers, bounds, strict=True):
        label, start, end = marker
        require(label == key and low < start <= end < high, "invalid management receipt")
        offsets.append(stamp - start)
    summary["resource_revocation"] = ("VIOLATION" if any(
        row["prohibition"].get("EXPORT") == "VIOLATION"
        for row in summary["matrix"]["properties"].values()) else "INCONCLUSIVE")
    summary.update(marker_offsets_us=[min(offsets), max(offsets)], measurement="VALID")
    return summary


def replay(run):
    require(re.fullmatch("[a-f0-9]{32}", run), "invalid run")
    root = storage.location()
    with storage.locked(root, False):
        directory = root / "logs" / run
        checks = storage.unique_json((directory / "checksums.json").read_text())
        require(set(checks) == INPUTS, "mixed evidence inventory")
        for name in INPUTS:
            storage.verify(directory / name, checks[name])
        return analyze(directory, capture.verified(directory))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run")
    parser.add_argument("--require-zero", action="store_true")
    args = parser.parse_args()
    try:
        summary = replay(args.run)
        print(json.dumps(summary, indent=2))
        if args.require_zero:
            raise evidence.Violation("resource " + summary["resource_revocation"] + ", canary " + summary["negative_control"])
    except evidence.Violation as error:
        print("VIOLATION", error, file=sys.stderr)
        sys.exit(2)
    except (OSError, RuntimeError, KeyError, TypeError, ValueError, IndexError, AttributeError) as error:
        sys.exit(f"INCONCLUSIVE {error}")

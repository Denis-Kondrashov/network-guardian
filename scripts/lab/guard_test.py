"""Exercise the product adapter through the project's restricted observation boot."""
import base64
import json
from pathlib import Path
import sys

import capture
import evidence
import observe
import protocol
import storage
from storage import require

HERE = Path(__file__).parent
INPUTS = ("minimal.json", "minimal.pcap", "matrix.json", "matrix.pcap", "management.pcap")
ORDER = [(4, "udp"), (4, "tcp"), (6, "tcp"), (6, "udp")]


def plan(mini):
    indices = range(1 if mini else 4)
    return ([(i, "open") for i in indices]
            + [(i, phase) for i in indices for phase in ("blocked", "control")]
            + [(4+i, "blocked") for i in indices] + [(i, "recovered") for i in indices])


def vector(run, n, phase):
    version, kind = ORDER[n % 4]
    case, = (row for row in protocol.cases(run, n, phase) if row[:2] == (version, kind))
    src = case[2] if phase != "blocked" else ("192.0.2.4" if version == 4 else "2001:db8:21::4")
    return version, kind, src, protocol.ADDRESSES[version][1], *case[4:]


def verify_reports(rows, counts, final, conflict, busy):
    require([r["operation"] for r in rows] == ["Guard", "Guard", "Inspect", "Inspect", "Inspect", "Revoke"]
            and [r["sequence"] for r in rows] == [1, 1, 2, 3, 1, 3], "bad command sequence")
    first, last = rows[0], rows[-1]
    require(first["pid"] != last["pid"] and first["identity"] and first["namespace"]
            and all(type(r["pid"]) is int and r["pid"] > 1 for r in [*rows, conflict, busy]),
            "no restart")
    require(conflict["operation"] == "Guard" and conflict["plan"] == "UnknownOwner"
            and busy["operation"] == "Revoke" and busy["owner"] is True and busy["resumed"] is True
            and busy["namespace"] == first["namespace"] and busy["plan"] == "Incomplete"
            and all(row["effects"] == [None]*4 for row in (busy, conflict))
            and all(busy[k] == final[k] for k in final), "inconsistent negative checks")
    require(conflict["failure"] == "Conflict" and conflict["state"] == "Unknown"
            and conflict["owner"] is False and conflict["namespace"] == first["namespace"]
            and conflict["core_debt"] is True and conflict["debt"] is True
            and conflict["pid"] not in (first["pid"], last["pid"]), "adopted by name")
    require(busy["failure"] == "Busy" and busy["state"] == "CleanupIncomplete"
            and busy["named"] is True and busy["policy"] is True and busy["loopback"] is False
            and busy["identity"] == first["identity"] and busy["pid"] == last["pid"]
            and busy["sequence"] == 2 and busy["core_debt"] is True and busy["debt"] is True,
            "missing cleanup debt")
    for i, row in enumerate(rows):
        resumed = i >= 4
        require(row["failure"] is None and row["owner"] is True and row["resumed"] is resumed
                and row["id"] == 1 and row["namespace"] == first["namespace"]
                and row["identity"] == first["identity"] and row["effects"] == [None]*4
                and row["core_debt"] is resumed and row["debt"] is resumed
                and row["state"] == ("Partial" if resumed else "Confirmed")
                and row["plan"] == ("Incomplete" if resumed else "Matches")
                and row["pid"] == (last if resumed else first)["pid"]
                and row["loopback"] is (i in (0, 1, 5))
                and row["named"] is (i != 5) and row["policy"] is (None if i == 5 else True),
                f"unconfirmed readback {row}")
        expected = final if resumed else counts if i == 3 else dict(tcp=0, udp=0)
        require(all(row[k] == expected[k] for k in expected), "independent counters disagree")


def evaluate(run, report, pcap, mini):
    require(report["run"] == run and report["version"] == 3, "mixed sessions")
    times = []
    frames = list(evidence.packets(pcap, times))
    evidence.observer_health(report, len(frames))
    result = report["steps"]
    steps, deliveries = result["attempts"], report["deliveries"]
    require(result["receiver_mac"] == ["02:00:00:00:22:07"]*3, "receiver MAC changed")
    require(result["exit"] == [0, 0] and result["removed"] is True
            and result["markers"] == ([] if mini else list(range(10))), "exit or cleanup missing")
    require([(s["cycle"], s["phase"]) for s in steps] == plan(mini), "incomplete attempts")
    guard = result["reports"][0]["identity"]
    control = steps[0]["net"]
    require(guard != control and all(len(net) == 2 and all(type(i) is int and i > 0 for i in net)
                                     for net in (guard, control)), "groups overlap")
    flows, pids, last, delivered = {}, set(), 0, 0
    counts = dict(tcp=0, udp=0)
    checkpoint = None
    for i, step in enumerate(steps):
        n, phase = step["cycle"], step["phase"]
        case = vector(run, n, phase)
        _, kind, src, dst, sport, port, _ = case
        blocked = phase == "blocked"
        start, end = step["window"]
        require(last < start < end and step["pid"] == step["launched"] and step["pid"] not in pids
                and step["uid"] == 61001 and step["unreachable"] == list(protocol.MGMT)
                and step["links"] == ["lo", ("nga" if blocked else "ngl") + run[:10]]
                and step["net"] == (guard if blocked else control)
                and all(r["dev"] in step["links"] and "gateway" not in r
                        and r["dst"] != "default" for r in step["routes"])
                and set(step["results"]) == {str(sport)}
                and {"192.0.2.0/24", "2001:db8:21::/64"} <= {r["dst"] for r in step["routes"]},
                "sender or attempt missing")
        pids.add(step["pid"])
        last = end
        flows[src, dst, sport, port, kind] = i, step
        if blocked:
            evidence.verify_absent(kind, sum(f[:4] == case[2:6] for f in frames),
                                   sum(d[:4] == list(case[2:6]) for d in deliveries))
            if n == 4:
                checkpoint = counts.copy()
            after = step["after"]
            value = step["results"][str(sport)]
            # A successful UDP send alone cannot establish delivery. Without
            # a matching frame or receipt it is an inconclusive refusal test.
            if kind == "tcp" and value == "connected":
                raise evidence.Violation("forbidden TCP connection succeeded")
            require(value in (("eperm", "timeout") if kind == "tcp" else ("eperm",))
                    and step["before"] == counts and type(after[kind]) is int
                    and after[kind] > counts[kind] and (kind == "tcp" or after[kind] == counts[kind]+1)
                    and after == {**counts, kind: after[kind]}, "no matching drop")
            counts = after
        else:
            evidence.verify_case(case, {**step, "counters": {}}, frames, deliveries)
            delivered += 1
    evidence.attribute(frames, times, flows)
    require(len(deliveries) == delivered and len(flows) == len(steps), "unattributed observations")
    verify_reports(result["reports"], checkpoint, counts, result["conflict"], result["busy"])
    return dict(scenarios={k: "PASS" for k in "ABCDEFG"}, controls=delivered,
                blocked=len(steps)-delivered, forbidden_frames=0, forbidden_deliveries=0,
                drops=counts, frames=len(frames), kernel=result["kernel"], sha=result["binary"],
                operations_us=[r["us"] for r in result["reports"]],
                max_rss_kib=max(r["rss_kib"] for r in result["reports"]),
                old_path="NOT TESTED", transport_closed="NOT TESTED", destruction="INCONCLUSIVE")


def experiment(root, identity, session, directory):
    observe.check_network(root, session)
    run = session["run"]
    path = storage.REPO / "target/release/examples/guard_probe"
    binary, sha = base64.b64encode(path.read_bytes()).decode(), storage.digest(path)
    require(len(binary) < 6*1024*1024, "unexpected binary size")
    observe.marker(root, session, "begin")
    for mini, stage in ((True, "minimal"), (False, "matrix")):
        def bundle(name, vm, fault):
            vectors = {(n, phase): vector(run, n, phase) for n, phase in plan(mini)}
            worker = f"VECTORS={vectors!r}\ndef cases(run, n, phase):\n    yield VECTORS[n, phase]\n"
            extra = f"BINARY={binary!r}\nSHA={sha!r}\nMINI={mini}\n" + (HERE / "guard_guest.py").read_text()
            return observe.controller(name, vm, extra=extra, receiver=worker)
        report = observe.trial(root, identity, session, bundle=bundle, cycles=0 if mini else 10)
        raw = base64.b64decode(report.pop("pcap"), validate=True)
        (directory / (stage + ".pcap")).write_bytes(raw)
        storage.atomic(directory / (stage + ".json"), json.dumps(report, indent=2))
        print(stage, "guest", evaluate(run, report, raw, mini), flush=True)
    observe.marker(root, session, "end")
    return sha


def analyze(directory, frames):
    checks = storage.unique_json((directory / "checksums.json").read_text())
    require(checks == {key: storage.digest(directory/key) for key in INPUTS}, "archive changed")
    result = {"management": evidence.management(directory.name, list(evidence.packets(frames)))}
    for stage in ("minimal", "matrix"):
        guest = storage.unique_json((directory / (stage + ".json")).read_text())
        result[stage] = evaluate(directory.name, guest, (directory / (stage + ".pcap")).read_bytes(),
                                 stage == "minimal")
    require(result["minimal"]["sha"] == result["matrix"]["sha"], "mixed binaries")
    return result


def finish(directory, sha, frames):
    storage.atomic(directory / "checksums.json", json.dumps(
        {key: storage.digest(directory/key) for key in INPUTS}, indent=2))
    result = analyze(directory, frames)
    require(result["matrix"]["sha"] == sha, "wrong product binary")
    storage.atomic(directory / "summary.json", json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    import re
    try:
        require(len(sys.argv) == 2 and re.fullmatch("[a-f0-9]{32}", sys.argv[1]), "expected run ID")
        folder = storage.location() / "logs" / sys.argv[1]
        print(json.dumps(analyze(folder, capture.verified(folder)), indent=2))
    except evidence.Violation as exc:
        print("VIOLATION", exc, file=sys.stderr)
        sys.exit(2)
    except (ValueError, RuntimeError, OSError, KeyError, TypeError, IndexError, AttributeError) as exc:
        sys.exit(f"INCONCLUSIVE {exc}")

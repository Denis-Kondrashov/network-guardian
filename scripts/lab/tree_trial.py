"""Controlled process groups through the existing restricted observation boot."""
import base64
import json
from pathlib import Path
import re
import sys

import capture
import evidence
import observe
import storage
from storage import require

HERE = Path(__file__).parent
INPUTS = ("guest.json", "management.pcap")


def experiment(root, identity, session, directory, *, applications=False, paths=False):
    observe.check_network(root, session)
    binaries, digest = {}, {}
    for name in ("tree_probe", "tree_leaf"):
        path = storage.REPO / "target/release/examples" / name
        require(0 < path.stat().st_size < 3*1024*1024, "unexpected executable size")
        binaries[name] = base64.b64encode(path.read_bytes()).decode()
        digest[name] = storage.digest(path)

    def bundle(run, vm, fault):
        extra = f"APPS={applications!r}\nPATHS={paths!r}\nBINARIES={binaries!r}\nSHA={digest!r}\n"
        if paths:
            extra += (HERE/"path_guest.py").read_text() + "\n"
        extra += (HERE/"tree_guest.py").read_text()
        return observe.controller(run, vm, extra=extra)

    observe.marker(root, session, "begin")
    report = observe.trial(root, identity, session, bundle=bundle)
    storage.atomic(directory / "guest.json", json.dumps(report, indent=2))
    observe.marker(root, session, "end")
    return digest


def analyze(directory, frames, evaluator=None):
    checks = storage.unique_json((directory/"checksums.json").read_text())
    require(checks == {key: storage.digest(directory/key) for key in INPUTS}, "archive changed")
    management = evidence.management(directory.name, list(evidence.packets(frames)))
    guest = storage.unique_json((directory/"guest.json").read_text())
    return dict(management=management, **(evaluator or evaluate)(directory.name, guest))


def finish(directory, digest, frames, evaluator=None):
    storage.atomic(directory / "checksums.json", json.dumps(
        {key: storage.digest(directory/key) for key in INPUTS}, indent=2))
    result = analyze(directory, frames, evaluator)
    require(result["sha"] == digest, "wrong product binaries")
    storage.atomic(directory / "summary.json", json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def numbers(value, size):
    return isinstance(value, list) and len(value) == size and all(type(i) is int and i > 0 for i in value)


def key(g):
    return tuple(g[k] for k in ("group", "route", "generation", "binding", "cg", "net", "name"))


def guard(g, cleaned=False):
    require(g["guard"] == dict(state="Partial" if cleaned else "Confirmed",
                                debt=cleaned, effects=[None]*4)
            and g["debt"] is cleaned and type(g["work"]) is int and g["work"] > 0,
            "unattributed guard or invented effects")


def live(run, g, os_view, manager, *, gate=False):
    pid = g["group"][0]
    require(numbers(g["group"], 3) and numbers(g["cg"], 2) and g["generation"] == 1
            and g["cg"] == os_view["cg"] and os_view["root_gone"] is (g["root_exit"] is True)
            and os_view["populated"] == str(int(bool(g["members"]))), "ambiguous membership")
    if gate:
        require(g["net"] is None and g["guard"] is None and g["work"] is None
                and g["name"] is None and g["phase"] == "Reserved", "unexpected gate")
    else:
        guard(g)
        name = "ngg-" + run + "".join(f"-{n:x}" for n in
            (ord(g["route"]), g["generation"], *g["group"], g["binding"]))
        require(numbers(g["net"], 2) and os_view["net"] == g["net"] and g["name"] == name
                and os_view["drop"] is True and os_view["links"] == ["lo"], "unverified guard")
    tasks = {t["pid"]: t for t in os_view["members"]}
    require(len(tasks) == len(os_view["members"]) == len(g["members"])
            and set(tasks) == {i[0] for i, _ in g["members"]}
            and g["descendants"] == len(tasks) - int(pid in tasks)
            and (pid in tasks) is (g["root_exit"] is None), "membership disagreement")
    for (identity, exe) in g["members"]:
        t = tasks[identity[0]]
        require(numbers(identity, 3) and t["ticks"] == identity[1] and t["exe"] == exe
                and t["cgroup"] == f"0::/system.slice/ngtree-{run}.service/ng-{pid}"
                and t["state"] in ("R", "S") and t["threads"] == 1
                and (t["pid"] != pid or (identity == g["group"] and t["parent"] == manager["pid"])),
                "unverified process")
        if gate:
            require(t["uid"] == [0]*4 and t["net"] == manager["net"], "bad bootstrap")
        else:
            require(numbers(t["net"], 2) and len(t["caps"]) == 5, "missing authority data")
            if (t["net"] != g["net"] or t["net"] == manager["net"] or t["uid"] != [61001]*4
                    or t["gid"] != [61001]*4 or t["groups"] or t["caps"] != [0]*5 or t["nnp"] != 1):
                raise evidence.Violation("wrong helper environment")


def cleaned(before, after, os_view, success=True):
    require(key(before) == key(after) and after["phase"] == "Cleaned" and after["cleanup"] is True
            and after["members"] == [] and after["root_exit"] is success and after["descendants"] == 0
            and before["started"] is after["started"]
            and os_view == dict(removed=True, root_gone=True), "cleanup unconfirmed")
    if after["net"] is None:
        require(after["guard"] is None and after["debt"] is False and after["work"] is None,
                "unexpected policy")
    else:
        guard(after, True)
        require(after["work"] > before["work"], "stale cleanup")


def startup(run, row, exe):
    tests = ["unbound", "cancelled", "early", "stale"]
    require([r["test"] for r in row["failures"]] == tests
            and [p["check"] for p in row["checks"]] == tests, "missing failure case")
    for i, (p, r, view) in enumerate(zip(row["checks"], row["failures"], row["os"], strict=True)):
        s, before, after = p["snapshot"], r["before"], r["after"]
        gate = i in (0, 2)
        live(run, s, p["os"], row["manager"], gate=gate)
        require(s["binding"] == 11+i and s["route"] == "A" and s["members"] == [[s["group"], exe]]
                and s["phase"] == ("Reserved" if gate else "Starting") and s["started"] is False
                and s["root_exit"] is None and key(s) == key(before) and s["work"] == before["work"]
                and before["phase"] == ("Unknown", "Starting", "Empty", "Unknown")[i],
                "unverified launch failure")
        if before["started"] is True or after["started"] is True:
            raise evidence.Violation("work started despite launch failure")
        require(before["started"] is False and (i != 2 or before["root_exit"] is False),
                "missing launch status")
        cleaned(before, after, view, i != 2)


def evaluate(run, guest):
    rows, manager, files = guest["records"], guest["manager"], guest["files"]
    require(guest["run"] == run and guest["delegated"] is True and len(rows) == 10
            and [r["case"] for r in rows] == list("ABCDEFGHIJ"), "missing or mixed scenario")
    probe, leaf = files["tree_probe"], files["tree_leaf"]
    require(numbers(probe, 2) and numbers(leaf, 2) and probe != leaf
            and all(re.fullmatch("[a-f0-9]{64}", guest["sha"][b]) for b in ("tree_probe", "tree_leaf")),
            "missing binary identities")
    for r in rows:
        m = r["manager"]
        require(m["pid"] == manager and m["ticks"] == rows[0]["manager"]["ticks"]
                and m["exe"] == probe and m["threads"] == 4 and m["rss"] > 0
                and m["cgroup"] == f"0::/system.slice/ngtree-{run}.service", "manager changed")
    first, controls = rows[0]["main"], rows[0]["controls"]
    groups = [first, *controls]
    require([(g["route"], g["binding"]) for g in groups] == [("A", 7), ("A", 8), ("B", 9)]
            and all(len({tuple(g[k]) for g in groups}) == 3 for k in ("group", "cg", "net")),
            "overlapping groups")
    root = [first["group"], probe]
    child = rows[1]["main"]["members"][1][0]
    nested = rows[3]["main"]["members"][2][0]
    post = [child, leaf]
    descendants = [post, [nested, probe]]
    expected = [[root], [root, [child, probe]], [root, post], [root, *descendants],
                descendants, descendants, descendants]
    for i, r in enumerate(rows[:8]):
        g = r["main"]
        require(r["controls"] == controls and len(r["os"]) == 3, "neighbor changed")
        for ctrl, view in zip(controls, r["os"][1:], strict=True):
            require(ctrl["members"] == [[ctrl["group"], probe]] and ctrl["phase"] == "Running"
                    and ctrl["started"] is True and ctrl["cleanup"] is False, "neighbor not running")
            live(run, ctrl, view, r["manager"])
        require(key(first) == key(g) and g["started"] is True, "group switched")
        if i == 7:
            break
        live(run, g, r["os"][0], r["manager"])
        require(g["members"] == expected[i] and g["root_exit"] is (None if i < 4 else True)
                and g["phase"] == (["Running"]*4+["Descendants"]*2+["CleanupPending"])[i]
                and g["cleanup"] is (i == 6), "wrong lifecycle")
        parents = {p["pid"]: p["parent"] for p in r["os"][0]["members"]}
        if i:
            require((parents[child[0]] == first["group"][0]) is (i < 4), "parent did not change")
        if i >= 3:
            require(parents[nested[0]] == child[0], "wrong nested parent")
    sequence = [r["main"]["work"] for r in rows[:7]]
    require(all(a < b for a, b in zip(sequence[:3], sequence[1:4]))
            and len(set(sequence[3:])) == 1 and rows[6]["extra"]["busy"] is True,
            "wrong inspection sequence or early cleanup")
    h, model, failure = rows[7:]
    checkpoint, = h["checks"]
    empty = checkpoint["snapshot"]
    require(checkpoint["check"] == "empty" and empty == h["extra"]["empty"]
            and empty["phase"] == "Empty" and empty["members"] == [] and empty["root_exit"] is True
            and empty["started"] is True and empty["work"] == sequence[-1], "missing empty observation")
    live(run, empty, checkpoint["os"], h["manager"])
    cleaned(empty, h["main"], h["os"][0])
    for prior, final, view in zip(controls, model["controls"], model["os"], strict=True):
        cleaned(prior, final, view)
    old, new = model["model"]
    require(numbers(old, 3) and numbers(new, 3) and old[0] == new[0] and old[1] != new[1]
            and old[2] < new[2] and model["routes"] == ["A", "B"] and model["rejected"] is True,
            "missing model PID reuse")
    startup(run, failure, probe)
    require(guest["remains"] == dict(processes=0, service=0, folder=0, owners=0, names=0),
            "unresolved cleanup")
    metrics = {k: v for row in rows[:8] for k, v in (row["extra"] or {}).items()
               if k.endswith("_us") or k in ("idle_ticks", "executors")}
    require(metrics["executors"] == 2 and metrics["idle_ticks"] >= 0 and guest["hz"] > 0
            and all(metrics[k+"_us"] > 0 for k in
                    ("prepare", "arm", "launch", "membership", "root_exit", "last_exit", "idle")),
            "incomplete metrics")
    metrics.update(threads=rows[3]["manager"]["threads"],
                   manager_rss_kib=max(r["manager"]["rss"] for r in rows),
                   helpers_rss_kib=sum(t["rss"] for v in rows[3]["os"] for t in v["members"]),
                   idle_cpu_percent=round(1e8*metrics["idle_ticks"]/guest["hz"]/metrics["idle_us"], 2))
    return dict(sha=guest["sha"], kernel=guest["kernel"], remains=guest["remains"], metrics=metrics,
                scenarios={k: "PASS" for k in "ABCDEFGHIJ"}, pid_reuse_os="NOT TESTED",
                destruction="INCONCLUSIVE", transport="NOT TESTED")


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 2 and re.fullmatch("[a-f0-9]{32}", sys.argv[1]), "expected run ID")
        folder = storage.location() / "logs" / sys.argv[1]
        print(json.dumps(analyze(folder, capture.verified(folder)), indent=2))
    except evidence.Violation as exc:
        print("VIOLATION", exc, file=sys.stderr)
        sys.exit(2)
    except (ValueError, RuntimeError, OSError, KeyError, TypeError, IndexError, AttributeError) as exc:
        sys.exit(f"INCONCLUSIVE {exc}")

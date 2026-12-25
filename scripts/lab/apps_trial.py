"""Integrated application session in the existing disposable tree harness."""
import tree_trial as tree
from storage import require


def experiment(root, identity, session, directory):
    return tree.experiment(root, identity, session, directory, applications=True)


def finish(directory, digest, frames):
    return tree.finish(directory, digest, frames, evaluate)


def metrics(row, hz):
    idle = row["idle"]
    seconds = idle["ns"]/1e9
    pids = [row["manager"]["pid"], *row["engines"], *(g["group"][0] for g in row["groups"])]
    require(seconds >= 20 and hz > 0 and len(row["engines"]) == 2 and len(set(pids)) == len(pids)
            and type(idle["wakeups"]) is int and idle["wakeups"] >= 0, "incomplete idle window")
    result = dict(seconds=round(seconds, 3), service_wakes=idle["wakeups"])
    for pid, a, b in zip(pids, idle["before"], idle["after"], strict=True):
        require(a["pid"] == b["pid"] == pid and a["birth"] == b["birth"] > 0
                and b["cpu"] >= a["cpu"] >= 0 and b["switches"] >= a["switches"]
                and min(a["rss"], b["rss"]) > 0, "idle process changed")
    for label, part in [("controller", slice(1)), ("engines", slice(1, 3)), ("trees", slice(3, None))]:
        before, after = idle["before"][part], idle["after"][part]
        ticks = sum(b["cpu"]-a["cpu"] for a, b in zip(before, after))
        switches = sum(b["switches"]-a["switches"] for a, b in zip(before, after))
        result[label] = dict(ticks=ticks, cpu_percent=round(100*ticks/hz/seconds, 3),
                             switches_per_sec=round(switches/seconds, 2),
                             rss_kib=sum(b["rss"] for b in after))
    return result


def evaluate(run, guest):
    rows, files = guest["records"], guest["files"]
    require(guest["run"] == run and guest["delegated"] is True
            and [r["case"] for r in rows] == list(range(10))
            and [len(r["groups"]) for r in rows] == [0, 1, 2, 3, 3, 3, 3, 3, 4, 4],
            "missing application checkpoint")
    probe, leaf = files["tree_probe"], files["tree_leaf"]
    require(probe != leaf and tree.numbers(probe, 2) and tree.numbers(leaf, 2), "wrong fixture")
    first = rows[3]["groups"][0]
    child = rows[4]["groups"][0]["members"][1][0]
    nested = rows[5]["groups"][0]["members"][2][0]
    root = [first["group"], probe]
    descendants = [[child, leaf], [nested, probe]]
    keys = [tree.key(g) for g in rows[8]["groups"]]
    require(all(len({tuple(g[k]) for g in rows[8]["groups"]}) == 4 for k in ("group", "cg", "net"))
            and [r["revision"] for r in rows] == [5]*7 + [7, 12, 12]
            and [(a["id"], a["assignment"]["desired"]) for a in rows[0]["cli"]["applications"]]
            == [(1, {"Strict": 1}), (2, {"Strict": 2})], "profile or identities disagree")
    for n, row in enumerate(rows):
        m = row["manager"]
        require(m["pid"] == guest["manager"] and m["ticks"] == rows[0]["manager"]["ticks"]
                and m["exe"] == probe and m["cgroup"] == f"0::/system.slice/ngtree-{run}.service"
                and row["cli"]["revision"] == row["revision"], "controller or revision changed")
        for j, (g, view) in enumerate(zip(row["groups"], row["os"], strict=True)):
            require(tree.key(g) == keys[j] and g["app"] == [1, 1, 2, 1][j]
                    and g["route"] == "AABB"[j] and g["started"] is True, "group moved")
            if n == 9 and j == 0:
                tree.cleaned(rows[8]["groups"][0], g, view)
                continue
            tree.live(run, g, view, m)
            require(g["assignment"]["observed"] == {"Route": 1 if j < 2 else 2}, "wrong assignment")
            if j:
                require(g["members"] == [[g["group"], leaf if j == 2 else probe]]
                        and g["phase"] == "Running" and g["work"] == rows[8]["groups"][j]["work"],
                        "neighbor changed")
            else:
                expected = [[root]]*4 + [[root, [child, probe]], [root, *descendants]] + [descendants]*3
                require(g["members"] == expected[n] and g["root_exit"] is (True if n >= 6 else None)
                        and row["cli"]["groups"][0]["assignment"] == g["assignment"], "lost tree")
                if n >= 5:
                    parents = {p["pid"]: p["parent"] for p in view["members"]}
                    require(parents[nested[0]] == child[0] and
                            (parents[child[0]] == first["group"][0]) is (n == 5), "wrong ancestry")
    require(rows[7]["groups"][0]["display"] == "Studio" and rows[7]["groups"][0]["route_name"] == "Europe"
            and rows[7]["groups"][0]["assignment"]["state"] == "Matches", "rename changed binding")
    changed = rows[8]["extra"]
    for a, desired in [(changed["moved"], {"Strict": 2}), (changed["offline"], {"RouteDisabled": 2}),
                       (changed["disabled"], "RuleDisabled"), (rows[8]["groups"][0]["assignment"], "Removed")]:
        require(a["desired"] == desired and a["observed"] == {"Route": 1}
                and a["state"] == "PendingControlledRestart", "uncontrolled transition")
    require(changed["pending"]["groups"][0]["assignment"] == changed["moved"]
            and changed["pending"]["groups"][0]["revision"] == 8
            and rows[8]["groups"][0]["phase"] == "CleanupPending" and
            rows[9]["extra"]["empty"]["members"] == [] and
            guest["remains"] == dict(processes=0, service=0, folder=0, owners=0, names=0), "cleanup failed")
    return dict(sha=guest["sha"], kernel=guest["kernel"], remains=guest["remains"], hz=guest["hz"],
                idle=[metrics(r, guest["hz"]) for r in rows[:4]], tree=[first["group"], child, nested],
                start_us=rows[1]["extra"]["start_us"], root_exit_us=rows[6]["extra"]["root_exit_us"],
                last_exit_us=rows[9]["extra"]["last_exit_us"], guard_debt=True, transport="NOT TESTED")

"""Correlate the two exact launches, controller, peer log and loopback captures."""
import base64
import json
import re
import struct
import sys

import apps_trial
import capture
import evidence
import storage
import tree_trial as tree
from storage import require


def experiment(root, identity, session, directory):
    return tree.experiment(root, identity, session, directory, applications=True, paths=True)


def finish(directory, digest, frames):
    return tree.finish(directory, digest, frames, evaluate)


def packets(observer):
    raw = base64.b64decode(observer["pcap"], validate=True)
    require(observer["complete"] is True, "observer incomplete")
    if len(raw) == 24:
        require(struct.unpack("<IHHIIII", raw)[:3] == (0xa1b2c3d4, 2, 4)
                and struct.unpack_from("<I", raw, 20)[0] == 1, "invalid empty capture")
        frames = []
    else:
        frames = list(evidence.packets(raw))
    for label, expected in (("captured", len(frames)), ("dropped by kernel", 0)):
        require(re.findall(r"^(\d+) packets? "+label+"$", observer["stats"], re.M) == [str(expected)],
                "lost capture data")
    received = re.findall(r"^(\d+) packets? received by filter$", observer["stats"], re.M)
    require(len(received) == 1 and int(received[0]) in (len(frames), 2*len(frames)),
            "unexpected loopback filter count")
    return frames


def path(row, j):
    return row["cli"]["groups"][j]["local_path"]


def check_direct(rows, captures):
    for n, row in enumerate(rows):
        attempts = row["extra"].get("direct", [])
        if 0 in attempts:
            raise evidence.Violation("direct send succeeded")
        require(attempts == {1: [1, 1], 4: [1], 6: [1]}.get(n, []), "missing sendto/EPERM")
    require(len(captures)==2, "missing group capture")
    for j, observer in enumerate(captures):
        require(observer["name"] == rows[0]["groups"][j]["name"], "wrong capture namespace")
        if packets(observer) or observer["events"]:
            raise evidence.Violation("direct packet or delivery")
        for n, row in enumerate(rows[:7 if j == 0 else 9]):
            count = int(n >= 1) + (int(n >= 4)+int(n >= 6) if j == 0 else 0)
            require(row["os"][j]["drops"] == [0, count], "unexpected DROP count")


def check_wire(run, observer):
    require(observer["name"] is None, "wrong receiver namespace")
    frames = packets(observer)
    streams, closes, writes, replies = {}, {}, {}, {}
    udp = []
    for src, dst, sport, dport, proto, flags, payload in frames:
        require(src == dst == "127.0.0.1", "unexpected local address")
        if proto == "udp":
            require(dport == 24002, "unexpected datagram")
            udp.append(payload.hex())
            continue
        require(proto == "tcp" and (sport == 24001) != (dport == 24001)
                and not flags & 4, "unexpected stream or reset")
        outgoing = dport == 24001
        port = sport if outgoing else dport
        if flags & 2 and outgoing:
            require(port not in writes, "connection replaced")
            writes[port], replies[port], streams[port] = b"", b"", []
        if flags & 1:
            closes.setdefault(port, set()).add(outgoing)
        if outgoing:
            writes[port] += payload
        else:
            replies[port] += payload
    events = observer["events"]
    opened = [event[1] for event in events if event[0] == "open"]
    require(opened == list(writes) and len(opened) == 5 and set(closes) == set(opened)
            and all(s == {False, True} for s in closes.values()), "unconfirmed TCP lifetime")
    ended = {}
    for action, port, *data in events:
        if action == "frame":
            require(port not in ended and len(data) == 1, "late or ambiguous frame")
            streams[port].append(bytes.fromhex(data[0]))
        elif action in ("eof", "cut"):
            require(port not in ended and not data, "ambiguous closure")
            ended[port] = action
        else:
            require(action in ("open", "udp"), "unexpected receiver event")
    control = [struct.pack("!cQQIQ", b"C", 0, n, 0, 0) for n in (1, 2)]
    require(udp == [f.hex() for f in control] == [e[1] for e in events if e[0] == "udp"]
            and streams[opened[0]] == control[:1] and streams[opened[-1]] == control[1:],
            "missing control")
    require([ended[p] for p in opened] == ["eof", "cut", "eof", "eof", "eof"], "wrong cut")
    for port in opened:
        data = streams[port]
        require(writes[port] == b"".join(data) and replies[port][:32] == run.encode()
                and replies[port][36:] == b"".join(b"K"+f for f in data),
                "wire/receiver mismatch")
    require(all(len(f) == 29 for data in streams.values() for f in data), "partial receiver frame")
    return {p: [struct.unpack("!cQQIQ", f) for f in streams[p]] for p in opened[1:-1]}, len(frames)


def correlate(rows, streams):
    a, b, recovered = [path(rows[n], j)["port"] for n, j in [(1, 0), (2, 1), (5, 0)]]
    require(list(streams) == [a, b, recovered], "new or misattributed TCP connection")
    for port, j, kinds, points in [(a, 0, b"PPDD", [2, 3]), (b, 1, b"PPDDDPD", [2, 4, 6, 8]),
                                   (recovered, 0, b"PPD", [5])]:
        frames = streams[port]
        require(b"".join(f[0] for f in frames) == kinds and all(f[1] == j+1 for f in frames)
                and all(f[3:] == (0, 0) for f in frames if f[0] == b"P")
                and [f[2] for f in frames] == sorted(set(f[2] for f in frames)),
                "wrong path protocol")
        data = [f for f in frames if f[0] == b"D"]
        for i, (frame, n) in enumerate(zip(data, points, strict=True)):
            snapshot = path(rows[n], j)
            member = rows[n]["groups"][j]["members"][0][0]
            seq = i+1 if j else (2 if n == 5 else 1)
            require(frame[2:] == (snapshot["work"], member[0], seq)
                    and snapshot["delivery"] == dict(member=dict(pid=member[0], start_ticks=member[1],
                        generation=member[2]), work=frame[2], flow=snapshot["flow"]),
                    "unconfirmed member delivery")
    require(streams[b][-2][2] == path(rows[7], 1)["work"] and
            streams[a][0][2] == path(rows[1], 0)["work"], "wrong probe sequence")


def evaluate(run, guest):
    rows = guest["records"]
    require(guest["run"] == run and guest["delegated"] is True and [r["case"] for r in rows] == list(range(10))
            and len(guest["captures"]) == 3 and len(guest["sha"]) == 2, "missing checkpoints")
    first = rows[0]
    roots = first["groups"]
    probe, leaf = guest["files"]["tree_probe"], guest["files"]["tree_leaf"]
    require(len(roots) == 2 and all(roots[0][k] != roots[1][k] for k in ("group", "cg", "net"))
            and len(set(first["engines"])) == 2 and probe != leaf and
            first["extra"]["early"] == "Group(WrongPhase)" and rows[4]["extra"]["loss"] == "Unavailable",
            "missing startup or failure evidence")
    child = rows[3]["groups"][0]["members"][0][0]
    phases = [("Unprepared", "Prepared", "Permitted", "Permitted", "Unavailable",
               "Permitted", "Revoked", "Revoked", "Revoked", "Revoked"),
              ("Unprepared", "Unprepared", *["Permitted"]*7, "Revoked")]
    for n, row in enumerate(rows):
        m = row["manager"]
        require(m["pid"] == guest["manager"] and m["exe"] == probe and m["ticks"] == first["manager"]["ticks"]
                and row["engines"] == first["engines"] and row["engine_ticks"] == first["engine_ticks"]
                and row["revision"] == row["cli"]["revision"] == 5 and len(row["groups"]) == 2,
                "controller or engine changed")
        for j, (g, view) in enumerate(zip(row["groups"], row["os"], strict=True)):
            p = path(row, j)
            cli = row["cli"]["groups"][j]
            require(cli["registered"] is (g["phase"] != "Cleaned") and cli["application_id"] == g["app"]
                    and cli["phase"] == g["phase"] and cli["assignment"] == g["assignment"]
                    and cli["guard_debt"] is g["debt"] and cli["guard"] == g["guard"]["state"]
                    and cli["cleanup_pending"] is (g["debt"] or p["outstanding"] > 0),
                    "group view disagreement")
            require(tree.key(g) == tree.key(roots[j]) and g["app"] == g["binding"] == j+1
                    and g["route"] == "AB"[j] and p["phase"] == phases[j][n]
                    and p["permitted"] is (p["phase"] == "Permitted")
                    and (p["delivery"] is not None) is p["permitted"]
                    and p["outstanding"] == (int(n >= 9) if j else int(n >= 4)+int(n >= 6)),
                    "wrong assignment, permission or debt")
            if p["permitted"] or p["phase"] == "Prepared":
                require(p["revision"] == 5 and p["engine_generation"] == 1 and p["engine_resource"] > 0
                        and p["flow"] > 0 and p["port"] > 0 and p["work"] == g["work"],
                        "unverified channel")
            if p["phase"] == "Revoked":
                require(p["shutdown"] is True and p["port"] is None, "shutdown missing")
            if n >= (9 if j else 7):
                tree.cleaned(roots[j] if j else rows[6]["groups"][0], g, view)
                continue
            tree.live(run, g, view, m)
            if j or n:
                require(g["assignment"]["observed"] == {"Route": j+1}
                        and g["assignment"]["desired"] == {"Strict": j+1} and g["started"] is True,
                        "lost assignment")
            if j:
                require(g["members"] == [[g["group"], leaf]] and g["phase"] == "Running", "B changed")
                if n >= 2:
                    require(all(p[k] == path(rows[2], j)[k] for k in
                            ("flow", "engine_resource", "engine_generation", "port")), "B replaced")
            elif n >= 3:
                require(g["phase"] == "Descendants" and g["members"] == [[child, leaf]]
                        and view["members"][0]["parent"] != g["group"][0], "lost descendant")
            else:
                require(g["members"] == [[g["group"], probe]] and g["phase"] == ("Running" if n else "Starting")
                        and g["started"] is bool(n), "unexpected launch")
    require(path(rows[5], 0)["flow"] != path(rows[3], 0)["flow"], "reused lost flow")
    check_direct(rows, guest["captures"][:2])
    streams, count = check_wire(run, guest["captures"][2])
    correlate(rows, streams)
    require(guest["remains"] == dict(processes=0, service=0, folder=0, owners=0, names=0), "cleanup")
    timing = {k: v for row in rows for k, v in row["extra"].items() if k.endswith("_us")}
    require(set(timing) == {"prepare_us", "permit_us", "detect_us", "revoke_us"}
            and all(v > 0 for v in timing.values()), "missing times")
    return dict(sha=guest["sha"], kernel=guest["kernel"], remains=guest["remains"], metrics=timing,
                idle=apps_trial.metrics(rows[2], guest["hz"]), roots=[g["group"] for g in roots], child=child,
                local_frames=count, ports=list(streams), deliveries=[3, 4], direct_drops=[3, 1],
                broker="PASS", neighbor="PASS", named_cleanup="PASS", guard_debt=True,
                old_shared_resources="INCONCLUSIVE", destruction="INCONCLUSIVE")


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 2 and re.fullmatch("[0-9a-f]{32}", sys.argv[1]), "expected run ID")
        folder = storage.location()/"logs"/sys.argv[1]
        print(json.dumps(tree.analyze(folder, capture.verified(folder), evaluate), indent=2))
    except evidence.Violation as exc:
        sys.exit(f"VIOLATION {exc}")
    except (ValueError, RuntimeError, OSError, KeyError, IndexError, TypeError, struct.error) as exc:
        sys.exit(f"INCONCLUSIVE {exc}")

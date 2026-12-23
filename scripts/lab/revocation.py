"""Host side of the live socket experiment."""
import base64
import json
from pathlib import Path

import enforcement
import observe
import rev_evidence
import storage

HERE = Path(__file__).parent


def plan(mini):
    if not mini:
        rows = []
        for cycle in range(10):
            for name in "AB":
                for af in (4, 6):
                    for mode in ("udp", "connected", "tcp"):
                        rows.append([cycle, name, af, mode, 25000+10*len(rows)])
        return rows
    return [[0, "A", 4, "udp", 19000], [0, "B", 4, "udp", 19010]]


def bundle_for(binaries, mini):
    def bundle(run, vm, fault):
        endpoints = [(4, "192.0.2.2", "udp", 24002)]
        if not mini:
            endpoints = [(af, host, mode, port)
                         for af, host in [(4, "192.0.2.2"), (6, "2001:db8:21::2")]
                         for mode, port in [("tcp", 24001), ("udp", 24002)]]
        extra = f"BINARIES={binaries!r}\nPLAN={plan(mini)!r}\nMINI={mini}\n"
        extra += f"PID_TRIAL={(HERE / 'rev_pid.py').read_text()!r}\n"
        extra += f"COORDINATOR={(HERE / 'rev_coordinator.py').read_text()!r}\n"
        for name in ("app_armor", "probe_identity", "rev_policy", "rev_guest"):
            extra += (HERE / (name + ".py")).read_text() + "\n"
        return observe.controller(run, vm, extra=extra, receiver=f"ENDPOINTS={endpoints!r}\n",
                                  worker_source=(HERE / "rev_receiver.py").read_text())
    return bundle


def experiment(root, identity, session, directory):
    observe.check_network(root, session)
    run = session["run"]
    binaries = enforcement.build("rev_probe.c")
    markers = [observe.marker(root, session, "begin")]
    for mini, stage in [(True, "minimal"), (False, "matrix")]:
        required = rev_evidence.required(mini)
        storage.require(plan(mini) == required, "incomplete plan")
        storage.atomic(directory / (stage + "-plan.json"), json.dumps([run, required]))
        report = observe.trial(root, identity, session, bundle=bundle_for(binaries, mini),
                               cycles=0 if mini else 10, markers=markers)
        raw = base64.b64decode(report.pop("pcap"), validate=True)
        (directory / (stage + ".pcap")).write_bytes(raw)
        storage.atomic(directory / (stage + ".json"), json.dumps(report, indent=2))
        if mini:
            print("UDP IPv4", rev_evidence.evaluate(run, report, raw, True), flush=True)
    markers.append(observe.marker(root, session, "end"))
    storage.atomic(directory / "markers.json", json.dumps(markers))
    return {role: value[1] for role, value in binaries.items()}


def finish(directory, hashes, frames):
    storage.atomic(directory / "checksums.json", json.dumps(
        {key: storage.digest(directory / key) for key in sorted(rev_evidence.INPUTS)}, indent=2))
    summary = rev_evidence.analyze(directory, frames)
    storage.require(summary["elf"] == hashes, "host ELF mismatch")
    storage.atomic(directory / "summary.json", json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    print("Measurement", summary["measurement"], "resource revocation", summary["resource_revocation"])

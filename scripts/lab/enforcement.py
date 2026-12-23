"""Host side of the mandatory application experiment."""
import base64
import json
from pathlib import Path
import subprocess
import tempfile

import app_evidence
import app_plan
import observe
import storage

HERE = Path(__file__).parent


def build(source="probe.c"):
    binaries = {}
    with tempfile.TemporaryDirectory() as tmp:
        for role in app_plan.PROGRAMS:
            path = Path(tmp) / role
            subprocess.run(["cc", "-std=c11", "-D_GNU_SOURCE", "-O2", "-Wall", "-Wextra",
                            "-Werror", f'-DPROGRAM="{role}"', HERE / source, "-o", path],
                           check=True, timeout=15)
            binaries[role] = [base64.b64encode(path.read_bytes()).decode(), storage.digest(path)]
    return binaries


def bundle_for(session, binaries, minimal):
    def bundle(name, vm, fault):
        plan = [] if fault else list(app_plan.plan(name, minimal))
        extra = (f"SESSION={session!r}\nBINARIES={binaries!r}\nPLAN={plan!r}\nMINIMAL={minimal}\n"
                 + (HERE / "app_armor.py").read_text() + "\n" + (HERE / "probe_identity.py").read_text()
                 + (HERE / "app_guest.py").read_text())
        return observe.controller(name, vm, fault, extra=extra,
                                  receiver=f"ENDPOINTS={app_plan.endpoints(minimal)!r}\n")
    return bundle


def experiment(root, identity, session, directory):
    observe.check_network(root, session)
    run = session["run"]
    binaries = build()
    markers = [observe.marker(root, session, "begin")]
    for minimal, stage in [(True, "minimal"), (False, "matrix")]:
        bundle = bundle_for(run, binaries, minimal)
        if not minimal:
            faults = {kind: observe.trial(root, identity, session, kind, bundle=bundle)
                      for kind in ("timeout", "disconnect")}
        report = observe.trial(root, identity, session, bundle=bundle, cycles=0 if minimal else 10,
                               markers=markers)
        if not minimal:
            report["faults"] = faults
            markers.append(observe.marker(root, session, "end"))
            report["markers"] = markers
        raw = base64.b64decode(report.pop("pcap"), validate=True)
        (directory / (stage + ".pcap")).write_bytes(raw)
        storage.atomic(directory / (stage + ".json"), json.dumps(report, indent=2))
        if minimal:
            print("Минимальный UDP", app_evidence.evaluate(run, report, raw, True), flush=True)
    return {role: value[1] for role, value in binaries.items()}


def finish(directory, hashes, frames):
    checks = {name: storage.digest(directory / name) for name in app_evidence.INPUTS}
    storage.atomic(directory / "checksums.json", json.dumps(checks, indent=2))
    summary = app_evidence.analyze(directory, frames)
    storage.require(summary["elf"] == hashes, "Wrong host build")
    storage.atomic(directory / "summary.json", json.dumps(summary, indent=2))
    print("PASS", json.dumps(summary, indent=2))

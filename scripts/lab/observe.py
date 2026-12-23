"""One restricted KVM boot on an expendable child of the current work disk."""
import base64
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import tempfile
import time
import uuid

import capture
import guest
import machine
import storage
from storage import GIB, atomic, digest, layer, require, space


def session_state(root, normal):
    live = json.loads((root / "runtime/observation.json").read_text())
    require(re.fullmatch("[0-9a-f]{32}", live["run"]) and live["id"] == normal["id"]
            and live["parent"] == normal["active"] and 1024 <= live["port"] <= 65535
            and live["active"] not in [normal["active"], normal.get("checkpoint"),
                                       *normal.get("retained", [])], "Неизвестный сеанс наблюдения")
    return {**normal, **live}


def recover(root, identity, normal):
    machine.offline(root, identity)
    session = session_state(root, normal)
    path = layer(root, session["active"])
    require(storage.file_id(path) == session["file_id"], "Подменён временный слой")
    storage.check_layer(path, layer(root, normal["active"]), "qcow2")
    # Detach first. A crash here can leave an unused file, never a dangling active disk.
    record = root / "runtime/observation.json"
    if "seed_id" in session:
        seed = root / "logs" / session["run"] / "seed.img"
        storage.unlink_owned(seed, session["seed_id"])
    record.unlink()
    storage.unlink_owned(path, session["file_id"])
    print("Временный слой снят", session["active"], flush=True)


def interrupt(signum, frame):
    raise InterruptedError(f"Прервано сигналом {signum}")


def restricted_seed(directory):
    # An isolated clone gets fresh NoCloud networking, retaining the pinned server key.
    network = {"version": 2, "ethernets": {"management": {
        "match": {"macaddress": "52:54:00:12:34:56"}, "addresses": ["10.0.2.15/24"],
        "dhcp4": False, "dhcp6": False, "accept-ra": False, "optional": True}}}
    config = {"users": ["guardian"], "ssh_deletekeys": False, "ssh_genkeytypes": ["ed25519"],
              "ssh_pwauth": False, "disable_root": True, "preserve_hostname": True}
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        here = Path(tmp)
        atomic(here / "user", "#cloud-config\n" + json.dumps(config))
        atomic(here / "meta", json.dumps({"instance-id": "obs-" + directory.name,
                                          "local-hostname": "ng-lab"}))
        atomic(here / "net", json.dumps(network))
        storage.run("cloud-localds", "-N", here / "net", here / "seed.img",
                    here / "user", here / "meta")
        (here / "seed.img").rename(directory / "seed.img")


def execute(root, identity, normal, suite=None):
    require(normal.get("host_key_hash") and normal.get("checkpoint")
            and normal.get("prepared") == normal["active"], "Сначала проверьте обычный start/stop")
    space(root, 3 * GIB)
    name = uuid.uuid4().hex
    directory = root / "logs" / name
    directory.mkdir(mode=0o700)
    parent = layer(root, normal["active"])
    before = digest(parent)
    port = machine.choose_port(normal["port"])
    seed = directory / "seed.img"
    journal = root / "runtime/observation.json"
    require(not journal.exists(), "Не завершён предыдущий опыт")
    print("Опыт", name, "артефакты", directory, flush=True)
    signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGALRM)
    old = {sig: signal.signal(sig, interrupt) for sig in signals}
    disk = seed_id = None
    launched = False
    try:
        # Defer termination until the cleanup path knows which inodes we created.
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, signals)
        try:
            restricted_seed(directory)
            seed_id = storage.file_id(seed)
            disk = storage.overlay(root, parent, "qcow2")
            disk_id = storage.file_id(disk)
            record = dict(run=name, id=identity, active=disk.name, port=port, parent=parent.name,
                          file_id=disk_id, seed_id=seed_id)
            session = {**normal, **record}
            atomic(journal, json.dumps(record))
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        signal.alarm(capture.SECONDS - 5)
        launched = True
        machine.launch(root, identity, session, observation=True)
        guest.ready(root, identity, session, restricted=True)
        machine.running(root, identity, session)
        run_trial = suite.experiment if suite else experiment
        report = run_trial(root, identity, session, directory)
    finally:
        signal.alarm(0)
        for sig in signals:
            signal.signal(sig, signal.SIG_IGN)
        try:
            if launched:
                machine.stop(root, identity, session)
            if journal.exists():
                # replace() can succeed even when the following directory fsync fails.
                require(json.loads(journal.read_text()) == record, "Изменилось описание опыта")
                recover(root, identity, normal)
            elif not launched:
                if disk is not None:
                    storage.unlink_owned(disk, disk_id)
                if seed_id is not None:
                    storage.unlink_owned(seed, seed_id)
            else:
                raise RuntimeError("Утрачено описание запущенного опыта")
            storage.verify(parent, before)
            storage.verify(layer(root, normal["checkpoint"]), normal["checkpoint_sha"])
        finally:
            for sig, handler in old.items():
                signal.signal(sig, handler)
    import evidence
    frames = capture.verified(directory)
    if suite:
        return suite.finish(directory, report, frames)
    summary = evidence.evaluate(name, report, (directory / "veth.pcap").read_bytes(), frames)
    hashes = {path: digest(directory / path)
              for path in ("guest.json", "veth.pcap", "management.pcap")}
    atomic(directory / "checksums.json", json.dumps(hashes, indent=2))
    atomic(directory / "summary.json", json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


def marker(root, session, phase):
    tag = f"ng-observe-{session['run']}-{phase}"
    response = guest.remote(root, session, f"""python3 -I -c '
import socket, time
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
start=time.time_ns() // 1000
s.sendto(b"{tag}", ("10.0.2.2", 44881))
print("{tag}", start, time.time_ns() // 1000)'""", timeout=8)
    name, before, after = response.split()
    require(name == tag, "SSH не подтвердил маркер")
    return [phase, int(before), int(after)]


def controller(run, identity, fault=None, *, extra="", receiver="", worker_source=None):
    """Bundle the shared guest harness. Guest sources are never executed here."""
    folder = Path(__file__).parent
    protocol = (folder / "protocol.py").read_text()
    worker = protocol + "\n" + receiver + (worker_source or (folder / "worker.py").read_text())
    return (f"RUN={run!r}\nIDENTITY={identity!r}\nWORKER={worker!r}\nFAULT={fault!r}\n"
            + protocol + "\n" + (folder / "experiment.py").read_text() + "\n"
            + (extra or "main()"))


def trial(root, identity, session, fault=None, *, bundle=controller, cycles=10, markers=None):
    machine.running(root, identity, session)
    guest.identify(root, identity, session)
    run = uuid.uuid4().hex if fault else session["run"]
    code = bundle(run, identity, fault)
    cmd = [*guest.client(root, session), "-T", "ng-lab",
           "sudo -n timeout -k 8 145 python3 -I -B -u -c 'import json; exec(json.loads(input()))'"]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as ssh:
        try:
            ssh.stdin.write(json.dumps(code) + "\n")
            ssh.stdin.flush()
            if fault:
                require(select.select([ssh.stdout], [], [], 20)[0]
                        and ssh.stdout.readline().strip() == "armed", "Fault test not ready")
                if fault == "disconnect":
                    ssh.terminate()  # Only this local child. Leave the QMP peer alone.
                status = ssh.wait(12)
                require(status == 124 if fault == "timeout" else status != 0, "Fault not detected")
                receipt = guest.remote(root, session, f"""set -eu
for i in {{1..50}}; do
    if test -f /run/ng-clean-{run}; then break; fi
    sleep 0.1
done
cat /run/ng-clean-{run}
ip netns list
ip -o link""", timeout=10)
                require(receipt.splitlines()[0] == fault and run[:10] not in receipt,
                        "Не подтверждена уборка после отказа")
                print(f"{fault}: код {status}, уборка подтверждена", flush=True)
                return status
            for cycle in range(cycles):
                require(select.select([ssh.stdout], [], [], 30)[0], "Тайм-аут подтверждения блока")
                line = ssh.stdout.readline()
                require(line.strip() == f"blocked {cycle}", f"Нет подтверждения блока {cycle}")
                pid = machine.running(root, identity, session)
                receipt = marker(root, session, str(cycle))
                if markers is not None:
                    markers.append(receipt)
                print(f"Цикл {cycle + 1}/{cycles}, блок подтверждён, SSH и QMP PID {pid} доступны",
                      flush=True)
                ssh.stdin.write("continue\n")
                ssh.stdin.flush()
            output, _ = ssh.communicate(timeout=30)
            require(ssh.returncode == 0, f"Гостевая серия прервана, код {ssh.returncode}")
        finally:
            if ssh.poll() is None:
                if not ssh.stdin.closed:
                    ssh.stdin.close()
                try:
                    ssh.wait(5)
                except subprocess.TimeoutExpired:
                    ssh.terminate()
                    ssh.wait(5)
    return storage.unique_json(output)


def check_network(root, session):
    print(guest.remote(root, session, """set -euo pipefail
for tool in ip nft tcpdump setpriv python3 timeout; do command -v "$tool"; done
ip -4 -o addr show scope global | grep -F '10.0.2.15/24'
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
ip -4 route get 10.0.2.2
"""))


def experiment(root, identity, session, directory):
    check_network(root, session)
    marker(root, session, "begin")
    faults = {kind: trial(root, identity, session, kind) for kind in ("timeout", "disconnect")}
    report = trial(root, identity, session)
    report["faults"] = faults
    pcap = base64.b64decode(report.pop("pcap"), validate=True)
    with (directory / "veth.pcap").open("xb") as f:
        f.write(pcap)
    atomic(directory / "guest.json", json.dumps(report, indent=2))
    marker(root, session, "end")
    return report

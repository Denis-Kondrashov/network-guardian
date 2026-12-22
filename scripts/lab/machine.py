"""KVM lifecycle. Only the identified QMP peer may receive a power button event."""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import selectors
import shutil
import socket
import struct
import subprocess
import sys
import time

from storage import GIB, RESERVE, file_id, layer, locked, private_dir, require, run, space
from capture import Capture

QEMU = "qemu-system-x86_64"


def choose_port(preferred):
    with socket.socket() as probe:
        try:
            probe.bind(("127.0.0.1", preferred))
        except OSError:
            print(f"Порт {preferred} недоступен, выбираю свободный localhost")
            probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def check_listener(pid, port):
    lines = run("ss", "-Hnltp", "sport", "=", f":{port}").splitlines()
    require(len(lines) == 1 and lines[0].split()[3] == f"127.0.0.1:{port}"
            and f"pid={pid}," in lines[0], "Не подтверждён локальный слушатель QEMU")


def qmp_path(identity):
    parent = Path(os.environ["XDG_RUNTIME_DIR"])
    require(parent.is_absolute() and parent.resolve() == parent and "," not in str(parent),
            "Неверный XDG_RUNTIME_DIR")
    private_dir(parent)
    directory = parent / f"ng-{identity}"
    private_dir(directory)
    path = directory / "qmp"
    require(len(bytes(path)) < 108 and not path.is_symlink()
            and (not path.exists() or path.is_socket()), "Недопустимый путь QMP")
    return path


def busy(root):
    # The supervisor and QEMU itself inherit this open file description.
    with (root / "runtime/live.lock").open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
    return False


def pid_file(root):
    return root / "runtime/qemu.pid"


def offline(root, identity):
    require(not busy(root), "VM запущена или запускается")
    path = qmp_path(identity)
    if path.exists():
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(2)
            try:
                sock.connect(str(path))
            except ConnectionRefusedError:
                require(path.is_socket(), "Неизвестный файл QMP")
            else:
                raise RuntimeError("Активный QMP без штатной блокировки")
    pid = pid_file(root)
    if pid.exists():
        value = pid.read_text().strip()
        require(value.isdecimal() and len(value) <= 10, "Неверный PID-файл")
        require(not Path(f"/proc/{value}").exists(),
                "PID-файл указывает на живой процесс без блокировки. Операция запрещена")
        print("Устаревший PID, процесс отсутствует. Сигналы не отправляются")


def qmp_call(stream, command):
    stream.write(json.dumps({"execute": command}).encode() + b"\r\n")
    while True:
        response = json.loads(stream.readline(1024**2))
        if "event" not in response:
            require("return" in response, f"Ошибка QMP {command}")
            return response["return"]


def verify_descriptors(proc, root, disk, state):
    # A reused pathname is not proof of the still-open image or lifetime lock.
    active = file_id(disk)
    require(active == state.get("file_id", active), "Подменён активный слой")
    needed = {tuple(active), tuple(file_id(root / "runtime/live.lock"))}
    for fd in (proc / "fd").iterdir():
        try:
            info = fd.stat()
        except FileNotFoundError:
            continue
        needed.discard((info.st_dev, info.st_ino))
        if not needed:
            return
    raise RuntimeError("QEMU не держит ожидаемые диск и блокировку")


def query(root, identity, state, poweroff=False):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(4)
        sock.connect(str(qmp_path(identity)))
        pid, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        proc = Path("/proc") / str(pid)
        require(uid == os.getuid() and (proc / "exe").samefile(shutil.which(QEMU))
                and pid_file(root).read_text().strip() == str(pid), "PID не соответствует QMP")
        with sock.makefile("rwb", buffering=0) as stream:
            require("QMP" in json.loads(stream.readline(4096)), "Нет приветствия QMP")
            qmp_call(stream, "qmp_capabilities")
            require(qmp_call(stream, "query-uuid")["UUID"] == identity
                    and qmp_call(stream, "query-name")["name"] == "ng-lab"
                    and qmp_call(stream, "query-kvm")["enabled"], "Неверная VM или нет KVM")
            disk = layer(root, state["active"])
            blocks = qmp_call(stream, "query-block")
            writable = [b["inserted"]["file"] for b in blocks
                        if b.get("inserted", {}).get("ro") is False]
            require(writable == [str(disk)], "QMP не подтвердил рабочий диск")
            verify_descriptors(proc, root, disk, state)
            status = qmp_call(stream, "query-status")["status"]
            if poweroff:
                qmp_call(stream, "system_powerdown")
            return pid, status


def running(root, identity, state):
    require(busy(root), "VM выключена")
    pid, status = query(root, identity, state)
    require(status == "running", f"Состояние QEMU {status}")
    check_listener(pid, state["port"])
    return pid


def network(port, fifo=None):
    forward = f"hostfwd=tcp:127.0.0.1:{port}-:22"
    if fifo is None:
        return ["-nic", "user,model=virtio-net-pci," + forward]
    help_text = run(QEMU, "-help")
    dump = run(QEMU, "-object", "filter-dump,help")
    require("restrict=on|off" in help_text and "hostfwd=" in help_text
            and all(x in dump for x in ("file=", "maxlen=", "netdev=")),
            "Нет обязательных параметров ограниченного профиля QEMU")
    return ["-netdev", "user,id=management,restrict=on,ipv6=off," + forward,
            "-device", "virtio-net-pci,netdev=management,mac=52:54:00:12:34:56",
            "-object", f"filter-dump,id=monitor,netdev=management,file={fifo},maxlen=65535"]


def launch(root, identity, state, *, observation=False):
    offline(root, identity)
    space(root, 3 * GIB)
    work = layer(root, state["active"])
    seed = root / "cloud-init/seed.img"
    if observation:
        seed = root / "logs" / state["run"] / "seed.img"
    args = [QEMU, "-nodefaults", "-name", "ng-lab", "-uuid", identity, "-machine", "accel=kvm",
            "-cpu", "host", "-smp", "2", "-m", "2048", "-display", "none",
            "-monitor", "none", "-serial", "stdio", "-pidfile", str(pid_file(root)),
            "-qmp", f"unix:{qmp_path(identity)},server=on,wait=off",
            "-drive", f"file={work},if=virtio,format=qcow2",
            "-drive", f"file={seed},if=virtio,format=raw,readonly=on",
            *network(state["port"], qmp_path(identity).with_name(state["run"]) if observation else None)]
    with (root / "runtime/live.lock").open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fd = handle.fileno()
        args.extend(["-add-fd", f"fd={fd},set=1"])
        with (root / "logs/supervisor.log").open("w") as log:
            subprocess.Popen([sys.executable, "-E", "-s", "-B", __file__, str(root),
                              identity, str(fd), "observation" if observation else "state", *args],
                             pass_fds=(fd,), start_new_session=True, stdin=subprocess.DEVNULL,
                             stdout=log, stderr=log)
    for _ in range(100):
        require(busy(root), "QEMU завершился, см. logs/console.log и supervisor.log")
        if pid_file(root).exists() and qmp_path(identity).exists():
            try:
                return running(root, identity, state)
            except (ConnectionRefusedError, FileNotFoundError):
                pass
        time.sleep(0.2)
    raise RuntimeError("Истёк срок запуска QEMU")


def supervise(directory, identity, fd, profile, *args):
    root = Path(directory)
    state = json.loads((root / "runtime" / (profile + ".json")).read_text())
    capture = contextlib.nullcontext()
    if profile == "observation":
        capture = Capture(root / "logs" / state["run"], qmp_path(identity).with_name(state["run"]))
    console = root / "logs/console.log"
    # filter-dump feeds the default UTC RTC through local mktime at startup.
    # Keep the wall clock unchanged and scope the timezone to this QEMU process.
    environment = dict(os.environ, TZ="UTC0") if profile == "observation" else None
    with capture as sink, subprocess.Popen(args, env=environment, pass_fds=(int(fd),),
                                          stdout=subprocess.PIPE,
                                          stderr=subprocess.STDOUT) as vm, selectors.DefaultSelector() as poll:
        poll.register(vm.stdout, selectors.EVENT_READ)
        if sink:
            poll.register(sink.fd, selectors.EVENT_READ)
        log_error = None
        try:
            console.write_bytes(b"")
        except OSError as exc:
            log_error = exc
        next_check = 0
        while True:
            events = {key.fd for key, _ in poll.select(1 if sink else 2)}
            if sink:
                sink.drain()
            if vm.stdout.fileno() in events:
                chunk = os.read(vm.stdout.fileno(), 65536)
                if not chunk:
                    break
                if not log_error:
                    try:
                        if console.stat().st_size >= 2 * 1024**2:
                            console.replace(console.with_suffix(".old"))
                        with console.open("ab") as log:
                            log.write(chunk)
                    except OSError as exc:
                        # Continue draining both pipes during emergency shutdown.
                        log_error = exc
            if time.monotonic() >= next_check:
                next_check = time.monotonic() + 2
                if log_error or (sink and sink.error) or shutil.disk_usage(root).free < RESERVE + GIB // 2:
                    report = os.fstat(sys.stdout.fileno()).st_size < 65536
                    if report:
                        with contextlib.suppress(OSError):
                            print("Ошибка журнала, лимит записи или мало места, запрос ACPI", flush=True)
                    try:
                        query(root, identity, state, poweroff=True)
                    except (OSError, RuntimeError, ValueError) as error:
                        if report:
                            with contextlib.suppress(OSError):
                                print(f"Не удалось запросить ACPI: {error}", flush=True)
                    next_check = time.monotonic() + 60
        require(log_error is None, f"Ошибка журнала консоли: {log_error}")
        require(vm.wait() == 0, "QEMU завершился с ошибкой")


def stop(root, identity, state, *, external=False):
    # A signal may interrupt launch after Popen but before QMP is listening.
    for _ in range(100):
        if not busy(root):
            with locked(root, False) if external else contextlib.nullcontext():
                offline(root, identity)
                print("VM выключена")
            return
        try:
            pid, status = query(root, identity, state, poweroff=True)
            break
        except (FileNotFoundError, ConnectionRefusedError):
            time.sleep(0.2)
    else:
        raise RuntimeError("Нет подтверждённого QMP для остановки")
    for _ in range(240):
        if not busy(root) and not Path(f"/proc/{pid}").exists():
            offline(root, identity)
            print(f"QEMU {pid} штатно завершён")
            return
        time.sleep(0.5)
    raise RuntimeError(f"QEMU {pid} не завершился после ACPI ({status}). Проверьте консоль")


def usage(pid):
    proc = Path(f"/proc/{pid}")

    def ticks():
        fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
        return int(fields[11]) + int(fields[12])

    start = time.monotonic()
    before = ticks()
    time.sleep(3)
    cpu = 100 * (ticks() - before) / os.sysconf("SC_CLK_TCK") / (time.monotonic() - start)
    rss = int((proc / "status").read_text().split("VmRSS:")[1].split()[0])
    print(f"QEMU PID {pid}, KVM, 2 vCPU, 2048 MiB, RSS {rss / 1024:.1f} MiB, CPU {cpu:.2f}% (3s)")


if __name__ == "__main__":
    supervise(*sys.argv[1:])

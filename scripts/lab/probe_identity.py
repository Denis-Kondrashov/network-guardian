"""Sent to one restricted overlay. Shared namespace, capture and lifecycle in experiment.py."""
import hashlib

DROP = ["setpriv", "--reuid=61001", "--regid=61001", "--clear-groups",
        "--bounding-set=-all", "--no-new-privs"]


def inventory(folder):
    files = {}
    for role, (encoded, expected) in BINARIES.items():
        path = folder / ("ng-" + role + "-probe")
        with path.open("xb") as out:
            out.write(base64.b64decode(encoded, validate=True))
        path.chmod(0o555)
        info = path.stat()
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        require(actual == expected and info.st_uid == 0, "ELF mismatch")
        files[role] = dict(path=str(path), dev=info.st_dev, ino=info.st_ino,
                           uid=info.st_uid, mode=info.st_mode & 0o7777, sha=actual)
    return files


def snapshot(pid):
    base = Path("/proc") / str(pid)
    status = dict(line.split(":", 1) for line in (base / "status").read_text().splitlines())
    exe = (base / "exe").stat()
    ticks = int((base / "stat").read_text().rsplit(")", 1)[1].split()[19])
    return dict(pid=pid, start_ticks=ticks, parent=int(status["PPid"]), tracer=int(status["TracerPid"]),
                uid=status["Uid"].split(), gid=status["Gid"].split(), groups=status["Groups"].split(),
                caps=[int(v, 16) for k, v in status.items() if k.startswith("Cap")],
                nnp=int(status["NoNewPrivs"]), dev=exe.st_dev, ino=exe.st_ino,
                label=(base / "attr/apparmor/current").read_text().strip(),
                net=(base / "ns/net").stat().st_ino,
                fds=sorted(os.readlink(f).split(":")[0] for f in (base / "fd").iterdir()))


def audit_clock():
    # CLOCK_REALTIME_COARSE on this Linux ABI. The audit subsystem stamps in this domain.
    return time.clock_gettime_ns(5) // 1_000_000

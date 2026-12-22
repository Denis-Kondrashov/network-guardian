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


def start_probe(tx, folder, files, spec):
    cmd = net(tx)
    prefix = folder / str(spec["ports"][0])
    if spec["mode"] != "plain":
        cmd += ["strace", "-ff", "-qq", "-s", "160", "-o", str(prefix),
                "-e", "trace=execve,execveat,clone,clone3,fork,vfork,%network,exit_group"]
    shell = 'exec "$@"'
    if spec["mode"] in ("managed", "live"):
        shell = 'exec 3<&0; "$@" <&3 3<&- & wait "$!"'
    cmd += DROP + ["/bin/sh", "-c", shell, "sh", files[spec["role"]]["path"],
                   spec["mode"], RUN, str(spec["af"]), spec["kind"], files["control"]["path"]]
    cmd += [f"{p}:{d}" for p, d in zip(spec["ports"], spec["data"], strict=True)]
    return sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE, text=True,
                    env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})


def audit_clock():
    # CLOCK_REALTIME_COARSE on this Linux ABI. The audit subsystem stamps in this domain.
    return time.clock_gettime_ns(5) // 1_000_000


def read_result(proc, kill_manager, start, audit):
    line = proc.stdout.readline().strip()
    require(line.startswith("started "), f"probe failed to start {line}")
    end = audit_clock()
    pid = int(line.split()[3])
    handle = os.pidfd_open(pid)
    try:
        task = snapshot(pid)
        require(not select.select([handle], [], [], 0)[0], "task exited during snapshot")
    finally:
        os.close(handle)
    receipt = None
    if line.endswith(" result socket -1 13"):
        receipt = audit.confirm(pid)
    if kill_manager:
        parent = task["parent"]
        manager = Path("/proc") / str(parent)
        fd = os.pidfd_open(parent)
        try:
            require((manager / "exe").samefile("/bin/sh") and manager.stat().st_uid == 61001
                    and RUN.encode() in (manager / "cmdline").read_bytes().split(b"\0")
                    and task["tracer"] == snapshot(parent)["tracer"]
                    and task["tracer"] == proc.pid, "unverified test coordinator")
            signal.pidfd_send_signal(fd, signal.SIGKILL)
            require(select.select([fd], [], [], 2)[0], "manager did not exit")
        finally:
            os.close(fd)
    # The next operation cannot start until the ELF receives this acknowledgement.
    resume = audit_clock()
    proc.stdin.write("+")
    proc.stdin.flush()
    return dict(line=line, task=task, end=proc.stdout.readline().strip(),
                audit_ms=[start, end], receipt=receipt), resume


def launch_pair(tx, folder, files, pair, audit):
    start = time.time_ns() // 1000
    lower_ms = audit_clock()
    with ExitStack() as stack:
        tasks = []
        for spec in pair:
            proc = stack.enter_context(start_probe(tx, folder, files, spec))
            stack.callback(stop_child, proc)
            tasks.append((proc, spec))
        rows = []
        for proc, spec in tasks:
            lower = lower_ms
            events = []
            for i in range(len(spec["ports"])):
                event, lower = read_result(proc, spec["mode"] == "live" and i == 0, lower, audit)
                events.append(event)
            rest, _ = proc.communicate(timeout=4)
            prefix = str(spec["ports"][0])
            traces = {}
            for path in folder.glob(prefix + ".*"):
                # Exclude setpriv's pre-exec UID lookup, retain the real shell and descendants.
                trace = path.read_text()
                pos = trace.find('execve("/bin/sh"')
                traces[path.suffix[1:]] = trace[max(pos, 0):]
            rows.append(dict(plan=spec, events=events, launcher=proc.pid,
                             rc=proc.returncode, traces=traces))
            require(not rest, "extra probe output")
        stop = time.time_ns() // 1000
        for row in rows:
            row["window"] = [start, stop]
        return rows


def failures(policy, files, tx):
    installation = policy.rejected_install()
    with policy:
        policy.check(True)
        path = Path(files["protected"]["path"])
        path.chmod(0o444)
        try:
            cmd = net(tx, *DROP, str(path))
            failed = sp.run(cmd, timeout=4, capture_output=True, text=True,
                            env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
            require(failed.returncode > 0 and "Permission denied" in failed.stderr
                    and str(path) in failed.stderr and not failed.stdout, "no exec failure")
        finally:
            path.chmod(0o555)
    return dict(install=installation, launch=failed.returncode)


def workload(tx, table, receiver, capture):
    require(Path("/var/lib/cloud/data/instance-id").read_text().strip() == "obs-" + SESSION,
            "not an observation layer")
    require(not call(*net(tx, "nft", "list", "tables")), "unexpected packet filter")
    with tempfile.TemporaryDirectory(prefix="ng-", dir="/opt") as tmp:
        folder = Path(tmp)
        folder.chmod(0o755)
        files = inventory(folder)
        policy = Policy(folder)
        result = dict(files=files, source=policy.source, net=Path("/run/netns", tx).stat().st_ino,
                      rows=[], states=[])
        with Decisions(policy.name) as audit, ExitStack() as active:
            if FAULT:
                active.enter_context(policy)
                policy.check(True)
                signal.alarm(2 if FAULT == "timeout" else 10)
                print("armed", flush=True)
                input()
                raise RuntimeError("unexpected fault acknowledgement")
            if not MINIMAL:
                result["failures"] = failures(policy, files, tx)
            previous = None
            for pair in PLAN:
                spec = pair[0]
                cycle, mode = spec["cycle"], spec["mode"]
                require(receiver.poll() is None and capture.poll() is None, "observer lost")
                if mode != previous:
                    if mode == "before":
                        signal.alarm(26)
                        policy.check(False)
                    if mode == "direct":
                        active.enter_context(policy)
                        policy.check(True)
                        if not MINIMAL:
                            print("blocked", cycle, flush=True)
                            require(input() == "continue", "lost SSH confirmation")
                    if mode == "after":
                        active.close()
                        policy.check(False)
                    previous = mode
                enabled = mode not in ("before", "after", "leak")
                result["states"].append(policy.check(enabled))
                result["rows"].extend(launch_pair(tx, folder, files, pair, audit))
                audit.collect()
            signal.alarm(0)
            time.sleep(.2)
            audit.collect()
            result["audit"] = audit.events
        require(policy.before == policy.profiles(), "profile inventory changed")
        require(not call(*net(tx, "nft", "list", "tables")), "unexpected filter after trial")
        return result


if __name__ == "__main__":
    main(workload)

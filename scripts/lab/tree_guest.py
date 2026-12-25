"""Sent by observe.controller to the dedicated observation guest only."""
import hashlib


def verified_guest():
    require(os.geteuid() == 0 and Path("/etc/ng-lab-id").read_text().strip() == IDENTITY
            and call("hostname") == "ng-lab" and call("systemd-detect-virt") == "kvm"
            and Path("/var/lib/cloud/data/instance-id").read_text().strip() == "obs-" + RUN
            and re.fullmatch("[0-9a-f]{32}", RUN)
            and not call("ip", "-4", "route", "show", "default")
            and not call("ip", "-6", "route", "show", "default"), "unconfirmed disposable guest")
    for table in ("passwd", "group"):
        require(sp.run(["getent", table, "61001"], timeout=3, stdout=sp.DEVNULL).returncode == 2,
                "fixture ID in use")


def devino(path):
    m = path.stat()
    return [m.st_dev, m.st_ino]


def absent(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    return False


def sample(pid):
    base = Path("/proc", str(pid))
    fields = (base/"stat").read_text().rsplit(")", 1)[1].split()
    status = dict(line.split(":", 1) for line in (base/"status").read_text().splitlines())
    return dict(pid=pid, ticks=int(fields[19]), parent=int(fields[1]), state=fields[0],
                exe=devino(base/"exe"), net=devino(base/"ns/net"),
                cgroup=(base/"cgroup").read_text().strip(),
                uid=list(map(int, status["Uid"].split())), gid=list(map(int, status["Gid"].split())),
                groups=status["Groups"].split(), nnp=int(status["NoNewPrivs"]),
                caps=[int(status[k], 16) for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")],
                threads=int(status["Threads"]), rss=int(status["VmRSS"].split()[0]))


def inspect_group(row, unit):
    root = row["group"][0]
    leaf = unit / f"ng-{root}"
    name = row["name"]
    require(name is None or re.fullmatch("ngg-" + RUN + r"(-[a-f0-9]+){6}", name), "out of scope")
    ns = Path("/run/netns", name) if name else None
    if row["phase"] == "Cleaned":
        return dict(removed=absent(leaf) and (not name or
                    (absent(ns) and absent(Path("/run", name+".owner")))),
                    root_gone=absent(Path("/proc", str(root))))
    members = sorted(map(int, (leaf/"cgroup.procs").read_text().split()))
    require(len(members) <= 128, "incomplete group")
    events = dict(line.split() for line in (leaf/"cgroup.events").read_text().splitlines())
    if not name:
        return dict(cg=devino(leaf), populated=events["populated"], members=[sample(p) for p in members],
                    root_gone=absent(Path("/proc", str(root))))
    rules = json.loads(call(*net(name, "nft", "-j", "list", "ruleset")))["nftables"]
    chain = rules[2]["chain"]
    return dict(cg=devino(leaf), populated=events["populated"], members=[sample(p) for p in members],
                net=devino(ns), root_gone=absent(Path("/proc", str(root))),
                drop=chain["table"] == "ng_guard" and chain["hook"] == "output"
                and chain["policy"] == "drop", links=[l["ifname"] for l in json.loads(
                    call("ip", "-n", name, "-j", "link", "show"))])


def receive(proc):
    require(select.select([proc.stdout], [], [], 20)[0], "controller timeout")
    line = proc.stdout.readline(65536)
    require(line.endswith("\n"), "controller exited or truncated report")
    return json.loads(line)


def advance(proc):
    proc.stdin.write("+\n")
    proc.stdin.flush()


def interrupt_gate(g, unit, manager, exe):
    # Deliberate loss of the gate before arm, in the guest only.
    pid, ticks, _ = g["group"]
    fd = os.pidfd_open(pid)
    try:
        live = sample(pid)
        require(g["phase"] == "Reserved" and g["started"] is False and live["ticks"] == ticks
                and live["parent"] == manager and live["exe"] == exe
                and live["cgroup"] == f"0::/system.slice/{unit.name}/ng-{pid}"
                and devino(unit/f"ng-{pid}") == g["cg"], "early gate not owned")
        signal.pidfd_send_signal(fd, signal.SIGTERM)
        require(select.select([fd], [], [], 2)[0], "early gate still running")
    finally:
        os.close(fd)


def usage(pid):
    base = Path("/proc", str(pid))
    fields = (base/"stat").read_text().rsplit(")", 1)[1].split()
    switches = sum(int(line.split()[1]) for task in (base/"task").iterdir()
                   for line in (task/"status").read_text().splitlines() if "ctxt_switches:" in line)
    return dict(pid=pid, birth=int(fields[19]), cpu=int(fields[11])+int(fields[12]),
                rss=sample(pid)["rss"], switches=switches)


def idle(proc, manager, row):
    pids = [manager, *row["engines"], *(g["group"][0] for g in row["groups"])]
    before = [usage(p) for p in pids]
    begin = time.monotonic_ns()
    time.sleep(20)
    elapsed = time.monotonic_ns() - begin
    after = [usage(p) for p in pids]
    advance(proc)
    return dict(before=before, after=after, ns=elapsed, wakeups=receive(proc)["wakeups"])


def exercise():
    verified_guest()
    folder = Path("/run", "ngtree-"+RUN)
    name = folder.name + ".service"
    unit = Path("/sys/fs/cgroup/system.slice", name)
    require(absent(unit) and not list(Path("/run").glob("ngg-"+RUN+"-*.owner")), "scope busy")
    records, files, pids = [], {}, set()
    with ExitStack() as stack:
        folder.mkdir()
        stack.callback(folder.rmdir)
        folder.chmod(0o755)
        for binary in ("tree_probe", "tree_leaf"):
            exe = folder / binary
            data = base64.b64decode(BINARIES[binary], validate=True)
            with exe.open("xb") as out:
                stack.callback(exe.unlink)
                out.write(data)
            require(hashlib.sha256(exe.read_bytes()).hexdigest() == SHA[binary], "ELF mismatch")
            exe.chmod(0o555)
            files[binary] = devino(exe)
        verified_guest()
        captures = []
        observers = [start_receiver(stack, folder, pids)] if PATHS else []
        mode = "paths" if PATHS else "applications" if APPS else "trial"
        proc = sp.Popen(["systemd-run", "--quiet", "--pipe", "--wait", "--collect",
                         "--property=Delegate=yes", "--property=RuntimeMaxSec=" + ("130s" if APPS else "80s"),
                         "--unit="+name, folder/"tree_probe", mode, IDENTITY, RUN],
                        stdin=sp.PIPE, stdout=sp.PIPE, text=True)
        stack.callback(stop_child, proc)
        stack.callback(proc.stdin.close)
        manager = receive(proc)["manager"]
        require(call("systemctl", "show", name, "-p", "Delegate", "--value") == "yes"
                and call("systemctl", "show", name, "-p", "MainPID", "--value") == str(manager)
                and sample(manager)["cgroup"] == "0::/system.slice/"+name
                and sample(manager)["exe"] == files["tree_probe"], "delegation missing")
        advance(proc)
        for n, case in enumerate(range(10) if APPS else "ABCDEFGHIJ"):
            checks = []
            for key in {"H": ["empty"], "J": ["unbound", "cancelled", "early", "stale"]}.get(case, []):
                point = receive(proc)
                require(point["check"] == key, "lost startup/cleanup checkpoint")
                point["os"] = inspect_group(point["snapshot"], unit)
                checks.append(point)
                if key == "early":
                    interrupt_gate(point["snapshot"], unit, manager, files["tree_probe"])
                advance(proc)
            row = receive(proc)
            row["checks"] = checks
            require(row["case"] == case, "unexpected fixture step")
            groups = row["groups"] if APPS else ([row["main"]] if "main" in row else []) + row.get("controls", [])
            if PATHS:
                row["engine_ticks"] = [sample(pid)["ticks"] for pid in row["engines"]]
            if APPS:
                pids.update(row["engines"])
                for pid in row["engines"]:
                    engine = sample(pid)
                    require(engine["exe"] == files["tree_probe"] and engine["parent"] == manager
                            and engine["cgroup"] == "0::/system.slice/"+name, "foreign engine")
            groups.extend(f["after"] for f in row.get("failures", []))
            row["os"] = [inspect_group(g, unit) for g in groups]
            for g in groups:
                pids.add(g["group"][0])
                pids.update(m[0][0] for m in g["members"])
            row["manager"] = sample(manager)
            if PATHS:
                path_checkpoint(stack, observers, pids, n, row, captures)
            if APPS and (n == 2 if PATHS else n < 4):
                row["idle"] = idle(proc, manager, row)
            records.append(row)
            print("blocked", n, flush=True)
            require(input() == "continue", "lost observer")
            advance(proc)
        proc.stdin.close()
        require(proc.wait(8) == 0 and not proc.stdout.read(), "trial failed")
        proc.stdout.close()
        until = time.monotonic()+3
        while not absent(unit) and time.monotonic() < until:
            time.sleep(0.02)
    remains = dict(processes=sum(not absent(Path("/proc", str(p))) for p in pids | {manager}),
                   service=int(not absent(unit)), folder=int(not absent(folder)),
                   owners=len(list(Path("/run").glob("ngg-"+RUN+"-*.owner"))),
                   names=len(list(Path("/run/netns").glob("ngg-"+RUN+"-*"))))
    return dict(run=RUN, kernel=call("uname", "-r"), hz=os.sysconf("SC_CLK_TCK"), sha=SHA,
                files=files, records=records, remains=remains, captures=captures, delegated=True, manager=manager)


print(json.dumps(exercise()))

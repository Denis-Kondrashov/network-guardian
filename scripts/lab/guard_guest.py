"""Bundled by observe.trial. Runs only in the authenticated disposable guest."""
import hashlib


def confirmed():
    require(os.geteuid() == 0 and Path("/etc/ng-lab-id").read_text().strip() == IDENTITY
            and call("hostname") == "ng-lab" and call("systemd-detect-virt") == "kvm"
            and Path("/var/lib/cloud/data/instance-id").read_text().strip() == "obs-" + RUN
            and re.fullmatch("[0-9a-f]{32}", RUN)
            and not call("ip", "-4", "route", "show", "default")
            and not call("ip", "-6", "route", "show", "default"), "unconfirmed disposable guest")


def request(proc, op, expected=None):
    proc.stdin.write(op + "\n")
    proc.stdin.flush()
    require(select.select([proc.stdout], [], [], 7)[0], "guard response timeout")
    line = proc.stdout.readline()
    require(line, "guard executor exited")
    record = json.loads(line)
    require(record["pid"] == proc.pid and record["failure"] == expected
            and record["owner"] is (expected != "Conflict"),
            f"guard refused {op}: {record}")
    record["rss_kib"] = int(re.search(r"^VmHWM:\s+(\d+)", Path(
        f"/proc/{proc.pid}/status").read_text(), re.M)[1])
    return record


def finish_process(proc):
    proc.stdin.close()
    require(proc.wait(5) == 0 and not proc.stdout.read(), "guard exit failed")
    proc.stdout.close()
    return proc.returncode


def identity(ns):
    info = Path("/run/netns", ns).stat()
    return [info.st_dev, info.st_ino]


def policy(ns, owner):
    require(identity(ns) == owner, "namespace replaced")
    data = json.loads(call(*net(ns, "nft", "-j", "list", "ruleset")))["nftables"]
    require(len(data) == 5 and data[1]["table"]["name"] == "ng_guard"
            and data[1]["table"]["family"] == "inet"
            and data[2]["chain"]["policy"] == "drop" and data[2]["chain"]["hook"] == "output"
            and data[2]["chain"]["name"] == "egress", "missing policy")
    counts = {}
    for row, kind in zip(data[3:], ("tcp", "udp"), strict=True):
        match, count, verdict = row["rule"]["expr"]
        require(match["match"]["right"] == kind and verdict == {"drop": None}, "bad drop rule")
        counts[kind] = count["counter"]["packets"]
    return counts


def exercise(tx, table, receiver, capture):
    confirmed()
    tag = RUN[:10]
    rx, bridge, local, peer = [prefix + tag for prefix in ("ngr", "ngv", "nga", "ngb")]
    marks, steps, records = [], [], []

    def mark():
        if not MINI:
            print("blocked", len(marks), flush=True)
            require(input() == "continue", "lost observer")
            marks.append(len(marks))

    def attempt(ns, cycle, phase):
        require(receiver.poll() is None and capture.poll() is None, "observer stopped")
        return dict(cycle=cycle, phase=phase, net=identity(ns), **transmit(ns, cycle, phase))

    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/run")))
        exe = folder / "guard_probe"
        exe.write_bytes(base64.b64decode(BINARY, validate=True))
        with exe.open("rb") as binary:
            require(hashlib.file_digest(binary, "sha256").hexdigest() == SHA, "ELF mismatch")
        exe.chmod(0o500)

        def receiver_mac():
            return json.loads(call("ip", "-n", rx, "-j", "link", "show", bridge))[0]["address"]

        addresses = [receiver_mac()]

        def start(mode):
            confirmed()
            proc = sp.Popen([exe, IDENTITY, RUN, mode], stdin=sp.PIPE, stdout=sp.PIPE,
                            text=True, env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"})
            stack.callback(stop_child, proc)
            return proc

        width = 1 if MINI else 4
        for n in range(width):
            steps.append(attempt(tx, n, "open"))
        creator = start("create")
        initial = request(creator, "guard")
        records.append(initial)
        records.append(request(creator, "guard"))
        ns, owner = initial["namespace"], initial["identity"]
        require(re.fullmatch("ngg-" + RUN + r"(-[a-f0-9]+){6}", ns) and initial["policy"]
                and initial["loopback"] and initial["state"] == "Confirmed"
                and policy(ns, owner) == {"tcp": 0, "udp": 0}, "no initial barrier")
        mark()
        # Only this guest fixture owns the two ports. No path to management.
        call("ip", "-n", rx, "link", "add", peer, "type", "veth", "peer", "name", local, "netns", ns)
        call("ip", "-n", rx, "link", "set", peer, "master", bridge)
        call("ip", "-n", rx, "link", "set", peer, "up")
        call("ip", "-n", ns, "addr", "add", "192.0.2.4/24", "dev", local)
        call("ip", "-n", ns, "addr", "add", "2001:db8:21::4/64", "dev", local, "nodad")
        call("ip", "-n", ns, "link", "set", local, "up")
        port = json.loads(call("ip", "-j", "-n", rx, "link", "show", peer))[0]["ifindex"]
        addresses.append(receiver_mac())
        before = request(creator, "inspect")
        records.append(before)
        require(before["policy"] and before["loopback"] is False, "network not verified")

        def blocked(n):
            first = policy(ns, owner)
            step = attempt(ns, n, "blocked")
            steps.append(dict(step, before=first, after=policy(ns, owner)))
            mark()

        for n in range(width):
            blocked(n)
            steps.append(attempt(tx, n, "control"))
        records.append(request(creator, "inspect"))
        ended = finish_process(creator)
        for n in range(width):
            blocked(4 + n)
        stranger = start("create")
        conflict = request(stranger, "guard", "Conflict")
        finish_process(stranger)
        resumed = start("resume")
        records.append(request(resumed, "inspect"))
        busy = request(resumed, "release", "Busy")
        require(busy["named"] and busy["policy"] and policy(ns, owner) == steps[-1]["after"],
                "busy environment was released")
        mark()
        require(not call("ip", "netns", "pids", ns) and identity(ns) == owner
                and json.loads(call("ip", "-j", "-n", rx, "link", "show", peer))[0]["ifindex"] == port,
                "busy or replaced test link")
        call("ip", "-n", rx, "link", "del", peer)
        addresses.append(receiver_mac())
        records.append(request(resumed, "release"))
        released = finish_process(resumed)
        require(ns not in call("ip", "netns", "list")
                and not os.path.lexists("/run/netns/" + ns)
                and not os.path.lexists("/run/" + ns + ".owner")
                and peer not in call("ip", "-n", rx, "-o", "link"), "guard resources remain")
        for n in range(width):
            steps.append(attempt(tx, n, "recovered"))
    return dict(attempts=steps, reports=records, exit=[ended, released], binary=SHA,
                kernel=call("uname", "-r"), removed=True, markers=marks, receiver_mac=addresses,
                conflict=conflict, busy=busy)


confirmed()
main(exercise, bridge=True)

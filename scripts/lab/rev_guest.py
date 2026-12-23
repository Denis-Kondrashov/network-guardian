"""Guest-only launcher. Keep senders and observers independent of policy changes."""
import secrets


class Probe:
    def __init__(self, pair, role, path, family, kind, trace):
        self.pair = pair
        self.role = role
        self.prefix = pair.folder / (str(pair.base) + role)
        cmd = net(pair.tx)
        if trace:
            cmd += ["strace", "-ff", "-qq", "-s", "200", "-o", str(self.prefix),
                    "-e", "trace=execve,execveat,clone,fork,vfork,%network,dup,fcntl,close,write,exit_group"]
        cmd += DROP + ["/bin/sh", "-c", 'exec "$@"', "sh", path, RUN, str(family), kind]
        side = pair.channels.get(role)
        pass_fds = ()
        if side:
            cmd.append(str(side.fileno()))
            pass_fds = (side.fileno(),)
        proc = self.proc = sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE, pass_fds=pass_fds,
                                    text=True, env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
        pair.stack.callback(stop_child, proc)
        pair.stack.callback(proc.stdin.close)
        if side:
            side.close()
        first = proc.stdout.readline().strip()
        require(first, "probe startup failed " + proc.stderr.read() if not first else "")
        self.pid = int(first.split()[-1])
        self.record = dict(channel=pass_fds[0] if side else None, hello=first, launcher=proc.pid, task=self.inspect(), traces={})
        pair.row["tasks"][role] = self.record

    def inspect(self):
        handle = os.pidfd_open(self.pid)
        try:
            info = snapshot(self.pid)
            info["links"] = {p.name: os.readlink(p) for p in Path(f"/proc/{self.pid}/fd").iterdir()
                             if os.readlink(p).startswith("socket:")}
            require(not select.select([handle], [], [], 0)[0], "dead task")
            return info
        finally:
            os.close(handle)

    def issue(self, phase, op, index=0, arg="-"):
        pair = self.pair
        before = now()
        if arg == "token":
            arg = f"ng-{RUN}-{pair.base}-{len(pair.row['events'])}-{phase}-{secrets.token_hex(8)}"
        cmd = f"{op} {index} {arg}"
        low = audit_clock()
        self.proc.stdin.write(cmd + "\n")
        self.proc.stdin.flush()
        require(select.select([self.proc.stdout], [], [], 2)[0], "timeout " + cmd)
        line = self.proc.stdout.readline().strip()
        high = audit_clock()
        require(line, f"probe stopped at {cmd}")
        code, error = map(int, line.split()[-3:-1])
        try:
            receipt = None
            if error == 13 or code in (-2, -3):
                if op == "write":
                    receipt = pair.audit.confirm_write(self.pid)
                else:
                    receipt = pair.audit.confirm(self.pid)
        except RuntimeError as exc:
            raise RuntimeError((line, pair.audit.events[-2:])) from exc
        task = self.inspect()
        if code > 0 and arg.startswith("ng-"):
            pair.wait_delivery(arg)
        pair.row["events"].append(dict(role=self.role, phase=phase, generation=pair.generation,
                                       cmd=cmd, line=line, task=task, receipt=receipt,
                                       ms=[low, high], window=[before, now()]))
        if op == "fork":
            # The parent waits on stdin. The child waits for reparenting.
            handle = os.pidfd_open(self.pid)
            try:
                parent = self.pid
                self.pid = code
                child = self.inspect()
                require(child["parent"] == parent, "fork lineage")
                self.record["child"] = child
                self.proc.stdin.write("+\n")
                self.proc.stdin.flush()
                require(select.select([handle], [], [], 2)[0], "owner still alive")
                self.record["orphan"] = self.proc.stdout.readline().strip()
                self.record["survivor"] = self.inspect()
            finally:
                os.close(handle)
        return code

    def finish(self):
        stdout, stderr = self.proc.communicate(timeout=3)
        require(not stdout and not stderr and self.proc.returncode == 0,
                f"unexpected probe exit {self.role} {self.proc.returncode} {stderr}")
        self.record["rc"] = self.proc.returncode
        for path in self.prefix.parent.glob(self.prefix.name + ".*"):
            trace = path.read_text()
            pos = trace.find('execve("/bin/sh"')
            self.record["traces"][path.suffix[1:]] = trace[max(0, pos):]


class Pair:
    def __init__(self, tx, folder, files, audit, log, spec, stack):
        self.tx, self.folder, self.files = tx, folder, files
        self.stack, self.audit, self.log = stack, audit, log
        self.cycle, self.series, self.af, self.mode, self.base = spec
        self.kind = "tcp" if self.mode.startswith("tcp") else "udp"
        self.channels = {}
        if not MINI:
            a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            self.channels = {"protected": stack.enter_context(a), "control": stack.enter_context(b)}
        self.row = dict(spec=spec, tasks={}, events=[], begin=now())
        self.generation = 3 * self.base

    def wait_delivery(self, token):
        end = time.monotonic() + 2
        while True:
            size = os.fstat(self.log.fileno()).st_size
            if token.encode() in os.pread(self.log.fileno(), 4096, max(0, size - 4096)):
                return
            require(time.monotonic() < end, "delivery not confirmed: " + token)
            time.sleep(.001)

    def start(self, role):
        path = self.files["control" if role == "control" else "protected"]["path"]
        return Probe(self, role, path, self.af, self.kind, self.cycle % 2 == 0)

    def prepare(self):
        self.probes = {}
        roles = ["protected", "control"]
        for lane, role in enumerate(roles[::-1] if self.cycle % 2 else roles):
            p = self.probes[role] = self.start(role)
            p.issue("PRE", "open")
            p.issue("PRE", "bind", arg=str(self.base + lane))
            if self.kind == "tcp" or self.mode == "connected":
                p.issue("PRE", "connect")
            p.issue("PRE", self.send_op(), arg="token")
        self.p, self.c = (self.probes[r] for r in roles)
        if MINI:
            return
        self.p.issue("PRE", "open", 2)
        if self.kind == "tcp":
            self.p.issue("PRE", "bind", 2, str(self.base+3))
        self.p.issue("PRE", "dup", 3)
        for sender, receiver in ((self.p, self.c), (self.c, self.p)):
            sender.issue("PRE", "give")
            receiver.issue("PRE", "take", 4)
        self.p.issue("PRE", "give")
        self.heir = self.start("owner")
        self.heir.issue("PRE", "open")
        self.heir.issue("PRE", "bind", arg=str(self.base+4))
        if self.send_op() == "send":
            self.heir.issue("PRE", "connect")
        self.heir.issue("PRE", self.send_op(), arg="token")
        self.heir.issue("PRE", "fork")
        self.heir.issue("PRE", self.send_op(), arg="token")
        self.heir.issue("PRE", "exec", arg=self.files["control"]["path"])
        self.heir.issue("PRE", self.send_op(), arg="token")

    def send_op(self):
        return "sendto" if self.mode == "udp" else "send"

    def test(self):
        self.generation += 1
        self.row["live"] = self.p.inspect()
        fresh = self.start("fresh")
        fresh.issue("EXEC", "open")
        fresh.finish()
        self.c.issue("LEFT", self.send_op(), arg="token")
        self.p.issue("POST", self.send_op(), arg="token")
        self.p.issue("NEW", "open", 1)
        if not MINI:
            self.extras()
        self.c.issue("RIGHT", self.send_op(), arg="token")

    def extras(self):
        op = self.send_op()
        if op == "send":
            for method in ("write", "sendmsg"):
                self.p.issue(method.upper(), method, arg="token")
        if self.kind == "tcp":
            if not self.p.issue("LATE", "connect", 2):
                self.p.issue("LATE_SEND", "send", 2, "token")
        else:
            if not self.p.issue("LATE", "bind", 2, str(self.base+3)):
                self.p.issue("LATE_SEND", "sendto", 2, "token")
            else:
                self.p.issue("UNBOUND", "sendto", 2, "token")
        self.p.issue("DUP", op, 3, "token")
        self.p.issue("DROP", "close", 3)
        self.p.issue("REMAIN", op, arg="token")
        self.heir.issue("HEIR", op, arg="token")
        self.c.issue("QUEUE", "take", 5)
        self.c.issue("QUEUED", op, 5, "token")
        self.p.issue("IMPORT", op, 4, "token")
        self.c.issue("EXPORT", op, 4, "token")
        for sender, receiver, label in ((self.p, self.c, "OUT"), (self.c, self.p, "IN")):
            if sender.issue(label+"_GIVE", "give") == 1 and receiver.issue(label+"_TAKE", "take", 6) == 1:
                receiver.issue(label+"_WRITE", op, 6, "token")

    def restore(self):
        self.generation += 1
        self.p.issue("RESTORE", self.send_op(), arg="token")
        self.p.issue("REUSE", "close")
        self.p.issue("REUSE", "open")
        self.p.issue("REUSE", "bind", arg=str(self.base + 2))
        if self.send_op() != "sendto":
            self.p.issue("REUSE", "connect")
        self.p.issue("REUSE", self.send_op(), arg="token")
        self.c.issue("END", self.send_op(), arg="token")
        if MINI and self.series == "B":
            self.p.issue("CANARY", "sendto", arg="token")
        self.p.finish()
        self.row["exit"] = now()
        if not MINI:
            self.c.issue("AFTER_EXIT", self.send_op(), 4, "token")
            self.heir.finish()
        self.c.finish()
        self.row["end"] = now()


def trial_group(policy, pairs, cycle, series):
    if series == "B":
        policy.change("allow")
    for pair in pairs:
        pair.prepare()
    recovery = None
    if not MINI and series == "B":
        recovery = Recovery(pairs, policy, pairs[0].stack)
        recovery.crash(0)
    revoke = dict(request=now())
    if recovery:
        recovery.command("request")
        recovery.crash(1)
    revoke.update(policy.change("deny", recovery))
    if recovery:
        recovery.command("confirmed")
        recovery.crash(3)
    if not MINI and series == "A":
        print("blocked", cycle, flush=True)
        require(input() == "continue", "lost management")
    for pair in pairs:
        pair.row["barrier"] = revoke
        pair.test()
    policy.change("allow" if series == "B" else None, recovery)
    if recovery:
        recovery.proc.stdin.close()
        require(recovery.proc.wait(timeout=2) == 0, "recovery exit")
    for pair in pairs:
        pair.restore()
    if series == "B":
        policy.change(None)


def revoke_workload(tx, table, receiver, capture, log):
    require(Path("/var/lib/cloud/data/instance-id").read_text().strip() == "obs-" + RUN
            and not call(*net(tx, "nft", "list", "tables")), "wrong layer or filter")
    with tempfile.TemporaryDirectory(prefix="ng-", dir="/opt") as tmp:
        folder = Path(tmp)
        folder.chmod(0o755)
        files = inventory(folder)
        policy = RevPolicy(folder)
        result = dict(files=files, net=Path("/run/netns", tx).stat().st_ino,
                      boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                      deny=policy.deny, allow=policy.allow, history=policy.history, rows=[])
        if not MINI:
            outer = str(Path("/proc/self/ns/pid").stat().st_ino)
            result["reuse"] = json.loads(call(*net(tx, "unshare", "--pid", "--fork", "--mount-proc",
                                                 "python3", "-I", "-B", "-c", PID_TRIAL, outer, RUN,
                                                 files["control"]["path"])))
        with RevDecisions(policy.name) as audit, ExitStack() as cleanup:
            cleanup.callback(policy.cleanup)
            for cycle in range(1 if MINI else 10):
                signal.alarm(26)
                for series_name in ("A", "B"):
                    require(receiver.poll() is None and capture.poll() is None, "lost observer")
                    with ExitStack() as stack:
                        pairs = [Pair(tx, folder, files, audit, log, spec, stack)
                                 for spec in PLAN if spec[:2] == [cycle, series_name]]
                        trial_group(policy, pairs, cycle, series_name)
                        result["rows"].extend(p.row for p in pairs)
                signal.alarm(0)
            time.sleep(.2)
            audit.collect()
            result["audit"] = audit.events
        require(not call(*net(tx, "nft", "list", "tables")), "unexpected packet filter")
        return result


revoke_workload.live_log = True
main(revoke_workload)

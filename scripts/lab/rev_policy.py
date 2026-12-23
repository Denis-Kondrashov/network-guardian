"""Guest-only. Exclusive add, checked replacement and removal of one private profile."""


def now():
    return time.time_ns() // 1000


class RevDecisions(Decisions):
    def confirm_write(self, pid):
        # file_perm can report multiple denials for one write. Hold the
        # writer until the short burst has drained and retain every serial.
        start = self.confirmed
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline:
            self.collect()
            if len(self.events) > start and not select.select([self.sock], [], [], .01)[0]:
                burst = self.events[start:]
                require(all(f" pid={pid} " in s and 'operation="file_perm"' in s for s in burst),
                        "unrelated write decision")
                self.confirmed = len(self.events)
                return list(range(start+1, self.confirmed+1))
            select.select([self.sock], [], [], .005)
        raise RuntimeError("missing write audit")


class RevPolicy(Policy):
    def __init__(self, folder):
        super().__init__(folder)
        self.deny = self.source.replace("  audit deny network inet,", "  network unix,\n  audit deny network inet,")
        self.allow = self.deny.replace("audit deny network", "network")
        self.active = None
        self.history = []

    def fingerprint(self):
        self.check(self.active is not None)
        if self.active is None:
            return None
        root = Path("/sys/kernel/security/apparmor/policy/profiles")
        matches = [d for d in root.glob(self.name + ".*") if (d / "name").read_text().strip() == self.name]
        require(len(matches) == 1, f"policy metadata unavailable: {matches}")
        return (matches[0] / "sha256").read_text().strip()

    def change(self, state, recovery=None):
        before = self.fingerprint()
        if self.active:
            require(before == self.history[-1]["hash"], "foreign policy replacement")
        source = {"allow": self.allow, "deny": self.deny, None: self.active}[state]
        flag = "-R" if state is None else ("-r" if self.active else "-a")
        start = now()
        if recovery:
            require(flag == "-r", "only replace a private policy")
            if state == "allow":
                recovery.refresh()
            recovery.command(state)
            recovery.crash(2 if state == "deny" else 4)
        else:
            call("apparmor_parser", flag, "-K", text=source)
        self.active = source if state else None
        result = dict(state=state, start=start, flag=flag, hash=self.fingerprint(), confirmed=now())
        self.history.append(result)
        return result

    def cleanup(self):
        if self.active:
            self.change(None)
        require(self.before == self.profiles(), "profile inventory changed")


class Recovery:
    """Independent supervisor kills only its own verified, pipe-blocked child."""
    def __init__(self, pairs, policy, stack):
        self.pairs = pairs
        self.policy = policy
        self.stack = stack
        self.log = []
        self.pairs[0].row["crashes"] = self.log
        self.start()

    def inventory(self):
        claims = []
        for pair in self.pairs:
            for probe in (pair.p, pair.c, pair.heir):
                t = probe.inspect()
                claims.append([t[k] for k in ("pid", "start_ticks", "net", "label", "links")])
        return claims

    def refresh(self):
        self.proc.stdin.write("refresh " + json.dumps(self.inventory()) + "\n")
        self.proc.stdin.flush()
        require(self.proc.stdout.readline().strip() == "refresh", "refresh failed")

    def start(self):
        self.claims = claims = self.inventory()
        self.proc = proc = sp.Popen(["python3", "-I", "-B", "-u", "-c", COORDINATOR, RUN,
                                     self.policy.name], stdin=sp.PIPE, stdout=sp.PIPE, text=True)
        self.stack.callback(stop_child, proc)
        self.stack.callback(proc.stdin.close)
        fingerprint = self.policy.fingerprint()
        proc.stdin.write(json.dumps([claims, fingerprint, self.policy.deny, self.policy.allow])+"\n")
        proc.stdin.flush()
        require(json.loads(proc.stdout.readline()) == [proc.pid, fingerprint, len(claims)],
                "coordinator reconciliation failed")
        self.ready = now()

    def command(self, op):
        self.proc.stdin.write(op + "\n")
        self.proc.stdin.flush()
        require(self.proc.stdout.readline().strip() == op, "lost coordinator response")

    def crash(self, index):
        proc = self.proc
        base = Path("/proc", str(proc.pid))
        handle = os.pidfd_open(proc.pid)
        try:
            require(proc.poll() is None and (base/"exe").samefile("/usr/bin/python3")
                    and (base/"cmdline").read_bytes().split(b"\0")[-3:] ==
                    [RUN.encode(), self.policy.name.encode(), b""], "unknown coordinator")
            signal.pidfd_send_signal(handle, signal.SIGKILL)
            require(proc.wait(timeout=2) == -9, "coordinator survived")
        finally:
            os.close(handle)
        event = dict(index=index, pid=proc.pid, ready=self.ready, death=now(), rc=proc.returncode)
        for pair in self.pairs:
            pair.c.issue("C"+str(index), pair.send_op(), arg="token")
        pair = self.pairs[0]
        pair.p.issue("G"+str(index), pair.send_op(), arg="token")
        self.start()
        event.update(replacement=self.proc.pid, claims=self.claims, resumed=self.ready,
                     fingerprint=self.policy.fingerprint())
        self.log.append(event)

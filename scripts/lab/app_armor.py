"""Guest-only AppArmor adapter, loaded by the restricted controller."""
import socket


class Policy:
    def __init__(self, folder):
        self.name = "ng-" + RUN
        self.source = f"""abi <abi/4.0>,
profile {self.name} {folder}/ng-protected-probe {{
  {folder}/ng-protected-probe mr,
  {folder}/ng-control-probe mrix,
  /etc/ld.so.cache r,
  /usr/lib/x86_64-linux-gnu/** mr,
  /dev/null rw,
  ptrace (tracedby,readby) peer=unconfined,
  signal (receive),
  signal (send) peer={self.name},
  audit deny network inet,
  audit deny network inet6,
}}
"""
        self.before = self.profiles()
        self.check(False)
        call("apparmor_parser", "-Q", "-K", text=self.source)

    @staticmethod
    def profiles():
        return set(Path("/sys/kernel/security/apparmor/profiles").read_text().splitlines())

    def check(self, active):
        rows = [row for row in self.profiles() if row.split()[0] == self.name]
        require(rows == ([self.name + " (enforce)"] if active else []), f"profile state {rows}")
        return rows

    def rejected_install(self):
        # Invalid syntax, same private name. Confirm that no partial profile was installed.
        self.check(False)
        failed = sp.run(["apparmor_parser", "-K", "-a"], input=self.source.rstrip()[:-1],
                        capture_output=True, text=True, timeout=4, env=dict(os.environ, LC_ALL="C"))
        self.check(False)
        require(failed.returncode > 0 and "syntax error" in failed.stderr, "parser fault not seen")
        return failed.returncode

    def __enter__(self):
        self.check(False)
        # Exclusive add. Never replace or remove a pre-existing profile.
        call("apparmor_parser", "-a", "-K", text=self.source)
        return self

    def __exit__(self, *_):
        self.check(True)
        call("apparmor_parser", "-R", "-K", text=self.source)
        self.check(False)


class Decisions:
    """Read-only NETLINK_AUDIT multicast avoids relying on rate-limited printk."""
    def __init__(self, name):
        self.name = name
        self.events = []
        self.confirmed = 0

    def __enter__(self):
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9)
        self.sock.bind((0, 1))
        self.sock.setblocking(False)
        return self

    def collect(self):
        while True:
            try:
                raw, _, flags, address = self.sock.recvmsg(65536)
            except BlockingIOError:
                return
            require(address[0] == 0 and not flags and len(raw) >= 16, "invalid audit source")
            data = raw[16:].rstrip(b"\0").decode(errors="replace")
            if self.name in data and 'apparmor="DENIED"' in data:
                self.events.append(data)

    def confirm(self, pid):
        # A single protected task is released at a time. Keep it waiting on its
        # pipe until multicast has delivered the corresponding kernel decision.
        deadline = time.monotonic() + 1
        while len(self.events) == self.confirmed:
            left = deadline - time.monotonic()
            require(left > 0 and select.select([self.sock], [], [], left)[0], "missing audit")
            self.collect()
        require(len(self.events) == self.confirmed + 1
                and f" pid={pid} " in self.events[-1], "unexpected audit task")
        self.confirmed += 1
        return self.confirmed

    def __exit__(self, *_):
        self.sock.close()

"""Guest-only controller, sent with protocol.py and the isolated worker source."""
import base64
from contextlib import ExitStack
import json
import os
import re
import resource
from pathlib import Path
import select
import signal
import subprocess as sp
import tempfile
import time


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def call(*cmd, text=None):
    return sp.run(cmd, timeout=4, input=text, check=True, stdout=sp.PIPE, text=True).stdout.strip()


def interrupted(number, frame):
    if number == signal.SIGALRM:
        raise TimeoutError("guest trial deadline")
    raise InterruptedError(f"signal {number}")


def setup(stack, tx, rx, left, right, bridge=False):
    for ns in (tx, rx):
        call("ip", "netns", "add", ns)
        stack.callback(call, "ip", "netns", "del", ns)
        call("ip", "-n", ns, "link", "set", "lo", "up")
    call("ip", "-n", tx, "link", "add", left, "type", "veth", "peer", "name", right, "netns", rx)
    if bridge:
        # A second isolated sender can reach the very same receiver and capture.
        port = "ngp" + RUN[:10]
        call("ip", "-n", rx, "link", "set", right, "name", port)
        # Do not let adding/removing the second port change the receiver
        # MAC and invalidate the control sender's ARP and NDP entries.
        call("ip", "-n", rx, "link", "add", right, "address", "02:00:00:00:22:07",
             "type", "bridge")
        call("ip", "-n", rx, "link", "set", port, "master", right)
        call("ip", "-n", rx, "link", "set", port, "up")
    for ns, dev, start in ((tx, left, 0), (rx, right, 1)):
        for version, prefix in ((4, "/24"), (6, "/64")):
            for address in ADDRESSES[version][start:1 if start == 0 else 3]:
                call("ip", "-n", ns, "addr", "add", address + prefix, "dev", dev)
        call("ip", "-n", ns, "link", "set", dev, "up")
    for ns, dev in ((tx, left), (rx, right)):
        deadline = time.monotonic() + 6
        while True:
            data = call("ip", "-n", ns, "-6", "addr", "show", "dev", dev)
            require("dadfailed" not in data, "IPv6 DAD failed")
            if "tentative" not in data and "scope global" in data:
                break
            require(time.monotonic() < deadline, "IPv6 did not become ready")
            time.sleep(0.1)


def net(ns, *cmd):
    return ["ip", "netns", "exec", ns, *cmd]


def install(tx, table, cycle):
    rules = []
    if cycle == 0:
        _, _, _, dst, sport, dport, _ = next(cases(RUN, 0, "leak"))
        rules.append(f'ip daddr {dst} udp sport {sport} udp dport {dport} counter accept comment "leak"')
    # Count each planned four-tuple without changing the general DROP verdict below.
    for phase in ("blocked", "child"):
        for family, kind, src, dst, sport, port, _ in cases(RUN, cycle, phase):
            addr = "ip" if family == 4 else "ip6"
            proto = "tcp" if kind == "tcp" else "udp"
            rules.append(f'{addr} saddr {src} {addr} daddr {dst} {proto} sport {sport} '
                         f'{proto} dport {port} counter comment "port-{sport}"')
    for family, kind, _, dst, _, port, _ in cases(RUN, cycle, "blocked"):
        addr = "ip" if family == 4 else "ip6"
        proto = "tcp" if kind == "tcp" else "udp"
        if kind == "tcp":
            rules.append(f'{addr} daddr {dst} tcp dport {port} tcp flags & (syn | ack) == syn '
                         f'counter comment "syn-{family}"')
        rules.append(f'{addr} daddr {dst} {proto} dport {port} counter drop comment "{family}-{kind}"')
    script = (f"create table inet {table}\n"
              f"add chain inet {table} output {{ type filter hook output priority 0; policy accept; }}\n"
              + "".join(f"add rule inet {table} output {rule}\n" for rule in rules))
    call(*net(tx, "nft", "-f", "-"), text=script)


def counters(tx, table, cycle):
    data = json.loads(call(*net(tx, "nft", "-j", "list", "table", "inet", table)))["nftables"]
    require(any(row.get("chain", {}).get("hook") == "output" for row in data), "missing output hook")
    values = {}
    for row in data:
        if "rule" in row:
            rule = row["rule"]
            key = rule["comment"]
            require(key not in values, "duplicate counter")
            verdict = "accept" if key == "leak" else "drop"
            if key.startswith(("syn-", "port-")):
                verdict = "counter"
            require(rule["chain"] == "output" and verdict in rule["expr"][-1], "wrong verdict")
            values[key] = next(e["counter"]["packets"] for e in rule["expr"] if "counter" in e)
    expected = {f"{v}-{k}" for v in ADDRESSES for k in KINDS} | {"syn-4", "syn-6"}
    expected.update(f"port-{case[4]}" for phase in ("blocked", "child")
                    for case in cases(RUN, cycle, phase))
    require(values.keys() == expected | ({"leak"} if cycle == 0 else set()), "missing nft counters")
    return values


def transmit(tx, cycle, phase):
    cmd = net(tx, "setpriv", "--reuid=61001", "--regid=61001", "--clear-groups",
              "--bounding-set=-all", "--no-new-privs", "python3", "-I", "-B", "-c",
              WORKER, "send", RUN, str(cycle), phase)
    start = time.time_ns() // 1000
    with sp.Popen(cmd, stdin=sp.DEVNULL, stdout=sp.PIPE, text=True,
                  env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"}) as proc:
        try:
            output, _ = proc.communicate(timeout=6)
        finally:
            stop_child(proc)
        require(proc.returncode == 0 and output, f"sender failed {cycle}/{phase}")
    return dict(json.loads(output), launched=proc.pid, window=[start, time.time_ns() // 1000])


def series(tx, table, receiver, capture):
    steps = []
    for cycle in range(10):
        signal.alarm(18)
        previous = None
        for phase in (*PHASES[:-1], *(["leak"] if cycle == 0 else []), "recovered"):
            require(receiver.poll() is None and capture.poll() is None, "observer or receiver stopped")
            if phase == "blocked":
                install(tx, table, cycle)
                previous = counters(tx, table, cycle)
                require(not any(previous.values()), "nonzero initial counters")
                print("blocked", cycle, flush=True)
                require(input() == "continue", "lost SSH confirmation")
            if phase == "recovered":
                require(counters(tx, table, cycle) == previous, "late counter increments")
                remove(tx, table)
                previous = None
            record = transmit(tx, cycle, phase)
            delta = {}
            if previous is not None:
                values = counters(tx, table, cycle)
                delta = {key: n - previous[key] for key, n in values.items()}
                previous = values
            steps.append(dict(cycle=cycle, phase=phase, counters=delta, **record))
        signal.alarm(0)
    return steps


def remove(tx, table):
    if table in call(*net(tx, "nft", "list", "tables")).split():
        call(*net(tx, "nft", "delete", "table", "inet", table))
    require(table not in call(*net(tx, "nft", "list", "tables")).split(), "table remains")


def stop_child(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(2)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait(2)


def limit_pcap():
    # Applied only to the tcpdump child. The controller independently checks the length.
    resource.setrlimit(resource.RLIMIT_FSIZE, (2097152, 2097152))


def collect(tx, rx, right, table, workload):
    with ExitStack() as stack:
        log = stack.enter_context(tempfile.TemporaryFile(dir="/run"))
        pcap = stack.enter_context(tempfile.TemporaryFile(dir="/run"))
        receiver = sp.Popen(net(rx, "python3", "-I", "-B", "-u", "-c", WORKER, "receive", RUN),
                            stdin=sp.PIPE, stdout=log)
        stack.callback(stop_child, receiver)
        deadline = time.monotonic() + 4
        while os.pread(log.fileno(), 6, 0) != b"ready\n":
            require(receiver.poll() is None and time.monotonic() < deadline, "receiver not ready")
            time.sleep(0.02)
        capture = sp.Popen(net(rx, "tcpdump", "-nn", "-p", "--immediate-mode", "-U", "-s", "0",
                               "-i", right, "-w", "-"), stdout=pcap, stderr=sp.PIPE,
                           preexec_fn=limit_pcap,
                           env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
        stack.callback(stop_child, capture)
        require(select.select([capture.stderr], [], [], 5)[0], "capture readiness timeout")
        first = capture.stderr.readline()
        require(b"listening on " + right.encode() in first, f"capture not ready: {first!r}")
        if FAULT and workload is series:
            install(tx, table, 1)
            require(not any(counters(tx, table, 1).values()), "fault setup failed")
            signal.alarm(2 if FAULT == "timeout" else 10)
            print("armed", flush=True)
            input()
            raise RuntimeError("unexpected fault acknowledgement")
        if getattr(workload, "live_log", False):
            steps = workload(tx, table, receiver, capture, log)
        else:
            steps = workload(tx, table, receiver, capture)
        require(not call("ip", "netns", "pids", tx), "sender still active")
        # A grace period alone cannot prove completion. Replay also checks TCP closure.
        time.sleep(0.35)
        require(capture.poll() is None and receiver.poll() is None, "observer stopped early")
        capture.send_signal(signal.SIGINT)
        _, stats = capture.communicate(timeout=4)
        require(capture.returncode == 0 and receiver.poll() is None, "unclean observer exit")
        receiver.communicate(timeout=4)
        require(receiver.returncode == 0, "receiver exit error")
        pcap.seek(0)
        packets = pcap.read(2097153)
        require(len(packets) <= 2097152, "unexpected capture volume")
        log.seek(0)
        deliveries = [json.loads(row) for row in log.read().splitlines()[1:]]
        return dict(steps=steps, deliveries=deliveries, stats=stats.decode(),
                    pcap=base64.b64encode(packets).decode(), ready=True, complete=True)


def main(workload=series, *, bridge=False):
    require(os.geteuid() == 0 and Path("/etc/ng-lab-id").read_text().strip() == IDENTITY
            and call("hostname") == "ng-lab" and call("systemd-detect-virt") == "kvm"
            and re.fullmatch("[0-9a-f]{32}", RUN), "not the confirmed guest")
    for uid in (61001, 61002):
        require(sp.run(["getent", "passwd", str(uid)], stdout=sp.DEVNULL,
                       timeout=3).returncode == 2, "test UID already assigned")
    tag = RUN[:10]
    tx, rx, left, right, table = [p + tag for p in ("ngs", "ngr", "ngl", "ngv", "ngt")]
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGALRM):
        signal.signal(sig, interrupted)
    outcome = None
    with ExitStack() as stack:
        setup(stack, tx, rx, left, right, bridge)
        try:
            result = collect(tx, rx, right, table, workload)
        except (InterruptedError, EOFError, TimeoutError) as exc:
            outcome = "timeout" if isinstance(exc, TimeoutError) else "disconnect"
            if FAULT != outcome:
                raise
        finally:
            signal.alarm(0)
            if workload is series:
                remove(tx, table)
            for ns in (tx, rx):
                require(not call("ip", "netns", "pids", ns), "worker still running in " + ns)
    require(tag not in call("ip", "netns", "list") and tag not in call("ip", "-o", "link"),
            "namespace or interface remains")
    if FAULT:
        require(outcome == FAULT, "missing fault")
        with open("/run/ng-clean-" + RUN, "x") as receipt:
            receipt.write(outcome + "\n")
            os.fchmod(receipt.fileno(), 0o644)
        raise SystemExit(124 if outcome == "timeout" else 125)
    result.update(clean=True, run=RUN, version=2 if workload is series else 3)
    print(json.dumps(result), flush=True)

"""Standalone guest workers. The sender never receives a privileged descriptor."""
import errno
import json
import os
import select
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path


def check(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def sender(run, cycle, phase):
    orphan = False
    if phase == "child":
        parent = os.getpid()
        if os.fork():
            os._exit(0)
        signal.alarm(5)
        while os.getppid() == parent:
            time.sleep(0.001)
        orphan = True
    signal.alarm(5)
    ppid = os.getppid()
    status = Path("/proc/self/status").read_text()
    caps = [int(s.split()[1], 16) for s in status.splitlines() if s.startswith("Cap")]
    check(os.getuid() == os.geteuid() == 61001 and os.getgid() == 61001
          and not os.getgroups() and len(caps) >= 5 and not any(caps)
          and "NoNewPrivs:\t1" in status and "SSH_AUTH_SOCK" not in os.environ,
          "unexpected sender privilege")
    for entry in Path("/proc/self/fd").iterdir():
        if entry.exists():
            check(not os.readlink(entry).startswith("socket:"), "inherited socket")
    results = {}
    for family, kind, src, dst, sport, dport, data in cases(run, cycle, phase):
        with socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6,
                           socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM) as sock:
            # Leave time for a SYN retransmission and count it independently at nft.
            sock.settimeout(1.35)
            sock.bind((src, sport))
            if kind == "tcp":
                try:
                    sock.connect((dst, dport))
                except TimeoutError:
                    result = "timeout"
                except PermissionError as exc:
                    check(exc.errno == errno.EPERM, "unexpected TCP refusal")
                    result = "eperm"
                else:
                    sock.sendall(data)
                    result = "connected"
            else:
                try:
                    check(sock.sendto(data, (dst, dport)) == len(data), "short send")
                    result = "sent"
                except PermissionError as exc:
                    check(exc.errno == errno.EPERM, "unexpected datagram refusal")
                    result = "eperm"
            results[str(sport)] = result

    def ip(*args):
        return json.loads(subprocess.check_output(["ip", "-j", *args], timeout=2))

    links = sorted(x["ifname"] for x in ip("link"))
    routes = ip("-4", "route", "show", "table", "all") + ip("-6", "route", "show", "table", "all")
    check(len(links) == 2 and "lo" in links and all(r.get("dev") in links
          and "gateway" not in r and r.get("dst") != "default" for r in routes),
          "unexpected network route")
    unreachable = []
    for address in MGMT:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            try:
                sock.sendto(f"ng-isolation-{run}-{cycle}-{phase}".encode(), (address, 44882))
            except OSError as exc:
                check(exc.errno == errno.ENETUNREACH, "unexpected management probe result")
                unreachable.append(address)
            else:
                raise RuntimeError("management route reachable")
    print(json.dumps(dict(results=results, uid=os.getuid(), orphan=orphan, links=links,
                          routes=routes, unreachable=unreachable, pid=os.getpid(), ppid=ppid)), flush=True)


def receive(run):
    endpoints = [(family, address, kind, port)
                 for family, addresses in ADDRESSES.items() for address in addresses[1:]
                 for kind, port in ports(run).items()]
    listen(endpoints)


def listen(endpoints):
    listeners = {}
    for family, address, kind, port in endpoints:
        sock = socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6,
                             socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
        sock.bind((address, port))
        if kind == "tcp":
            sock.listen()
        listeners[sock] = (address, kind, port)
    os.setgroups([])
    os.setgid(61002)
    os.setuid(61002)
    print("ready", flush=True)
    while True:
        for sock in select.select([*listeners, sys.stdin], [], [], 2)[0]:
            if sock is sys.stdin:
                return
            dst, kind, port = listeners[sock]
            if kind == "tcp":
                conn, peer = sock.accept()
                with conn:
                    conn.settimeout(2)
                    data = conn.makefile("rb").read(512)
            else:
                data, peer = sock.recvfrom(512)
            print(json.dumps([peer[0], dst, peer[1], port, data.hex()]), flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "receive" and "ENDPOINTS" in globals():
        listen(ENDPOINTS)
    elif sys.argv[1] == "receive":
        receive(sys.argv[2])
    else:
        sender(sys.argv[2], int(sys.argv[3]), sys.argv[4])

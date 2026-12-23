"""Guest-only peer. Record each complete line before acknowledging PRE."""
import json
import os
import select
import socket
import sys
import time

listeners = {}
clients = {}
for af, host, kind, port in ENDPOINTS:
    server = socket.socket(socket.AF_INET if af == 4 else socket.AF_INET6,
                           socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
    server.bind((host, port))
    if kind == "tcp":
        server.listen()
    listeners[server] = kind
os.setgroups([])
os.setgid(61002)
os.setuid(61002)
print("ready", flush=True)


def record(sock, peer, data):
    host, port = sock.getsockname()[:2]
    print(json.dumps([*peer[:2], host, port, data.decode("ascii"), time.time_ns() // 1000]),
          flush=True)


while True:
    for s in select.select([*listeners, *clients, sys.stdin], [], [], 2)[0]:
        if s is sys.stdin:
            if clients:
                raise RuntimeError("active TCP peer at shutdown")
            sys.exit(0)
        if s in clients:
            peer, pending = clients[s]
            data = s.recv(4096)
            if not data:
                if pending:
                    raise RuntimeError("partial record at EOF")
                del clients[s]
                s.close()
                continue
            lines = (pending + data).split(b"\n")
            clients[s] = peer, lines.pop()
            for line in lines:
                record(s, peer, line + b"\n")
        elif listeners[s] == "tcp":
            conn, peer = s.accept()
            clients[conn] = peer, b""
        else:
            data, peer = s.recvfrom(65535)
            record(s, peer, data)

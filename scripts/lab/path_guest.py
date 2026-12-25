"""Additional observers for the disposable tree trial. No admission logic."""
import socket
import struct

LOCAL = "127.0.0.1"
RECEIVER = r'''
import os, select, socket, struct, sys, json
run = sys.argv[1]
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(("127.0.0.1", 24002))
peers = {}
listeners = [udp, sys.stdin]
if sys.argv[2] == "main":
    server = socket.socket()
    server.bind(("127.0.0.1", 24001))
    server.listen()
    listeners.append(server)
print("ready")
while True:
    ready, _, _ = select.select([*listeners, *peers], [], [], 40)
    assert ready
    for s in ready:
        if s == sys.stdin:
            cmd = input()
            if cmd == "end":
                assert not peers
                sys.exit(0)
            sock, = [p for p in peers if peers[p] == int(cmd)]
            print(json.dumps(["cut", peers.pop(sock)]))
            sock.close()
        elif s == udp:
            buf = udp.recv(128)
            print(json.dumps(["udp", buf.hex()]))
        elif s in listeners:
            peer, addr = s.accept()
            peer.settimeout(2)
            peers[peer] = addr[1]
            peer.sendall(run.encode() + struct.pack("!I", peer.fileno()))
            print(json.dumps(["open", addr[1]]))
        else:
            buf = s.recv(29, socket.MSG_WAITALL)
            if not buf:
                print(json.dumps(["eof", peers.pop(s)]))
                s.close()
            else:
                assert len(buf) == 29
                print(json.dumps(["frame", peers[s], buf.hex()]))
                s.sendall(b"K" + buf)
'''


class LocalObserver:
    def __init__(self, stack, name=None):
        self.name = name
        self.log = stack.enter_context(tempfile.TemporaryFile(dir="/run"))
        self.pcap = stack.enter_context(tempfile.TemporaryFile(dir="/run"))
        prefix = net(name) if name else []
        self.capture = sp.Popen([*prefix, "tcpdump", "-nn", "-p", "--immediate-mode", "-U",
                                 "-s", "0", "-i", "lo", "-w", "-", "tcp port 24001 or udp port 24002"],
                                stdout=self.pcap, stderr=sp.PIPE, preexec_fn=limit_pcap,
                                env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
        stack.callback(stop_child, self.capture)
        require(select.select([self.capture.stderr], [], [], 4)[0]
                and b"listening on lo" in self.capture.stderr.readline(), "capture not ready")
        self.receiver = sp.Popen([*prefix, "setpriv", "--reuid=61002", "--regid=61002", "--clear-groups",
                                  "--bounding-set=-all", "--no-new-privs", "python3", "-I", "-B", "-u",
                                  "-c", RECEIVER, RUN, "group" if name else "main"],
                                 stdin=sp.PIPE, stdout=self.log)
        stack.callback(stop_child, self.receiver)
        self.wait_for(b"ready\n")
        info = sample(self.receiver.pid)
        require(info["uid"] == [61002]*4 and info["caps"] == [0]*5 and info["nnp"] == 1 and
                info["net"] == devino(Path("/run/netns", name) if name else Path("/proc/self/ns/net")),
                "receiver identity")
        self.ticks = info["ticks"]

    def wait_for(self, data):
        until = time.monotonic()+3
        while data not in os.pread(self.log.fileno(), 65536, 0):
            require(self.receiver.poll() is None and self.capture.poll() is None
                    and time.monotonic() < until, "missing receiver event")
            time.sleep(0.01)

    def cut(self, port):
        self.receiver.stdin.write(f"{port}\n".encode())
        self.receiver.stdin.flush()
        self.wait_for(json.dumps(["cut", port]).encode())

    def control(self, n):
        data = struct.pack("!cQQIQ", b"C", 0, n, 0, 0)
        with socket.create_connection((LOCAL, 24001), timeout=2) as client:
            require(client.recv(36, socket.MSG_WAITALL)[:32] == RUN.encode(), "control receiver")
            client.sendall(data)
            require(client.recv(30, socket.MSG_WAITALL) == b"K"+data, "control reply")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.sendto(data, (LOCAL, 24002))
        self.wait_for(json.dumps(["udp", data.hex()]).encode())

    def finish(self):
        time.sleep(0.25)
        require(self.receiver.poll() is None and self.capture.poll() is None, "observer lost")
        self.receiver.communicate(b"end\n", timeout=4)
        self.capture.send_signal(signal.SIGINT)
        _, stats = self.capture.communicate(timeout=4)
        require(self.capture.returncode == self.receiver.returncode == 0, "unclean observer")
        self.log.seek(0)
        self.pcap.seek(0)
        data = self.pcap.read(2097153)
        require(len(data) <= 2097152, "capture size")
        return dict(name=self.name, events=[json.loads(x) for x in self.log.read().splitlines()[1:]],
                    stats=stats.decode(), pcap=base64.b64encode(data).decode(), complete=True)


def start_receiver(stack, folder, pids):
    verified_guest()
    for table in ("passwd", "group"):
        require(sp.run(["getent", table, "61002"], timeout=3, stdout=sp.DEVNULL).returncode == 2,
                "receiver ID busy")
    observer = LocalObserver(stack)
    pids.update([observer.receiver.pid, observer.capture.pid])
    receipt = folder/"receiver"
    with receipt.open("x") as out:
        stack.callback(receipt.unlink)
        receipt.chmod(0o600)
        out.write(f"{observer.receiver.pid} {observer.ticks}\n")
    observer.control(1)
    return observer


def path_checkpoint(stack, observers, pids, n, row, result):
    if n == 0:
        for group in row["groups"]:
            observer = LocalObserver(stack, group["name"])
            observers.append(observer)
            pids.update([observer.receiver.pid, observer.capture.pid])
    for group, view in zip(row["groups"], row["os"], strict=True):
        if group["phase"] != "Cleaned":
            rules = json.loads(call(*net(group["name"], "nft", "-j", "list", "ruleset")))["nftables"]
            view["drops"] = [r["rule"]["expr"][1]["counter"]["packets"] for r in rules[3:]]
            require(len(rules) == 5 and all("drop" in r["rule"]["expr"][-1] for r in rules[3:]),
                    "unexpected rules")
    if n == 3:
        observers[0].cut(row["cli"]["groups"][0]["local_path"]["port"])
    if n in (6, 8):
        result.append(observers[1 if n == 6 else 2].finish())
    if n == 9:
        observers[0].control(2)
        result.append(observers[0].finish())

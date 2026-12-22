"""Workload definitions. The verifier has its own acceptance matrix and port oracle."""
import struct

from protocol import ADDRESSES

PORTS = {"tcp": 24001, "udp": 24002, "dns": 53}
PROGRAMS = ("protected", "control")


def endpoints(minimal):
    return [(af, ADDRESSES[af][1], kind, port)
            for af in (4, 6) for kind, port in PORTS.items()
            if not minimal or (af, kind) == (4, "udp")]


def payload(run, af, kind, port):
    data = f"ng-{run}-{port}".encode()
    if kind == "dns":
        data = (struct.pack("!6H", port, 256, 1, 0, 0, 0) + bytes([len(data)])
                + data + b"\x04test\0" + struct.pack("!HH", 1 if af == 4 else 28, 1))
    return data


def plan(run, minimal):
    number = 0
    for cycle in range(1 if minimal else 10):
        modes = ["before", "direct", "after"]
        if not minimal:
            modes[2:2] = ["plain", "managed", "early", "fork", "exec", "orphan", "live", "absent"]
        for mode in modes:
            for af, _, kind, _ in endpoints(minimal):
                pair = []
                count = 3 if mode == "live" else 1
                for role in PROGRAMS:
                    lane = (role == "control") ^ (cycle % 2)
                    first = (19000 if minimal else 25000) + number + 4000 * lane
                    ports = list(range(first, first + count))
                    pair.append(dict(cycle=cycle, mode=mode, af=af, kind=kind, role=role,
                                     ports=ports, data=[payload(run, af, kind, p).hex() for p in ports]))
                yield pair[::-1] if cycle % 2 else pair
                number += count
    if not minimal:
        yield [dict(cycle=10, mode="leak", af=4, kind="udp", role="protected",
                    ports=[32001], data=[payload(run, 4, "udp", 32001).hex()])]

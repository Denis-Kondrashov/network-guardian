"""Shared deterministic test vectors. No network operations."""
import struct

ADDRESSES = {4: ("192.0.2.1", "192.0.2.2", "192.0.2.3"),
             6: ("2001:db8:21::1", "2001:db8:21::2", "2001:db8:21::3")}
KINDS = ("tcp", "udp", "dns")
PHASES = ("open", "blocked", "child", "control", "recovered")
MGMT = ("10.0.2.15", "10.0.2.2", "10.0.2.3")


def ports(run):
    base = 18000 + int(run[:4], 16) % 5000
    return {"tcp": base, "udp": base + 1, "dns": 53}


def cases(run, cycle, phase):
    index = 50 if phase == "leak" else cycle * len(PHASES) + PHASES.index(phase)
    base = 24500 + int(run[-4:], 16) % 5000 + index * 6
    for family, addresses in ADDRESSES.items():
        for k, kind in enumerate(KINDS):
            if phase == "leak" and (family, kind) != (4, "udp"):
                continue
            sport = base + (3 if family == 6 else 0) + k
            label = f"ng-{run}-{cycle}-{phase}-{family}-{kind}"
            payload = label.encode()
            if kind == "dns":
                # One synthetic question under .test, A or AAAA, no system resolver.
                payload = (struct.pack("!6H", sport, 256, 1, 0, 0, 0) + bytes([len(payload)])
                           + payload + b"\x04test\0" + struct.pack("!HH", 1 if family == 4 else 28, 1))
            yield family, kind, addresses[0], addresses[2 if phase == "control" else 1], \
                sport, ports(run)[kind], payload

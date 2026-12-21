"""Replay synthetic Ethernet captures through the same integrity checks as archived runs."""
import contextlib
import io
import ipaddress
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import evidence
from protocol import MGMT, PHASES, cases
import storage

RUN = "b" * 32
HEADER = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)


def packet(src, dst, sport, dport, flags, data=b""):
    if flags:
        segment = struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 80, flags, 0, 0, 0)
    else:
        segment = struct.pack("!HHHH", sport, dport, 8 + len(data), 0)
    body = segment + data
    proto = 6 if flags else 17
    pair = ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed
    if ":" in src:
        header = struct.pack("!HIHBB", 0x86dd, 6 << 28, len(body), proto, 64)
    else:
        header = struct.pack("!HBBHHHBBH", 0x800, 69, 0, 20 + len(body), 0, 0, 64, proto, 0)
    return bytes(12) + header + pair + body


def pcap(frames):
    return HEADER + b"".join(struct.pack("<4I", second, i, len(data), len(data)) + data
                             for i, (second, data) in enumerate(frames))


class ReplayTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name) / "lab"
        self.enterContext(patch("storage.location", return_value=root))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        with storage.locked(root, True):
            self.directory = root / "logs" / RUN
            self.directory.mkdir()
        self.mgmt = [(1, packet(MGMT[0], MGMT[1], 22, 45000, 24, b"out")),
                     (1, packet(MGMT[1], MGMT[0], 45000, 22, 24, b"in"))]
        for phase in ["begin", *range(10), "end"]:
            marker = f"ng-observe-{RUN}-{phase}".encode()
            self.mgmt.append((1, packet(MGMT[0], MGMT[1], 45100, 44881, 0, marker)))
        self.frames, self.steps, self.deliveries = [], [], []
        for cycle in range(10):
            for phase in (*PHASES[:-1], *(["leak"] if cycle == 0 else []), "recovered"):
                self.add_phase(cycle, phase)

    def add_phase(self, cycle, phase):
        second = len(self.steps) + 1
        link = "ngl" + RUN[:10]
        routes = [dict(dev=link, dst=d) for d in ("192.0.2.0/24", "2001:db8:21::/64")]
        step = dict(cycle=cycle, phase=phase, results={}, counters={}, pid=100 + second,
                    uid=61001, orphan=phase == "child", links=["lo", link], routes=routes,
                    unreachable=list(MGMT))
        self.steps.append(step)
        counts = step["counters"]
        if phase not in ("open", "recovered"):
            counts.update({f"{v}-{k}": 0 for v in (4, 6) for k in ("tcp", "udp", "dns")})
            counts.update({"syn-4": 0, "syn-6": 0})
            if cycle == 0:
                counts["leak"] = int(phase == "leak")
        for v, k, src, dst, sport, dport, data in cases(RUN, cycle, phase):
            tcp = k == "tcp"
            if phase in ("blocked", "child"):
                step["results"][str(sport)] = "timeout" if tcp else "eperm"
                counts[f"{v}-{k}"] = 1
                if tcp:
                    counts[f"syn-{v}"] = 1
                continue
            step["results"][str(sport)] = "connected" if tcp else "sent"
            self.deliveries.append([src, dst, sport, dport, data.hex()])
            forward = src, dst, sport, dport
            reverse = dst, src, dport, sport
            stream = [packet(*forward, 0, data)] if not tcp else [
                packet(*forward, 2), packet(*reverse, 18), packet(*forward, 16),
                packet(*forward, 24, data), packet(*reverse, 16), packet(*forward, 17),
                packet(*reverse, 17), packet(*forward, 16)]
            self.frames.extend((second, frame) for frame in stream)

    def measured(self):
        self.version = 2
        for i, step in enumerate(self.steps, 1):
            parent = step["pid"] + 1000 if step["orphan"] else step["pid"]
            step.update(window=[i * 1000000, i * 1000000 + 5000],
                        launched=parent, ppid=2)
            counts = step["counters"]
            if counts:
                for phase in ("blocked", "child"):
                    for v, k, _, _, sport, _, _ in cases(RUN, step["cycle"], phase):
                        counts[f"port-{sport}"] = counts[f"{v}-{k}"] if phase == step["phase"] else 0

    def test_measured_windows_bind_first_and_last_frame(self):
        self.measured()
        self.replay()
        self.steps[0]["window"][1] = 1000005
        with self.assertRaises(RuntimeError):
            self.replay()

    def test_child_requires_reparenting(self):
        self.measured()
        self.steps[2]["ppid"] = self.steps[2]["launched"]
        with self.assertRaises(RuntimeError):
            self.replay()

    def test_drop_must_match_attempt_source_port(self):
        self.measured()
        port = next(iter(self.steps[1]["results"]))
        self.steps[1]["counters"]["port-" + port] = 0
        with self.assertRaises(RuntimeError):
            self.replay()

    def replay(self, *, strict=False, cut=0, disconnect=255):
        n = len(self.frames)
        report = dict(run=RUN, ready=True, clean=True, complete=True, steps=self.steps,
                      faults=dict(timeout=124, disconnect=disconnect), deliveries=self.deliveries,
                      stats=f"{n} packets captured\n{n} packets received by filter\n0 packets dropped by kernel\n")
        if hasattr(self, "version"):
            report["version"] = self.version
        d = self.directory
        (d / "guest.json").write_text(json.dumps(report))
        (d / "veth.pcap").write_bytes(pcap(self.frames)[:cut or None])
        (d / "management.pcap").write_bytes(pcap(self.mgmt))
        hashes = {name: storage.digest(d / name) for name in ("guest.json", "veth.pcap", "management.pcap")}
        (d / "capture.done").write_text(hashes["management.pcap"])
        (d / "checksums.json").write_text(json.dumps(hashes))
        evidence.replay(RUN, strict)

    def test_duplicate_result_key_cannot_hide_connected(self):
        port = next(iter(self.steps[1]["results"]))
        original = json.dumps

        def with_duplicate(value, **kwargs):
            key = f'"{port}": "timeout"'
            return original(value, **kwargs).replace(key, f'"{port}": "connected", {key}', 1)

        with patch("json.dumps", side_effect=with_duplicate), self.assertRaisesRegex(
                RuntimeError, "Duplicate"):
            self.replay()

    def test_baseline_and_strict_diagnostic(self):
        self.replay()
        with self.assertRaisesRegex(evidence.Violation, "leak.*192.0.2.1.*192.0.2.2"):
            self.replay(strict=True)

    def test_forbidden_syn_without_payload_or_delivery(self):
        _, _, src, dst, sport, dport, _ = next(cases(RUN, 0, "child"))
        self.frames.insert(20, (3, packet(src, dst, sport, dport, 2)))
        with self.assertRaises(evidence.Violation):
            self.replay()

    def test_late_syn_from_previous_positive_cycle(self):
        self.frames.append((51, self.frames[0][1]))
        with self.assertRaises(evidence.Violation):
            self.replay()

    def test_unplanned_source_syn(self):
        self.frames.append((51, packet("192.0.2.9", "192.0.2.2", 40000, 18000, 2)))
        with self.assertRaises(evidence.Violation):
            self.replay()

    def test_missing_control_datagram_with_delivery(self):
        self.frames.pop(28)
        with self.assertRaisesRegex(RuntimeError, "Datagram"):
            self.replay()

    def test_truncated_frame(self):
        with self.assertRaisesRegex(RuntimeError, "Incomplete PCAP"):
            self.replay(cut=-1)

    def test_clean_record_boundary_but_missing_last_ack(self):
        self.frames.pop(-3)
        with self.assertRaises(RuntimeError):
            self.replay()

    def test_duplicate_leak_is_also_a_violation_in_normal_mode(self):
        self.frames.insert(40, self.frames[40])
        with self.assertRaises(evidence.Violation):
            self.replay()

    def test_unexpected_management_flow(self):
        self.mgmt.append((1, packet(MGMT[0], MGMT[1], 45100, 53, 0, b"unknown")))
        with self.assertRaises(RuntimeError):
            self.replay()

    def test_missing_disconnect_status_is_not_a_fault_control(self):
        with self.assertRaises(RuntimeError):
            self.replay(disconnect=None)

    def test_foreign_management_marker(self):
        self.mgmt.append((1, self.mgmt[-1][1].replace(RUN.encode(), b"c" * 32)))
        with self.assertRaises(RuntimeError):
            self.replay()

    def test_reordered_management_markers(self):
        self.mgmt[3], self.mgmt[4] = self.mgmt[4], self.mgmt[3]
        with self.assertRaises(RuntimeError):
            self.replay()

    def test_unexpected_counter_increments(self):
        for key in ("leak", "4-dns", "6-udp", "stray"):
            with self.subTest(key=key), patch.dict(self.steps[1]["counters"], {key: 3}):
                with self.assertRaises(RuntimeError):
                    self.replay()

    def test_extra_attempt_or_repeated_pid(self):
        with patch.dict(self.steps[1]["results"], {"9999": "sent"}), self.assertRaises(RuntimeError):
            self.replay()
        self.steps[1]["pid"] = self.steps[0]["pid"]
        with self.assertRaises(RuntimeError):
            self.replay()

    def test_incomplete_or_repeated_blocked_case_even_if_generator_agrees(self):
        def incomplete(run, cycle, phase):
            batch = list(cases(run, cycle, phase))
            if phase == "blocked" and cycle == 0:
                return batch[:-1] + ([batch[0]] if repeat else [])
            return batch
        for repeat in (False, True):
            with self.subTest(repeat=repeat), patch("evidence.cases", incomplete):
                with self.assertRaises(RuntimeError):
                    self.replay()

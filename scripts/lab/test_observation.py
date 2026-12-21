"""No VM, user profiles, real packet captures or privileges needed."""
import argparse
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import capture
import evidence
import machine
import observe
from protocol import PHASES, cases
import main
import storage


class RecoveryTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "lab"
        self.enterContext(patch("storage.location", return_value=self.root))
        with storage.locked(self.root, True) as identity:
            main.save(self.root, {"id": identity, "port": 2222})

    def test_stop_reaches_verified_qmp_during_long_command(self):
        with storage.locked(self.root, False), patch("machine.stop") as stop:
            main.main(argparse.Namespace(command="stop"))
            stop.assert_called_once()

    def test_failed_publish_leaves_only_old_state(self):
        directory = self.root / "runtime"
        with patch("os.replace", side_effect=OSError("interrupted")), self.assertRaises(OSError):
            main.save(self.root, {})
        self.assertEqual([f.name for f in directory.iterdir()], ["state.json"])
        self.assertEqual(json.loads((directory / "state.json").read_text())["port"], 2222)


class ObservationTest(unittest.TestCase):
    def setUp(self):
        self.run_id = "a" * 32
        self.report = {"ready": True, "clean": True, "complete": True, "stats":
                       "2 packets captured\n2 packets received by filter\n0 packets dropped by kernel\n"}
        self.sample = next(cases(self.run_id, 0, "blocked"))
        self.step = dict(phase="blocked", counters={"4-tcp": 1, "syn-4": 1},
                         results={str(self.sample[4]): "timeout"})

    def test_restricted_profile_cannot_fall_back(self):
        with patch("machine.run", return_value="unsupported"), self.assertRaises(RuntimeError):
            machine.network(2222, "fifo")
        self.assertNotIn("restrict", str(machine.network(2222)))

    def test_capture_loss_or_unflushed_packets(self):
        evidence.observer_health(self.report, 2)
        for stats in ("", self.report["stats"].replace("0 packets", "3 packets"),
                      self.report["stats"].replace("2 packets received", "3 packets received")):
            with self.assertRaises(RuntimeError):
                evidence.observer_health({**self.report, "stats": stats}, 2)

    def test_receiver_or_capture_not_ready(self):
        for flag in ("ready", "complete", "clean"):
            with self.assertRaises(RuntimeError):
                evidence.observer_health({**self.report, flag: False}, 2)

    def test_empty_corrupt_and_truncated_pcap(self):
        header = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        for raw in (b"", b"not a capture", header, header + b"bad",
                    header + struct.pack("<4I", 1, 0, 50, 50) + b"short"):
            with self.assertRaises(RuntimeError):
                list(evidence.packets(raw))

    def test_missing_attempt_or_counter(self):
        evidence.verify_case(self.sample, self.step, [], [])
        for field in ("results", "counters"):
            with self.assertRaises(RuntimeError):
                evidence.verify_case(self.sample, {**self.step, field: {}}, [], [])

    def test_forbidden_syn_without_delivery_is_violation(self):
        _, _, src, dst, sport, dport, _ = self.sample
        frame = (src, dst, sport, dport, "tcp", 2, b"")
        with self.assertRaises(evidence.Violation):
            evidence.verify_case(self.sample, self.step, [frame], [])

    def test_tcp_syn_retries_counted_separately(self):
        self.step["counters"]["4-tcp"] = 2
        with self.assertRaisesRegex(RuntimeError, "SYN"):
            evidence.verify_case(self.sample, self.step, [], [])
        self.step["counters"]["syn-4"] = 2
        _, totals = evidence.verify_case(self.sample, self.step, [], [])
        self.assertEqual((totals["attempts"], totals["syn_retries"], totals["drops"]), (1, 1, 2))

    def test_delivery_without_syn_is_not_a_control(self):
        _, _, src, dst, sport, dport, payload = self.sample
        step = dict(phase="open", results={str(sport): "connected"}, counters={})
        with self.assertRaises(RuntimeError):
            evidence.verify_case(self.sample, step, [], [[src, dst, sport, dport, payload.hex()]])

    def test_ssh_alone_is_not_management_proof(self):
        incoming = ("10.0.2.2", "10.0.2.15", 44000, 22, "tcp", 16, b"ssh")
        outgoing = ("10.0.2.15", "10.0.2.2", 22, 44000, "tcp", 16, b"ssh")
        with self.assertRaisesRegex(RuntimeError, "marker"):
            evidence.management(self.run_id, [incoming, outgoing])
        with self.assertRaisesRegex(RuntimeError, "management interface"):
            evidence.management(self.run_id, [("192.0.2.1", *outgoing[1:])])

    def test_dns_questions_are_unique_and_local(self):
        probes = [case for n in range(10) for phase in PHASES
                  for case in cases(self.run_id, n, phase)]
        self.assertEqual(len({c[4] for c in probes}), 300)
        self.assertTrue(all(c[5] == 53 and b"\x04test\0" in c[-1]
                            for c in probes if c[1] == "dns"))

    def test_capture_limit_is_not_just_a_snaplen(self):
        with tempfile.TemporaryDirectory() as temp, patch("capture.LIMIT", 128):
            root = Path(temp)
            with capture.Capture(root, root / "sink") as sink:
                os.write(sink.fd, b"a" * 129)
                sink.drain()
                self.assertIsNotNone(sink.error)
            self.assertLessEqual(sink.path.stat().st_size, 128)
            with self.assertRaises(RuntimeError):
                capture.verified(root)

    def test_capture_deadline_and_unfinished_capture(self):
        with tempfile.TemporaryDirectory() as temp, patch("capture.SECONDS", 0):
            root = Path(temp)
            with capture.Capture(root, root / "sink") as sink:
                with self.assertRaises(RuntimeError):
                    capture.verified(root)
                sink.drain()
                self.assertIsNotNone(sink.error)

    def test_unrelated_layer_cannot_be_recovered_as_trial(self):
        original = "work-" + self.run_id + ".qcow2"
        record = dict(id="x", active=original, port=2222, run=self.run_id, parent=original)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "runtime").mkdir()
            (root / "runtime/observation.json").write_text(json.dumps(record))
            with self.assertRaises(RuntimeError):
                observe.session_state(root, record)

    def test_guest_bundle_compiles_without_execution(self):
        compile(observe.controller(self.run_id, "marker"), "guest", "exec")


    def test_observed_blocked_connection_is_a_violation_even_if_connect_succeeded(self):
        _, _, src, dst, sport, dport, _ = self.sample
        self.step["results"][str(sport)] = "connected"
        with self.assertRaises(evidence.Violation):
            evidence.verify_case(self.sample, self.step, [(src, dst, sport, dport, "tcp", 2, b"")], [])

    def test_capture_io_failure_requests_shutdown(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with capture.Capture(root, root / "sink") as sink:
                os.write(sink.fd, b"x")
                with patch.object(sink.output, "write", side_effect=OSError("full")):
                    sink.drain()
                self.assertTrue(sink.error)
            self.assertFalse((root / "capture.done").exists())

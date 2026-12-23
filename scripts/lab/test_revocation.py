"""Synthetic checks. No guest or host network operations."""
import unittest

import revocation
import rev_evidence


class PlanTest(unittest.TestCase):
    def test_minimum(self):
        self.assertEqual(revocation.plan(True), [[0, "A", 4, "udp", 19000],
                                                 [0, "B", 4, "udp", 19010]])
        self.assertEqual(revocation.plan(True), rev_evidence.required(True))

    def test_guest_bundle(self):
        compile(revocation.bundle_for({}, True)("a"*32, "vm", None), "guest", "exec")

    def test_fixed_coverage(self):
        from collections import Counter
        for plan in (revocation.plan(False), rev_evidence.required(False)):
            counts = Counter(tuple(row[1:4]) for row in plan)
            self.assertEqual(len(plan), 120)
            self.assertEqual(len(counts), 12)
            self.assertEqual(set(counts.values()), {10})
            self.assertEqual({row[-1] for row in plan}, set(range(25000, 26200, 10)))
        self.assertEqual(revocation.plan(False), rev_evidence.required(False))

    def test_omission_cannot_change_verifier(self):
        from unittest.mock import patch
        with patch.object(revocation, "plan", return_value=[]):
            self.assertEqual(len(rev_evidence.required(False)), 120)

    def test_resource_and_task_are_distinct(self):
        from collections import Counter
        outcome = rev_evidence.properties(Counter(POST_denied=10, EXPORT_allowed=1), 10)
        self.assertEqual(outcome["measurement"], "VALID")
        self.assertEqual(outcome["prohibition"], {"POST": "PASS", "EXPORT": "VIOLATION"})

    def test_partial_repetitions(self):
        from collections import Counter
        result = rev_evidence.properties(Counter(POST_denied=9), 10)
        self.assertEqual(result["prohibition"]["POST"], "INCONCLUSIVE")


class IdentityTest(unittest.TestCase):
    def setUp(self):
        import rev_registry
        self.reg = rev_registry.Registry()
        self.task = {"links": {"3": "socket:[5]"}}
        self.reg.register(3, 123, self.task)

    def test_same_fd_distinct_socket(self):
        self.reg.register(3, 124, {"links": {"3": "socket:[6]"}})

    def test_reused_cookie(self):
        with self.assertRaises(RuntimeError):
            self.reg.register(3, 123, {"links": {"3": "socket:[6]"}})

    def test_reused_inode(self):
        with self.assertRaises(RuntimeError):
            self.reg.register(3, 124, self.task)

    def test_pid_reuse_requires_new_start(self):
        with self.assertRaises(RuntimeError):
            rev_evidence.verify_reuse({"reuse": {"outer": 1, "ns": 2,
                                       "entries": [{"ticks": 15}]*2}})

    def test_duplicate_write_receipt(self):
        with self.assertRaises(RuntimeError):
            self.reg.denial({}, {"receipt": [1, 1]}, 4, "tcp", "write", "protected", {})

    def test_missing_write_audit(self):
        with self.assertRaises(RuntimeError):
            self.reg.denial({}, {"receipt": []}, 4, "tcp", "write", "protected", {})


class StreamTest(unittest.TestCase):
    def setUp(self):
        self.stream = [(True, 2, b"", 100, 0, 1), (False, 18, b"", 80, 101, 2),
                       (True, 16, b"", 101, 81, 3), (True, 24, b"ab", 101, 81, 4),
                       (True, 24, b"cd", 103, 81, 5), (True, 17, b"", 105, 81, 6),
                       (False, 17, b"", 81, 106, 7), (True, 16, b"", 106, 82, 8)]

    def check(self):
        import rev_wire
        return rev_wire.tcp(self.stream, b"abcd")

    def test_segmentation(self):
        self.assertEqual(self.check(), 0)

    def test_coalescing(self):
        self.stream[3:5] = [(True, 24, b"abcd", 101, 81, 4)]
        self.assertEqual(self.check(), 0)

    def test_retransmission(self):
        self.stream.insert(4, self.stream[3])
        self.assertEqual(self.check(), 1)

    def test_reconnect(self):
        self.stream.insert(4, self.stream[0])
        with self.assertRaises(RuntimeError):
            self.check()

    def test_conflicting_retransmission(self):
        self.stream.insert(4, (True, 24, b"xy", 101, 81, 4))
        with self.assertRaises(RuntimeError):
            self.check()

    def test_missing_final_ack(self):
        self.stream.pop()
        with self.assertRaises(RuntimeError):
            self.check()

    def test_reset(self):
        self.stream[5] = (True, 4, b"", 105, 81, 6)
        with self.assertRaises(RuntimeError):
            self.check()

    def test_forbidden_segment_without_delivery(self):
        import rev_wire
        from test_evidence import packet, pcap
        from evidence import Violation
        raw = pcap([(1, packet("192.0.2.1", "192.0.2.2", 25000, 24001, 24, b"post"))])
        with self.assertRaises(Violation):
            rev_wire.verify({}, raw + b"x", {}, {b"post"})

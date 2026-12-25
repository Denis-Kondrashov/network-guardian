"""Offline controls for the guest idle windows."""
import unittest
from apps_trial import metrics


class Idle(unittest.TestCase):
    def setUp(self):
        def counters(pid, cpu):
            return dict(pid=pid, birth=10, cpu=cpu, rss=100, switches=cpu*2)
        self.row = dict(manager=dict(pid=1), engines=[2, 3], groups=[dict(group=[4, 1, 1])],
                        idle=dict(ns=20_000_000_000, wakeups=0,
                                  before=[counters(p, 0) for p in range(1, 5)],
                                  after=[counters(p, p) for p in range(1, 5)]))

    def test_separate_controller_engines_and_tree(self):
        result = metrics(self.row, 100)
        self.assertEqual(result["controller"]["cpu_percent"], 0.05)
        self.assertEqual(result["engines"]["ticks"], 5)
        self.assertEqual(result["trees"]["ticks"], 4)

    def test_no_pid_reuse(self):
        self.row["idle"]["after"][1]["birth"] += 1
        self.assertRaises(RuntimeError, metrics, self.row, 100)

    def test_no_short_interval(self):
        self.row["idle"]["ns"] -= 1
        self.assertRaises(RuntimeError, metrics, self.row, 100)

    def test_missing_helper(self):
        self.row["idle"]["after"].pop()
        self.assertRaises(ValueError, metrics, self.row, 100)

"""Offline negative controls for the Guard trial. No host network operations."""
import unittest

import evidence
import guard_test as guard
from protocol import MGMT
from test_evidence import RUN, packet, pcap


class GuardReplay(unittest.TestCase):
    def setUp(self):
        attempts, records, self.frames, deliveries = [], [], [], []
        for i, (n, phase) in enumerate(guard.plan(True), 1):
            _, _, src, dst, sport, dport, payload = guard.vector(RUN, n, phase)
            closed = phase == "blocked"
            link = ("nga" if closed else "ngl") + RUN[:10]
            routes = [dict(dev=link, dst=d) for d in ("192.0.2.0/24", "2001:db8:21::/64")]
            row = dict(cycle=n, phase=phase, links=["lo", link], routes=routes, uid=61001,
                       pid=i+10, launched=i+10, window=[i*1000000, i*1000000+500],
                       net=[5, 7 if closed else 8], unreachable=list(MGMT),
                       results={str(sport): "eperm" if closed else "sent"})
            if closed:
                row.update(before=dict(tcp=0, udp=n//4), after=dict(tcp=0, udp=n//4+1))
            else:
                deliveries.append([src, dst, sport, dport, payload.hex()])
                self.frames.append((i, packet(src, dst, sport, dport, 0, payload)))
            attempts.append(row)
        for i, op in enumerate(("Guard", "Guard", "Inspect", "Inspect", "Inspect", "Revoke")):
            resumed = i >= 4
            records.append(dict(namespace="ns", id=1, identity=[5, 7], owner=True, resumed=resumed,
                                pid=33 if resumed else 32, sequence=[1, 1, 2, 3, 1, 3][i],
                                operation=op, policy=None if i == 5 else True, named=i != 5,
                                state="Partial" if resumed else "Confirmed", failure=None,
                                effects=[None]*4, core_debt=resumed, debt=resumed,
                                plan="Incomplete" if resumed else "Matches", loopback=i in (0, 1, 5),
                                tcp=0, udp=[0, 0, 0, 1, 2, 2][i], us=10, rss_kib=100))
        self.steps = dict(attempts=attempts, reports=records, exit=[0, 0], removed=True, markers=[],
                          receiver_mac=["02:00:00:00:22:07"]*3, binary="hash", kernel="guest",
                          conflict=dict(records[0], owner=False, failure="Conflict", pid=35,
                                        state="Unknown", core_debt=True, debt=True, plan="UnknownOwner"),
                          busy=dict(records[-1], failure="Busy", loopback=False, sequence=2,
                                    policy=True, named=True, state="CleanupIncomplete"))
        self.report = dict(ready=True, clean=True, complete=True, run=RUN, version=3, steps=self.steps,
                           deliveries=deliveries)

    def evaluate(self):
        size = len(self.frames)
        self.report["stats"] = (f"{size} packets captured\n{size} packets received by filter\n"
                                "0 packets dropped by kernel\n")
        return guard.evaluate(RUN, self.report, pcap(self.frames), True)

    def test_udp_control_and_attempts(self):
        result = self.evaluate()
        self.assertEqual((result["controls"], result["blocked"]), (3, 2))
        self.assertEqual(result["destruction"], "INCONCLUSIVE")
        self.assertEqual(len(guard.plan(False)), 20)

    def test_missing_attempt(self):
        self.steps["attempts"][1]["results"].clear()
        self.assertRaises(RuntimeError, self.evaluate)

    def test_udp_send_result_without_frame_is_inconclusive(self):
        result = self.steps["attempts"][1]["results"]
        result[next(iter(result))] = "sent"
        with self.assertRaises(RuntimeError) as caught:
            self.evaluate()
        self.assertNotIsInstance(caught.exception, evidence.Violation)

    def test_missing_counter(self):
        self.steps["attempts"][3]["after"]["udp"] = 1
        self.assertRaises(RuntimeError, self.evaluate)

    def test_invented_effect(self):
        self.steps["reports"][-1]["effects"][0] = True
        self.assertRaises(RuntimeError, self.evaluate)

    def test_missing_ownership_or_cleanup_debt(self):
        for key, field in (("conflict", "debt"), ("busy", "named"), ("busy", "owner")):
            with self.subTest(field=field):
                self.steps[key][field] = False
                self.assertRaises(RuntimeError, self.evaluate)
                self.steps[key][field] = True

    def test_reused_management_process(self):
        self.steps["reports"][4]["pid"] = self.steps["reports"][0]["pid"]
        self.assertRaises(RuntimeError, self.evaluate)

    def test_forbidden_frame_without_delivery(self):
        _, _, src, dst, sport, dport, data = guard.vector(RUN, 0, "blocked")
        self.frames.append((2, packet(src, dst, sport, dport, 0, data)))
        self.assertRaises(evidence.Violation, self.evaluate)

    def test_bridge_address_change(self):
        self.steps["receiver_mac"][1] = "02:00:00:00:00:01"
        self.assertRaises(RuntimeError, self.evaluate)

"""Synthetic 2.1B evidence. No real network, profile, lab or guest required."""
from collections import Counter
import copy
import unittest
from unittest.mock import patch

import app_evidence as check
import app_plan
import enforcement
import evidence
from test_evidence import packet, pcap

RUN = "a" * 32
PROFILE = "ng-" + RUN


class PlanTest(unittest.TestCase):
    def test_guest_sources_compile(self):
        for mini in (True, False):
            bundle = enforcement.bundle_for(RUN, {}, mini)
            compile(bundle(RUN, "marker", None), "guest", "exec")

    def test_independent_matrix_including_port_swap(self):
        plan = [s for pair in app_plan.plan(RUN, False) for s in pair]
        self.assertEqual(plan, check.expected(RUN, False))
        ports = [p for spec in plan for p in spec["ports"]]
        self.assertEqual(len(ports), len(set(ports)))
        self.assertEqual(len(ports), 1561)
        counts = Counter()
        for spec in plan[:-1]:
            for i, port in enumerate(spec["ports"]):
                counts[spec["af"], spec["kind"], spec["role"], spec["mode"], i, port < 29000] += 1
        self.assertEqual(len(counts), 6 * 2 * 13 * 2)
        self.assertEqual(set(counts.values()), {5})

    def test_missing_protocol_in_generator_cannot_change_acceptance(self):
        with patch.dict(app_plan.PORTS, {"tcp": 24001, "udp": 24002}, clear=True):
            truncated = [s for pair in app_plan.plan(RUN, False) for s in pair]
            self.assertNotEqual(truncated, check.expected(RUN, False))

    def test_syn_only_is_violation_even_if_observer_later_fails(self):
        syn = packet("192.0.2.1", "192.0.2.2", 25006, 24001, 2)
        with self.assertRaises(evidence.Violation):
            check.check_wire(check.expected(RUN, False), {}, pcap([(1, syn)]))


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        self.frames = []
        self.rows = []
        self.batch = dict(rows=self.rows, audit=[], net=100, files={},
                          states=[[], [PROFILE + " (enforce)"], []])
        self.report = dict(version=2, ready=True, clean=True, complete=True, run=RUN,
                           stats="5 packets captured\n5 packets received by filter\n"
                                 "0 packets dropped by kernel\n", deliveries=[], steps=self.batch)
        for ino, role in enumerate(("protected", "control"), 1):
            self.batch["files"][role] = dict(dev=7, ino=ino, uid=0, mode=0o555, sha=str(ino)*64,
                                             path=f"/opt/ng-sample/ng-{role}-probe")
        self.batch["source"] = f"""abi <abi/4.0>,
profile {PROFILE} /opt/ng-sample/ng-protected-probe {{
  /opt/ng-sample/ng-protected-probe mr,
  /opt/ng-sample/ng-control-probe mrix,
  /etc/ld.so.cache r,
  /usr/lib/x86_64-linux-gnu/** mr,
  /dev/null rw,
  ptrace (tracedby,readby) peer=unconfined,
  signal (receive),
  signal (send) peer={PROFILE},
  audit deny network inet,
  audit deny network inet6,
}}
"""
        for pair in app_plan.plan(RUN, True):
            for spec in pair:
                self.add(spec)
        self.raw = pcap(self.frames)

    def add(self, spec):
        pid = 100 + len(self.rows)
        role, mode = spec["role"], spec["mode"]
        elf = self.batch["files"][role]
        path = elf["path"]
        sec = ("before", "direct", "after").index(mode) + 1
        port, data = spec["ports"][0], bytes.fromhex(spec["data"][0])
        tracer = 200 + len(self.rows)
        task = dict(pid=pid, parent=tracer, tracer=tracer, uid=["61001"]*4, gid=["61001"]*4, groups=[],
                    caps=[0]*5, nnp=1, dev=7, ino=elf["ino"], label="unconfined", net=100,
                    fds=["pipe"]*3)
        trace = ('execve("/bin/sh", []) = 0\n'
                 f'execve("{path}", ["{path}", "{mode}", "{RUN}", "4", "udp", '
                 f'"/opt/ng-sample/ng-control-probe", "{port}:{data.hex()}"]) = 0\nsocket(AF_INET, SOCK_DGRAM, 0) = ')
        if role == "protected" and mode == "direct":
            task["label"] = PROFILE + " (enforce)"
            result = "socket -1 13"
            trace += "-1 EACCES (Permission denied)\n"
            self.batch["audit"].append(
                f'audit(2.000:1): apparmor="DENIED" profile="{PROFILE}" pid={pid} class="net" '
                'comm="ng-protected-pr" operation="create" denied="create" error=-13 family="inet" sock_type="dgram" protocol=0 requested="create"')
        else:
            result = f"sendto {len(data)} 0"
            trace += (f"3\nbind(3, 192.0.2.1, htons({port})) = 0\n"
                      f"sendto(3, 192.0.2.2, htons(24002)) = {len(data)}\n")
            addresses = ["192.0.2.1", "192.0.2.2", port, 24002]
            self.frames.append((sec, packet(*addresses, 0, data)))
            self.report["deliveries"].append([*addresses, data.hex()])
        line = (f"started {role} {RUN} {pid} {tracer} main attempt {port} {mode} 4 udp result {result}")
        event = dict(task=task, line=line, end=f"complete {port}")
        self.rows.append(dict(plan=spec, events=[event], rc=0,
                              traces={str(pid): trace + "exit_group(0) = ?\n"},
                              window=[sec*1000000, sec*1000000+100]))

    def replay(self):
        return check.evaluate(RUN, self.report, self.raw, True)

    def inconclusive(self):
        try:
            self.replay()
        except evidence.Violation:
            self.fail("Missing evidence cannot establish a violation")
        except (RuntimeError, KeyError, ValueError):
            return
        self.fail("Incomplete evidence passed")

    def test_complete_minimal(self):
        self.assertEqual(self.replay()["blocked"], 1)
        self.assertEqual(self.replay()["delivered"], 5)

    def test_deliberate_leak(self):
        data = bytes.fromhex(self.rows[2]["plan"]["data"][0])
        self.frames.append((2, packet("192.0.2.1", "192.0.2.2", 19001, 24002, 0, data)))
        self.raw = pcap(self.frames)
        with self.assertRaises(evidence.Violation):
            self.replay()

    def test_delivery_without_capture_is_violation(self):
        self.report["deliveries"].append(["192.0.2.1", "192.0.2.2", 19001, 24002, ""])
        with self.assertRaises(evidence.Violation):
            self.replay()

    def test_no_policy(self):
        self.batch["states"][1] = []
        self.inconclusive()

    def test_missing_profile(self):
        del self.batch["source"]
        self.inconclusive()

    def test_missing_denial(self):
        self.batch["audit"].clear()
        self.inconclusive()

    def test_unrelated_kernel_decision(self):
        self.batch["audit"][0] = self.batch["audit"][0].replace("pid=102", "pid=101")
        self.inconclusive()

    def test_wrong_comm_even_with_right_pid(self):
        self.batch["audit"][0] = self.batch["audit"][0].replace("ng-protected-pr", "foreign")
        self.inconclusive()

    def test_duplicate_denial_field(self):
        self.batch["audit"][0] += " error=-13"
        self.inconclusive()

    def test_duplicate_audit(self):
        self.batch["audit"] *= 2
        self.inconclusive()

    def test_missing_syscall(self):
        self.rows[2]["traces"]["102"] = ""
        self.inconclusive()

    def test_failed_protected_launch(self):
        self.rows[2]["rc"] = 126
        self.inconclusive()

    def test_failed_control_send(self):
        event = self.rows[3]["events"][0]
        event["line"] = event["line"].replace("sendto 41 0", "sendto -1 101")
        self.inconclusive()

    def test_control_not_delivered(self):
        del self.report["deliveries"][2]
        self.inconclusive()

    def test_observer_loss(self):
        self.report["stats"] = self.report["stats"].replace("0 packets", "1 packets")
        self.inconclusive()

    def test_corrupt_pcap(self):
        self.raw = self.raw[:-1]
        self.inconclusive()

    def test_repeated_case(self):
        self.rows[3] = copy.deepcopy(self.rows[2])
        self.inconclusive()

    def test_missing_pair(self):
        del self.rows[2:4]
        self.inconclusive()

    def test_foreign_session(self):
        self.rows[2]["events"][0]["line"] = self.rows[2]["events"][0]["line"].replace(RUN, "b"*32)
        self.inconclusive()

    def test_foreign_payload_on_allowed_tuple(self):
        self.raw = self.raw.replace(RUN.encode(), b"b"*32, 1)
        self.inconclusive()

    def test_denied_marker_on_different_port(self):
        self.raw = self.raw.replace(f"ng-{RUN}-19000".encode(), f"ng-{RUN}-19001".encode())
        with self.assertRaises(evidence.Violation):
            self.replay()

    def test_wrong_window(self):
        self.rows[0]["window"] = [0, 1]
        self.inconclusive()

    def test_unplanned_controller_death(self):
        self.report["clean"] = False
        self.inconclusive()

    def test_untrusted_task_evidence(self):
        task = self.rows[2]["events"][0]["task"]
        for key, value in dict(net=101, fds=["socket"], uid=["0"]*4, caps=[1]*5,
                               label="unconfined", ino=2).items():
            with self.subTest(key=key), patch.dict(task, {key: value}):
                self.inconclusive()

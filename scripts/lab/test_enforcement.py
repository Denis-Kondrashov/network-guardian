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

    def test_fixed_denied_ports_and_dns_wire_format(self):
        # A closed form independent of both loop nests, including the three live slots.
        denied = {25000 + 78*n + 4000*(n % 2) + offset
                  for n in range(10) for offset in range(6, 72)}
        for rows in (check.expected(RUN, False), [s for pair in app_plan.plan(RUN, False) for s in pair]):
            self.assertEqual({p for s in rows if check.blocked(s) for p in s["ports"]}, denied)
            fixture = next(s for s in rows if s["ports"] == [25011])
            self.assertEqual(fixture["data"], [
                "61b30100000100000000000029" + ("ng-" + RUN + "-25011").encode().hex()
                + "047465737400001c0001"])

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

    def test_wrong_audit_time(self):
        self.batch["audit"][0] = self.batch["audit"][0].replace("2.000", "1.999")
        self.inconclusive()

    def test_wrong_audit_fields(self):
        original = self.batch["audit"][0]
        for old, new in [('requested="create"', 'requested="send"'), ('protocol=0', 'protocol=17'),
                         ('"inet"', '"inet6"'), ('"dgram"', '"stream"'), (PROFILE, 'foreign'),
                         ('2.000:1', '2.000:01'), ('protocol=0', '')]:
            with self.subTest(new=new):
                self.batch["audit"][0] = original.replace(old, new)
                self.inconclusive()

    def test_window_in_one_lane_only(self):
        self.rows[2]["window"][1] += 1_000
        self.inconclusive()

    def test_wrong_helper_permission(self):
        self.batch["source"] = self.batch["source"].replace("mrix", "mr")
        self.inconclusive()

    def test_wrong_mode(self):
        self.batch["states"][1] = [PROFILE + " (complain)"]
        self.inconclusive()

    def test_non_numeric_status(self):
        self.rows[2]["rc"] = False
        self.inconclusive()

    def test_tracer_identity(self):
        task = self.rows[2]["events"][0]["task"]
        for tracer in (102, 15):
            with self.subTest(tracer=tracer), patch.dict(task, tracer=tracer):
                self.inconclusive()

    def test_wrong_syscall_order_and_extra_calls(self):
        traces = self.rows[2]["traces"]
        shell, exe, sock, end = traces["102"].splitlines(True)
        for trace in (shell + sock + exe + end, shell + exe + end + sock,
                      shell.replace("= 0", "= -1 ENOENT") + exe + sock + end,
                      shell + 'socket(AF_UNIX, SOCK_STREAM, 0) = 4\n' + exe + sock + end,
                      shell + exe + sock + 'sendto(3, "data", 4, 0, NULL, 0) = 4\n' + end):
            with self.subTest(trace=trace):
                traces["102"] = trace
                self.inconclusive()

    def test_wrong_sender_fd_or_address(self):
        traces = self.rows[3]["traces"]
        original = traces["103"]
        for old, new in (("sendto(3,", "sendto(9,"), ("192.0.2.2", "192.0.2.20")):
            with self.subTest(new=new):
                traces["103"] = original.replace(old, new)
                self.inconclusive()

    def test_foreign_delivery_on_denied_port(self):
        self.report["deliveries"].append(
            ["192.0.2.1", "192.0.2.2", 19001, 24002, ("ng-" + "b"*32 + "-19001").encode().hex()])
        self.inconclusive()

    def test_foreign_frame_on_denied_port(self):
        data = ("ng-" + "b"*32 + "-19001").encode()
        self.raw = pcap(self.frames + [(2, packet("192.0.2.1", "192.0.2.2", 19001, 24002, 0, data))])
        self.inconclusive()

    def test_violation_precedes_corrupt_tail(self):
        frame = packet("192.0.2.1", "192.0.2.2", 19001, 24002, 0)
        self.raw = pcap(self.frames + [(2, frame)]) + b"!"
        with self.assertRaises(evidence.Violation):
            self.replay()

    def test_absent_or_extra_attempt(self):
        for n in (0, 2):
            with self.subTest(n=n), patch.dict(self.rows[2], events=self.rows[2]["events"] * n):
                self.inconclusive()

    def test_phase_order(self):
        self.rows[0], self.rows[2] = self.rows[2], self.rows[0]
        self.inconclusive()

    def test_numeric_task_fields_are_not_flags(self):
        for key, val in (("caps", [False]*5), ("nnp", True)):
            with self.subTest(key=key), patch.dict(self.rows[2]["events"][0]["task"], {key: val}):
                self.inconclusive()

    def test_lost_observer(self):
        for field in ("complete", "ready"):
            with self.subTest(field=field), patch.dict(self.report, {field: False}):
                self.inconclusive()

    def test_unplanned_frame_with_updated_counts(self):
        frame = packet("192.0.2.1", "192.0.2.2", 38000, 24002, 0)
        self.raw = pcap(self.frames + [(3, frame)])
        self.report["stats"] = self.report["stats"].replace("5 packets", "6 packets")
        self.inconclusive()

    def test_pid_reuse_across_rows(self):
        e = self.rows[4]["events"][0]
        e["task"]["pid"] = 100
        e["line"] = e["line"].replace(" 104 ", " 100 ")
        self.rows[4]["traces"]["100"] = self.rows[4]["traces"].pop("104")
        self.inconclusive()

    def add_receipts(self):
        self.report["version"] = 3
        for row in self.rows:
            event = row["events"][0]
            row["launcher"] = event["task"]["tracer"]
            event["task"]["start_ticks"] = 100
            lower = row["window"][0] // 1000
            event["audit_ms"] = [lower - 2, lower]
            event["receipt"] = 1 if row is self.rows[2] else None

    def test_audit_clock_and_receipt(self):
        self.add_receipts()
        self.assertEqual(self.replay()["blocked"], 1)
        event = self.rows[2]["events"][0]
        for change in (dict(receipt=None), dict(receipt=2), dict(audit_ms=[1998, 1999])):
            with self.subTest(change=change), patch.dict(event, change):
                self.inconclusive()

    def test_report_version_cannot_drop_receipts(self):
        self.add_receipts()
        self.report["version"] = 2
        self.rows[2]["events"][0]["receipt"] = None
        self.inconclusive()


class TcpTest(unittest.TestCase):
    def replay(self, extra=None):
        spec = check.expected(RUN, False)[0]
        data = bytes.fromhex(spec["data"][0])
        src, dst = "192.0.2.1", "192.0.2.2"
        forward = src, dst, 25000, 24001
        reverse = dst, src, 24001, 25000
        sequence = [(forward, 2), (reverse, 18), (forward, 16), (forward, 24),
                    (reverse, 16), (forward, 17), (reverse, 17), (forward, 16)]
        if extra:
            sequence.insert(1, (forward, extra))
        frames = [(1, packet(*addr, flags, data if flags == 24 else b"")) for addr, flags in sequence]
        n = len(frames)
        stats = f"{n} packets captured\n{n} packets received by filter\n0 packets dropped by kernel\n"
        report = dict(ready=True, complete=True, clean=True, stats=stats,
                      steps=dict(rows=[dict(plan=spec, window=[999999, 1000100])]),
                      deliveries=[[*forward, data.hex()]])
        return check.check_wire([spec], report, pcap(frames))

    def test_complete_handshake(self):
        self.assertEqual(self.replay(), (8, 1, 1))

    def test_extra_syn_reset_or_premature_ack(self):
        for flags in (2, 4, 16):
            with self.subTest(flags=flags):
                try:
                    self.replay(flags)
                except evidence.Violation:
                    self.fail("An ambiguous control flow is not a protected transfer")
                except RuntimeError:
                    continue
                self.fail("Unexpected TCP frame passed")


class CorrelationTest(unittest.TestCase):
    def test_fault_controls_cannot_overwrite_each_other(self):
        with self.assertRaises(RuntimeError):
            check.check_faults(dict(timeout=1, disconnect=255), dict(timeout=124, install=1, launch=126))

    def test_audit_sequence_and_precision(self):
        spec = dict(af=4, kind="udp", mode="direct")
        decisions = [(spec, 10, [1999, 2000]), (spec, 10, [2000, 2000])]
        event = (f'audit(2.000:15): apparmor="DENIED" profile="{PROFILE}" pid=10 class="net" '
                 'comm="ng-protected-pr" operation="create" denied="create" error=-13 '
                 'family="inet" sock_type="dgram" protocol=0 requested="create"')
        check.check_denials(RUN, [event, event.replace(":15", ":16")], decisions)
        for serial in (":14", ":15", ":015"):
            with self.subTest(serial=serial), self.assertRaises(RuntimeError):
                check.check_denials(RUN, [event, event.replace(":15", serial)], decisions)

    def test_launch_identity_and_intervals(self):
        row = dict(plan=dict(mode="live"), launcher=90, window=[100000, 900000], events=[
            dict(task=dict(pid=99, tracer=90, start_ticks=t), audit_ms=[i, i+100])
            for i, t in ((100, 33), (300, 33), (600, 34))])
        check.check_launch(row)
        retry = row["events"][1]
        for target, change in [(row, dict(launcher=100)), (retry, dict(audit_ms=[110, 300])),
                               (retry["task"], dict(start_ticks=34))]:
            with self.subTest(change=change), patch.dict(target, change), self.assertRaises(RuntimeError):
                check.check_launch(row)

    def test_plain_is_the_launched_task(self):
        row = dict(plan=dict(mode="plain"), launcher=104, window=[100000, 200000],
                   events=[dict(task=dict(pid=103, tracer=0, start_ticks=7), audit_ms=[111, 191])])
        with self.assertRaises(RuntimeError):
            check.check_launch(row)

    def test_marker_offsets_are_diagnostic(self):
        first = dict(steps=dict(rows=[dict(window=[15, 20])]))
        report = dict(steps=dict(rows=[dict(plan=dict(mode="before"), window=[25, 29])]),
                      markers=[["begin", 10, 11], ["end", 30, 31]])
        frames = [("", "", 0, 44881, "udp")] * 2
        self.assertEqual(check.marker_offsets(first, report, frames, [200, 222]), [190, 192])
        report["markers"][0][2] = 21
        with self.assertRaises(RuntimeError):
            check.marker_offsets(first, report, frames, [200, 222])


class TraceTest(unittest.TestCase):
    def test_failed_connect(self):
        lines = ["socket(AF_INET, SOCK_STREAM, 0) = 3", "bind(3, 192.0.2.1, htons(25000)) = 0",
                 "connect(3, 192.0.2.2, htons(24001)) = -1 ENETUNREACH", "sendto(3, ...) = 41"]
        with self.assertRaises(RuntimeError):
            check.app_trace.network(lines, check.flow(check.expected(RUN, False)[0], 0), False)

    def transcript(self, mode):
        spec = next(s for s in check.expected(RUN, False) if s["mode"] == mode)
        files = {role: {"path": "/" + role} for role in ("control", "protected")}
        args = ", ".join(f'"{p}:{d}"' for p, d in zip(spec["ports"], spec["data"], strict=True))

        def exe(path, arg):
            return (f'execve("/{path}", ["/{path}", "{arg}", "{RUN}", "4", "tcp", '
                    f'"/control", {args}]) = 0\n')

        shell = 'execve("/bin/sh", []) = 0\n'
        sock = "socket(AF_INET, SOCK_STREAM, 0) = -1 EACCES (Permission denied)\n"
        end = "exit_group(0) = ?\n"
        root = exe("protected", mode)
        if mode == "exec":
            traces = {"11": shell + root + "clone() = 12\n" + end,
                      "12": exe("control", "helper") + sock + end}
            pairs = [(12, 11)]
        else:
            traces = {"10": shell + "clone() = 11\n+++ killed by SIGKILL +++\n",
                      "11": root + sock * 2 + "clone() = 12\n" + end, "12": sock + end}
            pairs = [(11, 10), (11, 1), (12, 11)]
        row = dict(events=[dict(task=dict(pid=p, parent=q, tracer=9)) for p, q in pairs], traces=traces)
        flows = [check.flow(spec, i) for i in range(len(pairs))]
        return RUN, spec, row, files, flows, True

    def test_helper_exec_precedes_network(self):
        args = self.transcript("exec")
        check.app_trace.verify(*args)
        traces = args[2]["traces"]
        exe, sock, end = traces["12"].splitlines(True)
        traces["12"] = sock + exe + end
        with self.assertRaises(RuntimeError):
            check.app_trace.verify(*args)

    def test_live_retry_before_child(self):
        args = self.transcript("live")
        check.app_trace.verify(*args)
        traces = args[2]["traces"]
        exe, first, retry, fork, end = traces["11"].splitlines(True)
        traces["11"] = exe + first + fork + retry + end
        with self.assertRaises(RuntimeError):
            check.app_trace.verify(*args)

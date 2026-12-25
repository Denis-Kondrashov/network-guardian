"""Offline negative controls. No guest helpers or sockets are started here."""
import base64
import struct
import unittest

import evidence
import path_trial


class DirectEvidence(unittest.TestCase):
    def setUp(self):
        header = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1)
        self.observers = [dict(name=name, events=[], complete=True,
                              stats="0 packets captured\n0 packets received by filter\n0 packets dropped by kernel\n",
                              pcap=base64.b64encode(header).decode()) for name in ("A", "B")]
        self.rows = [dict(extra=dict(direct={1: [1, 1], 4: [1], 6: [1]}.get(n, [])),
                          groups=[dict(name="A"), dict(name="B")],
                          os=[dict(drops=[0, count]), dict(drops=[0, int(n > 0)])])
                     for n, count in enumerate([0, 1, 1, 1, 2, 2, 3, 3, 3, 3])]

    def check(self):
        path_trial.check_direct(self.rows, self.observers)

    def test_complete_attempts(self):
        self.check()

    def test_no_attempt_is_inconclusive(self):
        self.rows[4]["extra"].clear()
        self.assertRaises(RuntimeError, self.check)

    def test_missing_drop_after_revoke(self):
        self.rows[6]["os"][0]["drops"] = [0, 2]
        self.assertRaises(RuntimeError, self.check)

    def test_receiver_data_is_a_violation(self):
        self.observers[1]["events"] = [["udp", "ff"]]
        self.assertRaises(evidence.Violation, self.check)

    def test_missing_capture(self):
        self.observers.pop()
        self.assertRaises(RuntimeError, self.check)

    def test_loss_is_inconclusive(self):
        self.observers[0]["stats"] = self.observers[0]["stats"].replace("0 packets dropped", "1 packet dropped")
        self.assertRaises(RuntimeError, self.check)


class DeliveryEvidence(unittest.TestCase):
    def setUp(self):
        self.rows = []
        for n in range(10):
            row = dict(groups=[], cli=dict(groups=[]))
            for j, port in enumerate((10 if n < 5 else 30, 20)):
                member = [101+j, 34, 1]
                row["groups"].append(dict(members=[[member, [1, 1]]]))
                d = dict(work=n+3, member=dict(pid=101+j, start_ticks=34, generation=1), flow=port)
                row["cli"]["groups"].append(dict(local_path=dict(port=port, work=n+3, flow=port, delivery=d)))
            self.rows.append(row)
        self.rows[1]["cli"]["groups"][0]["local_path"]["work"] = 3
        self.streams = {
            10: [(b"P", 1, 3, 0, 0), (b"P", 1, 4, 0, 0),
                 (b"D", 1, 5, 101, 1), (b"D", 1, 6, 101, 1)],
            20: [(b"P", 2, 3, 0, 0), (b"P", 2, 4, 0, 0),
                 (b"D", 2, 5, 102, 1), (b"D", 2, 7, 102, 2), (b"D", 2, 9, 102, 3),
                 (b"P", 2, 10, 0, 0), (b"D", 2, 11, 102, 4)],
            30: [(b"P", 1, 6, 0, 0), (b"P", 1, 7, 0, 0), (b"D", 1, 8, 101, 2)],
        }

    def check(self):
        path_trial.correlate(self.rows, self.streams)

    def test_all_correlated(self):
        self.check()

    def test_reconnect_neighbor(self):
        self.streams[21] = self.streams[20][2:]
        self.assertRaises(RuntimeError, self.check)

    def test_wrong_member(self):
        self.rows[5]["groups"][0]["members"][0][0][1] += 1
        self.assertRaises(RuntimeError, self.check)

    def test_wrong_work(self):
        self.streams[20][-1] = (b"D", 2, 7, 102, 4)
        self.assertRaises(RuntimeError, self.check)

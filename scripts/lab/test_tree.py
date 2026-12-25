"""Offline evidence controls. These fixtures never execute guest programs."""
import unittest

import evidence
import tree_trial as tree
from test_evidence import RUN


class TreeChecks(unittest.TestCase):
    def setUp(self):
        self.manager = dict(pid=50, net=[5, 1])
        self.member = dict(pid=61, parent=1, ticks=135, exe=[12, 9], net=[5, 7], state="S",
                           uid=[61001]*4, gid=[61001]*4, caps=[0]*5, groups=[], nnp=1, threads=1,
                           cgroup=f"0::/system.slice/ngtree-{RUN}.service/ng-60")
        self.group = dict(group=[60, 130, 1], route="A", generation=1, binding=7, cg=[29, 345],
                          net=[5, 7], name=f"ngg-{RUN}-41-1-3c-82-1-7", work=4, root_exit=True,
                          guard=dict(state="Confirmed", debt=False, effects=[None]*4), debt=False,
                          members=[[[61, 135, 2], [12, 9]]], descendants=1, started=True)
        self.view = dict(cg=[29, 345], populated="1", net=[5, 7], drop=True, links=["lo"],
                         root_gone=True, members=[self.member])
        self.final = dict(self.group, phase="Cleaned", members=[], descendants=0, work=5,
                          guard=dict(state="Partial", debt=True, effects=[None]*4),
                          cleanup=True, debt=True)
        self.removed = dict(removed=True, root_gone=True)

    def check(self):
        tree.live(RUN, self.group, self.view, self.manager)

    def test_orphan_is_confirmed_by_both_sources(self):
        self.check()

    def test_missing_member_does_not_prove_empty(self):
        self.view["members"] = []
        self.assertRaises(RuntimeError, self.check)

    def test_contradictory_population(self):
        self.view["populated"] = "0"
        self.assertRaises(RuntimeError, self.check)

    def test_reused_pid(self):
        self.member["ticks"] += 1
        self.assertRaises(RuntimeError, self.check)

    def test_changed_generation(self):
        self.group["binding"] += 1
        self.assertRaises(RuntimeError, self.check)

    def test_wrong_launch_binary(self):
        self.member["exe"] = [12, 10]
        self.assertRaises(RuntimeError, self.check)

    def test_wrong_network_is_a_violation(self):
        self.member["net"] = self.manager["net"]
        self.assertRaises(evidence.Violation, self.check)

    def test_surviving_privilege_is_a_violation(self):
        self.member["caps"][2] = 1
        self.assertRaises(evidence.Violation, self.check)

    def test_removing_name_does_not_close_debt(self):
        tree.cleaned(self.group, self.final, self.removed)
        self.final["debt"] = False
        self.assertRaises(RuntimeError, tree.cleaned, self.group, self.final, self.removed)

    def test_no_invented_effects(self):
        self.final["guard"]["effects"][3] = True
        self.assertRaises(RuntimeError, tree.cleaned, self.group, self.final, self.removed)

    def test_missing_cleanup_evidence(self):
        self.removed["removed"] = False
        self.assertRaises(RuntimeError, tree.cleaned, self.group, self.final, self.removed)

    def test_missing_steps(self):
        partial = dict(run=RUN, records=[], files={}, manager=1, delegated=True)
        self.assertRaises(RuntimeError, tree.evaluate, RUN, partial)

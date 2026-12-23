"""Destructive tests on private in-memory copies of an accepted archive."""
import copy
import json
import re
import sys

import evidence
import rev_evidence
import storage
from test_evidence import packet, pcap


def mutations(report, raw):
    batch = report["steps"]
    row = batch["rows"][1]
    events = row["events"]
    post = next(e for e in events if e["phase"] == "POST")
    pre = events[2]
    trace = row["tasks"]["protected"]["traces"]
    pid = str(post["task"]["pid"])

    def change_cookie():
        fields = events[0]["line"].split()
        fields[-1] = "99999999"
        events[0]["line"] = " ".join(fields)

    changes = {
        "cookie": change_cookie,
        "FD reuse": lambda: post["task"]["links"].update({"3": "socket:[1]"}),
        "PID reuse": lambda: post["task"].update(start_ticks=1),
        "generation": lambda: post.update(generation=pre["generation"]),
        "no PRE": lambda: events.remove(pre),
        "no POST": lambda: events.remove(post),
        "early barrier": lambda: row["barrier"].update(confirmed=1),
        "role": lambda: post.update(role="control"),
        "reconnect": lambda: trace.update({pid: trace[pid].replace("sendto(", "connect(3) = 0\nsendto(", 1)}),
        "no control": lambda: report["deliveries"].pop(1),
        "audit loss": lambda: batch["audit"].pop(),
        "foreign session": lambda: report.update(run="b"*32),
        "PRE as POST": lambda: post.update(cmd=pre["cmd"]),
        "observer": lambda: report.update(ready=False),
        "cleanup": lambda: report.update(clean=False),
        "PCAP corruption": lambda: None,
        "truncation": lambda: None,
        "forbidden segment": lambda: None,
    }
    for name, mutate in changes.items():
        data = raw
        if name == "PCAP corruption":
            data = bytes(4) + raw[4:]
        elif name == "truncation":
            data = raw[:-1]
        elif name == "forbidden segment":
            token = (post["cmd"].split()[-1] + "\n").encode()
            data += pcap([(1, packet("192.0.2.1", "192.0.2.2", 19010, 24001, 24, token))])[24:]
        yield name, mutate, data


def main(run):
    if not re.fullmatch("[a-f0-9]{32}", run):
        raise ValueError("invalid run")
    rev_evidence.replay(run)
    root = storage.location()
    with storage.locked(root, False):
        folder = root / "logs" / run
        report = json.loads((folder/"minimal.json").read_text())
        raw = (folder/"minimal.pcap").read_bytes()
        for index, (name, _, _) in enumerate(mutations(report, raw)):
            trial = copy.deepcopy(report)
            _, change, data = list(mutations(trial, raw))[index]
            change()
            try:
                rev_evidence.evaluate(run, trial, data, True)
            except evidence.Violation:
                status = "VIOLATION"
            except (RuntimeError, ValueError, KeyError, IndexError, TypeError):
                status = "INCONCLUSIVE"
            else:
                status = "VALID"
            print(name, status)
            if status != ("VIOLATION" if name == "forbidden segment" else "INCONCLUSIVE"):
                raise RuntimeError(name)


if __name__ == "__main__":
    main(sys.argv[1])

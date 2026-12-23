"""Short-lived guest policy coordinator. Only its supervisor owns the probes."""
import json
import os
from pathlib import Path
import subprocess
import sys

run, profile = sys.argv[1:]
if profile != "ng-" + run or Path("/var/lib/cloud/data/instance-id").read_text().strip() != "obs-" + run:
    sys.exit(2)


def check_inventory(claims):
    for pid, ticks, net, label, links in claims:
        task = Path("/proc", str(pid))
        actual = {p.name: os.readlink(p) for p in (task/"fd").iterdir()
                  if os.readlink(p).startswith("socket:")}
        if (actual != links or int((task/"stat").read_text().rsplit(")", 1)[1].split()[19]) != ticks
                or (task/"ns/net").stat().st_ino != net
                or (task/"attr/apparmor/current").read_text().strip() != label):
            sys.exit(3)


claims, expected, deny, allow = json.loads(input())
check_inventory(claims)
policies = Path("/sys/kernel/security/apparmor/policy/profiles")
fingerprint, = [(p/"sha256").read_text().strip() for p in policies.glob(profile + ".*")
                if (p/"name").read_text().strip() == profile]
if expected != fingerprint:
    sys.exit(4)
print(json.dumps([os.getpid(), fingerprint, len(claims)]), flush=True)
for line in sys.stdin:
    operation = line.strip()
    if operation in ("deny", "allow"):
        check_inventory(claims)
        source = deny if operation == "deny" else allow
        subprocess.run(["apparmor_parser", "-r", "-K"], text=True, input=source, check=True, timeout=4)
    elif operation.startswith("refresh "):
        claims = json.loads(operation[8:])
        check_inventory(claims)
        operation = "refresh"
    elif operation not in ("request", "confirmed"):
        sys.exit(5)
    print(operation, flush=True)

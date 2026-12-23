"""Run only as PID 1 in a private child PID/mount namespace in the guest."""
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import time

outer, run, exe = sys.argv[1:]
ns = Path("/proc/self/ns/pid").stat().st_ino
if (os.getpid() != 1 or ns == int(outer) or not Path("/proc/1/ns/pid").samefile("/proc/self/ns/pid")
        or Path("/var/lib/cloud/data/instance-id").read_text().strip() != "obs-" + run):
    sys.exit(2)
entries = []
for _ in range(2):
    # This sysctl is per PID namespace. Never touch the initial namespace's counter.
    Path("/proc/sys/kernel/ns_last_pid").write_text("399\n")
    with subprocess.Popen(["setpriv", "--reuid=61001", "--regid=61001", "--clear-groups",
                           "--bounding-set=-all", "--no-new-privs", exe, run, "4", "udp"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
        if proc.pid != 400 or proc.stdout.readline().strip() != f"control {run} 400":
            sys.exit(3)
        handle = os.pidfd_open(proc.pid)
        proc.stdin.write("open 0 -\n")
        proc.stdin.flush()
        line = proc.stdout.readline().split()
        task = Path("/proc/400")
        entries.append(dict(pid=proc.pid, ticks=int((task/"stat").read_text().rsplit(")", 1)[1].split()[19]),
                            line=line, inode=os.readlink(task/"fd/3"), net=(task/"ns/net").stat().st_ino))
        proc.stdin.close()
        if proc.wait(timeout=2) or not select.select([handle], [], [], 1)[0]:
            sys.exit(4)
        os.close(handle)
    time.sleep(.025)
print(json.dumps(dict(outer=int(outer), ns=ns, entries=entries)))

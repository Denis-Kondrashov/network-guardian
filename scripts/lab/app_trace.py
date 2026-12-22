"""Verify the ordered syscall transcript of each test task without a launch plan import."""
import re

from storage import require


def network(lines, flow, denied):
    af, kind, src, dst, sport, port, data = flow
    family = "AF_INET" if af == 4 else "AF_INET6"
    sock = "SOCK_STREAM" if kind == "tcp" else "SOCK_DGRAM"
    call = lines.pop(0)
    prefix = f"socket({family}, {sock}, "
    require(call.startswith(prefix) and call[len(prefix):].startswith(("0) ", "IPPROTO_IP) ")),
            f"Wrong socket {sport}")
    if denied:
        require(re.search(r"= -1 EACCES \(Permission denied\)$", call), f"No denial {sport}")
        return
    match = re.search(r"= ([1-9]\d*)$", call)
    require(match and int(match[1]) >= 3, f"No socket descriptor {sport}")
    fd = match[1]

    def expect(op, result, address=None, number=None):
        line = lines.pop(0)
        require(line.startswith(f"{op}({fd},") and line.endswith(f"= {result}"),
                f"Wrong {op} or descriptor {sport}")
        if address:
            require(f"htons({number})" in line
                    and re.search(r'(?<![0-9a-f.:])' + re.escape(address) + r'(?![0-9a-f.:])', line),
                    f"Wrong {op} endpoint {sport}")

    expect("bind", 0, src, sport)
    if kind == "tcp":
        expect("connect", 0, dst, port)
        expect("sendto", len(data))
    else:
        expect("sendto", len(data), dst, port)


def verify(run, spec, row, files, flows, denied):
    """Consume each trace in order. A fork parent without attempts must have no network calls."""
    mode = spec["mode"]
    tasks = [e["task"] for e in row["events"]]
    first = tasks[0]
    if mode == "plain":
        require(row["traces"] == {} and first["tracer"] == 0, "Expected untraced exec")
        return {first["pid"]}

    traces = {}
    for key, trace in row["traces"].items():
        require(re.fullmatch("[1-9][0-9]*", key) and int(key) > 1, "Invalid trace PID")
        traces[int(key)] = [line for line in trace.splitlines() if not line.startswith("--- SIG")]
    tracer = first["tracer"]
    require(type(tracer) is int and tracer > 1 and tracer not in traces
            and all(t["tracer"] == tracer for t in tasks), "Wrong tracer")
    managed = mode in ("managed", "live")
    branch = mode in ("fork", "exec", "orphan")
    shells = [pid for pid, lines in traces.items() if lines and lines[0].startswith('execve("/bin/sh",')]
    require(len(shells) == 1, "Missing or ambiguous shell")
    shell = shells[0]
    require(traces[shell].pop(0).endswith("= 0"), "Shell launch failed")

    def fork(parent, child):
        line = traces[parent].pop(0)
        require(child != parent and line.startswith(("clone(", "clone3(", "fork("))
                and line.endswith(f"= {child}"), f"Missing fork {parent} -> {child}")

    def start(pid, role, arg):
        path = files[role]["path"]
        args = [path, arg, run, str(spec["af"]), spec["kind"], files["control"]["path"],
                *(f"{p}:{d}" for p, d in zip(spec["ports"], spec["data"], strict=True))]
        argv = ", ".join(f'"{a}"' for a in args)
        line = traces[pid].pop(0)
        require(line.startswith(f'execve("{path}", [{argv}]') and line.endswith("= 0"),
                f"Unconfirmed exec {arg}")

    root = first["pid"] if managed else shell
    expected = {shell, root}
    if managed:
        require(first["parent"] == shell, "Wrong manager")
        fork(shell, root)
    elif not branch:
        require(first["parent"] == tracer, "Unexpected launcher")
    start(root, spec["role"], mode)
    if branch:
        child = first["pid"]
        fork(root, child)
        expected.add(child)
        require(first["parent"] == (1 if mode == "orphan" else root), "Wrong child parent")
        if mode == "exec":
            start(child, "control", "helper")
    else:
        require(first["pid"] == root, "Wrong root task")
    if mode == "live":
        child = tasks[2]["pid"]
        require(tasks[1]["pid"] == root and tasks[1]["parent"] == 1
                and child not in expected and tasks[2]["parent"] == root,
                "Unconfirmed manager death, retry or child")
        expected.add(child)
    require(set(traces) == expected, "Unexpected process tree")
    for i, task in enumerate(tasks):
        if mode == "live" and i == 2:
            fork(root, task["pid"])
        network(traces[task["pid"]], flows[i], denied)
    for pid, lines in traces.items():
        end = r"\+\+\+ killed by SIGKILL \+\+\+" if mode == "live" and pid == shell else (
            r"exit_group\(0\)\s+= \?")
        require(len(lines) == 1 and re.fullmatch(end, lines[0]), f"Unexpected calls or exit {pid}")
    return expected | {tracer}

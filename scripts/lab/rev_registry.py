"""Independent task, socket, trace and kernel decision checks."""
import ast
import re
from storage import require


def identity(task, program, net, label):
    require(all(type(task[k]) is int and task[k] > 0
                for k in ("pid", "parent", "start_ticks", "net", "dev", "ino"))
            and type(task["tracer"]) is int and task["pid"] != task["parent"]
            and task["label"] == label and task["net"] == net
            and task["uid"] == task["gid"] == ["61001"] * 4 and task["groups"] == []
            and task["caps"] == [0]*5 and all(type(v) is int for v in task["caps"])
            and type(task["nnp"]) is int and task["nnp"] == 1
            and all(task[k] == program[k] for k in ("dev", "ino")), "incorrect task")
    links = task["links"]
    require(task["fds"] == ["pipe"]*3 + ["socket"]*len(links)
            and all(re.fullmatch(r"socket:\[[1-9]\d*\]", v) for v in links.values()), "fd inventory")


def audit(run, lines, expected):
    previous = 0
    for line, (task, event, fields) in zip(lines, expected, strict=True):
        match = re.fullmatch(r'audit\((\d+)\.(\d{3}):([1-9]\d*)\):((?: \w+=(?:"[^"]*"|[^\s"]+))+)', line)
        require(match and int(match[3]) > previous, "audit order")
        previous = int(match[3])
        clock = 1000*int(match[1]) + int(match[2])
        low, high = event["ms"]
        require(low <= clock <= high, "decision outside syscall")
        pairs = re.findall(r' (\w+)=(?:"([^"]*)"|(\S+))', match[4])
        actual = {k: a or b for k, a, b in pairs}
        fields.update(apparmor="DENIED", error="-13", profile="ng-" + run, pid=str(task["pid"]))
        require(len(pairs) == len(actual) and fields.items() <= actual.items(),
                f"wrong audit fields {line}, expected {fields}")


def trace_start(record, traced, path, run, af, kind):
    pid = record["task"]["pid"]
    if not traced:
        require(record["launcher"] == pid and not record["traces"]
                and record["task"]["tracer"] == 0, "plain launch")
        return None
    require(record["launcher"] == record["task"]["tracer"] == record["task"]["parent"]
            and set(record["traces"]) == ({str(pid), str(record["child"]["pid"])}
                                            if "child" in record else {str(pid)}), "launcher")
    lines = record["traces"][str(pid)].splitlines()
    require(lines[0].startswith('execve("/bin/sh",') and lines.pop(0).endswith("= 0"), "shell")
    argv = f'["{path}", "{run}", "{af}", "{kind}"]'
    if record.get("channel"):
        argv = argv[:-1] + f', "{record["channel"]}"]'
    for prefix in (f'execve("{path}", {argv}', 'write(1, "' + record["hello"] + '\\n"'):
        while lines and re.fullmatch(r"(?:close\(\d+\)\s+= 0|fcntl\(.*)", lines[0]):
            lines.pop(0)
        line = lines.pop(0)
        require(line.startswith(prefix) and line.endswith("= " + str(
            0 if prefix.startswith("exec") else len(record["hello"])+1)), "probe exec or hello")
    return lines


def trace_call(lines, event, op, fd, rc, cookie, arg, src, dst, port, af, kind, record=None, after=None):
    if lines is None:
        return
    line = lines.pop(0)
    if op == "exec":
        require(re.fullmatch(fr"fcntl\({fd}, F_DUPFD_CLOEXEC, 4\)\s+= 4", line), "CLOEXEC")
        line = lines.pop(0)
        require(line.startswith(f'execve("{arg}",') and line.endswith("= 0")
                and f'"{fd}", "4"]' in line, "helper exec")
        while lines and re.fullmatch(r"close\(4\)\s+= 0", lines[0]):
            lines.pop(0)
        require(re.fullmatch(r"fcntl\(4, F_GETFD\)\s+= -1 EBADF \(Bad file descriptor\)",
                             lines.pop(0)), "CLOEXEC lost")
        receipt(lines, event["line"])
        return
    syscall = {"open": "socket", "send": "sendto", "fork": "clone",
               "give": "sendmsg", "take": "recvmsg"}.get(op, op)
    result = str(rc) if rc >= 0 else "-1 EACCES (Permission denied)"
    require(line.startswith(syscall + "(") and line.endswith("= " + result), "syscall " + line)
    if op == "fork":
        receipt(lines, event["line"])
        require(len(lines) == 1 and re.fullmatch(r"exit_group\(0\)\s+= \?", lines[0]), "parent exit")
        lines[:] = record["traces"][str(rc)].splitlines()
        receipt(lines, record["orphan"])
        return
    if op == "dup":
        require(line.startswith("dup(3)"), "wrong dup")
    elif op in ("give", "take"):
        passed = fd if op == "give" else after
        require(line.startswith(f'{syscall}({record["channel"]},')
                and 'iov_base="F", iov_len=1' in line
                and "cmsg_len=20, cmsg_level=SOL_SOCKET, cmsg_type=SCM_RIGHTS" in line
                and f"cmsg_data=[{passed}]" in line and "msg_controllen=24, msg_flags=0" in line,
                "bad SCM_RIGHTS")
    elif op == "open":
        family = "AF_INET" if af == 4 else "AF_INET6"
        sock = "SOCK_STREAM" if kind == "tcp" else "SOCK_DGRAM"
        require(line.startswith(f"socket({family}, {sock}, IPPROTO_IP)"), "socket type")
        if rc >= 0:
            match = re.fullmatch(r'getsockopt\(' + str(rc) + r', SOL_SOCKET, SO_COOKIE, (".*"), \[8\]\)\s+= 0',
                                 lines.pop(0))
            require(match and ast.literal_eval("b" + match[1]) == cookie.to_bytes(8, "little"),
                    "SO_COOKIE trace")
    else:
        require(line.startswith(f"{syscall}({fd}," if op != "close" else f"close({fd})"), "syscall FD")
        if op in ("bind", "connect", "sendto"):
            address, number = (src, arg) if op == "bind" else (dst, port)
            require(f'"{address}"' in line and f"htons({number})" in line, "endpoint")
        if arg.startswith("ng-"):
            require('"' + arg + '\\n"' in line, "payload trace")
    receipt(lines, event["line"])


def receipt(lines, answer):
    require(re.fullmatch(r'write\(1, "' + re.escape(answer + "\\n") + r'", (\d+)\)\s+= \1',
                         lines.pop(0)), "trace receipt")


class Registry:
    def __init__(self):
        self.cookies = set()
        self.inodes = set()
        self.pids = set()
        self.decisions = []
        self.flows = {}
        self.denied = set()

    def register(self, fd, cookie, task):
        link = task["links"][str(fd)]
        require(fd >= 3 and 0 < cookie < 2**64 and cookie not in self.cookies
                and link not in self.inodes, "reused resource")
        self.cookies.add(cookie)
        self.inodes.add(link)
        return dict(fd=fd, link=link, cookie=cookie)

    def denial(self, task, event, af, kind, op, role, resource):
        create = op == "open"
        requested = "create" if create else op if op in ("connect", "bind") else "send"
        fields = {"class": "net", "family": "inet" if af == 4 else "inet6",
                  "sock_type": "stream" if kind == "tcp" else "dgram",
                  "operation": "sendmsg" if requested == "send" else requested,
                  "protocol": "0" if create else "6" if kind == "tcp" else "17",
                  "requested": requested, "denied": requested, "comm": "ng-control-prob" if role == "owner" else "ng-protected-pr"}
        if not create and "port" in resource and event["phase"] != "UNBOUND":
            fields["lport"] = str(resource["port"])
        receipts = [event["receipt"]]
        if op == "write":
            fields["operation"] = "file_perm"
            receipts = event["receipt"]
            require(type(receipts) is list and receipts, "missing write decisions")
        for receipt in receipts:
            self.decisions.append((task, event, fields))
            require(type(receipt) is int and receipt == len(self.decisions), "receipt")

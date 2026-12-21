"""NoCloud bootstrap and authenticated guest operations."""
import json
import os
from pathlib import Path
import re
import subprocess
import time
import uuid

from machine import busy
from storage import GIB, REPO, atomic, digest, require, run, space

PACKAGES = ("openssh-server rsync ca-certificates curl iproute2 iputils-ping nftables "
            "tcpdump bind9-dnsutils jq procps psmisc lsof strace")
ACCESS = """PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowAgentForwarding no
"""
CONFIG = """Host ng-lab
    HostName 127.0.0.1
    HostKeyAlias ng-lab
    User guardian
    HostKeyAlgorithms ssh-ed25519
    IdentityFile "{root}/ssh/guardian"
    IdentityAgent none
    IdentitiesOnly yes
    ForwardAgent no
    ForwardX11 no
    BatchMode yes
    PreferredAuthentications publickey
    UserKnownHostsFile "{root}/ssh/known_hosts"
    GlobalKnownHostsFile /dev/null
    StrictHostKeyChecking yes
    UpdateHostKeys no
    ConnectTimeout 5
    ServerAliveInterval 10
    ServerAliveCountMax 3
"""


def bootstrap(root, identity, create):
    directory = root / "ssh"
    key = directory / "guardian"
    pub = key.with_suffix(".pub")
    cloud = root / "cloud-init"
    seed = cloud / "seed.img"
    if not key.exists():
        require(create and not pub.exists() and not seed.exists(), "Отсутствует ключ лаборатории")
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "ng-lab", "-f", key)
    require(key.stat().st_mode & 0o777 == 0o600, "Нужны права 0600 на ключ лаборатории")
    public = pub.read_text().strip()
    require(public.startswith("ssh-ed25519 ") and
            public.split()[:2] == run("ssh-keygen", "-y", "-P", "", "-f", key).split()[:2],
            "Несогласованная пара ключей")
    config = directory / "config"
    if create:
        atomic(config, CONFIG.format(root=root))
    require(config.read_text() == CONFIG.format(root=root) + "\n", "Изменён SSH config")
    if not seed.exists():
        require(create, "Нет seed для VM")
        announce = (f"printf 'NG-LAB {identity} %s\\n' "
                    '"$(ssh-keygen -E sha256 -lf /etc/ssh/ssh_host_ed25519_key.pub '
                    '| cut -d" " -f2)" > /dev/ttyS0')
        data = {
            "hostname": "ng-lab", "manage_etc_hosts": True,
            "users": [{"name": "guardian", "shell": "/bin/bash", "lock_passwd": True,
                       "sudo": "ALL=(ALL) NOPASSWD:ALL", "ssh_authorized_keys": [public]}],
            "ssh_pwauth": False, "disable_root": True, "ssh_genkeytypes": ["ed25519"],
            "write_files": [{"path": "/etc/ng-lab-id", "content": identity + "\n"},
                            {"path": "/etc/ssh/sshd_config.d/00-ng-lab.conf", "content": ACCESS}],
            "bootcmd": ["if test -f /etc/ssh/ssh_host_ed25519_key.pub; then " + announce + "; fi"],
            "runcmd": [announce],
        }
        atomic(cloud / "user-data", "#cloud-config\n" + json.dumps(data, indent=2))
        atomic(cloud / "meta-data", json.dumps({"instance-id": "iid-ng-" + identity,
                                                "local-hostname": "ng-lab"}))
        part = cloud / "seed.part"
        run("cloud-localds", part, cloud / "user-data", cloud / "meta-data")
        part.replace(seed)
    return {"seed": digest(seed), "pub": digest(pub)}


def parse_scan(scan, port):
    records = [row for row in scan.splitlines() if row and not row.startswith("#")]
    require(len(records) == 1 and len(records[0].split()) == 3
            and records[0].split()[:2] == [f"[127.0.0.1]:{port}", "ssh-ed25519"],
            "Неоднозначный ответ ssh-keyscan")
    return records[0]


def trust_console(root, identity, port):
    hosts = root / "ssh/known_hosts"
    if hosts.exists():
        return True
    log = root / "logs/console.log"
    if not log.exists():
        return False
    line = re.search(r"NG-LAB " + identity + r" (SHA256:[A-Za-z0-9+/]{43})",
                     log.read_text(errors="replace"))
    if not line:
        return False
    try:
        scan = run("ssh-keyscan", "-T", "3", "-p", str(port), "-t", "ed25519",
                   "127.0.0.1", stderr=subprocess.DEVNULL)
    except subprocess.CalledProcessError:
        return False
    scan = parse_scan(scan, port)
    fingerprint = run("ssh-keygen", "-E", "sha256", "-lf", "-", input=scan + "\n").split()[1]
    require(fingerprint == line[1],
            "SSH host key не совпал с консолью")
    print("Ключ SSH совпал с локальной консолью", fingerprint, flush=True)
    atomic(hosts, "ng-lab " + " ".join(scan.split()[1:3]))
    return True


def client(root, state, scp=False):
    return ["scp" if scp else "ssh", "-F", root / "ssh/config",
            "-P" if scp else "-p", str(state["port"])]


def remote(root, state, command, timeout=30, **kwargs):
    return run(*client(root, state), "-n", "ng-lab", command, timeout=timeout, **kwargs)


def identify(root, identity, state):
    result = remote(root, state, f"""set -eu
test "$(id -un)" = guardian
test "$(hostname)" = ng-lab
test "$(uname -m)" = x86_64
. /etc/os-release
test "$ID" = ubuntu && test "$VERSION_ID" = 26.04 || exit 1
test "$(cat /etc/ng-lab-id)" = '{identity}'
test "$(findmnt -no SOURCE /)" = /dev/vda1
test "$(cat /sys/class/block/vda/size)" = 41943040
echo "$PRETTY_NAME $(uname -m) $(hostname) $(id -un), boot $(cat /proc/sys/kernel/random/boot_id)"
nproc
grep MemTotal /proc/meminfo
df -B1 --output=source,size,avail /
""")
    print(result, flush=True)


def ready(root, identity, state, *, restricted=False):
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        require(busy(root), "QEMU завершился при загрузке")
        if trust_console(root, identity, state["port"]):
            try:
                remote(root, state, "true", timeout=12, stderr=subprocess.PIPE)
                break
            except subprocess.CalledProcessError as exc:
                require("HOST IDENTIFICATION HAS CHANGED" not in exc.stderr,
                        "Изменился ключ SSH. Проверьте консоль")
        time.sleep(2)
    else:
        raise RuntimeError("SSH не готов через 240 с. См. logs/console.log")
    identify(root, identity, state)
    cloud = remote(root, state, "cloud-init status --wait --long", timeout=240)
    print(cloud, flush=True)
    require("status: done" in cloud.splitlines() and "DataSourceNoCloud" in cloud,
            "Не подтверждено завершение cloud-init NoCloud")
    serial = remote(root, state, "sed -n 's/^serial: //p' /etc/cloud/build.info")
    require(re.fullmatch(r"[0-9.]+", serial) and serial == state.get("serial", serial),
            "Неизвестная сборка Ubuntu")
    state["serial"] = serial
    state["host_key_hash"] = digest(root / "ssh/known_hosts")
    print("Ubuntu Cloud Image", serial)
    print(remote(root, state, """set -euo pipefail
test "$(nproc)" = 2
test "$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)" -ge 1800000
test "$(df -B1 --output=size / | tail -1)" -gt 18253611008
sudo -n sshd -T | grep -Fx 'passwordauthentication no'
sudo -n sshd -T | grep -Fx 'kbdinteractiveauthentication no'
sudo -n sshd -T | grep -Fx 'permitrootlogin no'
"""), flush=True)
    space(root, 2 * GIB)
    install = 'echo "Нет обязательных пакетов: $missing" >&2; exit 1' if restricted else """
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=2 update --error-on=any
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends install $missing"""
    print(remote(root, state, f"""set -euo pipefail
missing=""
for pkg in {PACKAGES}; do
    if ! dpkg-query -W -f='${{Status}}' "$pkg" 2>/dev/null | grep -qx 'install ok installed'; then
        missing="$missing $pkg"
    fi
done
if test -n "$missing"; then
    {install}
else
    echo "Packages already present"
fi
for pkg in {PACKAGES}; do
    dpkg-query -W -f='${{Status}}' "$pkg" | grep -qx 'install ok installed'
    dpkg-query -W "$pkg"
done
dpkg-query -s bind9-dnsutils | grep -w '^Provides:.*dnsutils'
command -v dig
""", timeout=30 if restricted else 720), flush=True)
    print(f"SSH 127.0.0.1:{state['port']} и cloud-init готовы")


def build(root):
    space(root, GIB)
    env = dict(os.environ, CARGO_BUILD_JOBS="2")
    info = json.loads(run("cargo", "metadata", "--format-version", "1", "--locked",
                          "--offline", cwd=REPO, env=env))
    target = Path(info["target_directory"])
    space(next(p for p in (target, *target.parents) if p.exists()), GIB)
    output = run("cargo", "build", "--release", "--locked", "--offline", "--bin", "ng-sim",
                 "--message-format=json-render-diagnostics", cwd=REPO, env=env, timeout=600)
    paths = [row["executable"] for row in map(json.loads, output.splitlines())
             if row["reason"] == "compiler-artifact" and row["target"]["name"] == "ng-sim"
             and row.get("executable")]
    require(len(paths) == 1, "Не найден единственный ng-sim")
    executable = Path(paths[0])
    require(executable.is_file() and not executable.is_symlink(), "Нет файла ng-sim")
    return executable, digest(executable)


def deploy(root, state):
    executable, expected = build(root)
    part = f".ng-sim-{uuid.uuid4().hex}.part"
    run(*client(root, state, scp=True), "-q", executable, "ng-lab:" + part, timeout=120)
    actual = remote(root, state, "sha256sum " + part).split()
    require(actual and actual[0] == expected, "Переданный файл повреждён")
    print(remote(root, state, f"""set -eu
chmod 700 {part}
links=$(ldd ./{part})
printf '%s\\n' "$links"
case "$links" in *'not found'*) exit 1;; esac
echo '{expected}  {part}' | sha256sum -c -
mv -T {part} ng-sim
"""))
    print("SHA256 host = guest", expected)
    return expected


def check_demo(output):
    banner = "СИМУЛЯЦИЯ · Сетевая защита ОС не активирована"
    lines = output.splitlines()
    require(lines and lines[0] == lines[-1] == banner and
            [line for line in lines if line.startswith("Нарушений")] == ["Нарушений — 0"],
            "Демо не подтвердило границы симуляции и нулевое число нарушений")


def test(root, state):
    _, expected = build(root)
    require(expected == state.get("deployed"), "Сборка изменилась. Выполните deploy")
    output = remote(root, state, f"""set -euo pipefail
test -f ng-sim && test ! -L ng-sim || exit 1
echo '{expected}  ng-sim' | sha256sum -c --status -
exec ./ng-sim demo
""", timeout=60)
    check_demo(output)
    print("SHA256 host = guest", expected)
    print(output)

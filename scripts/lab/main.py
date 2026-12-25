"""One private, manually started ng-lab."""
import argparse
import json
import os
import shutil
import subprocess
import sys

import evidence
import guest
import machine
import observe
import storage as store
from storage import GIB, require, run, space


def preflight():
    for tool in ("qemu-system-x86_64 qemu-img cloud-localds gpgv ssh-keygen "
                 "ssh-keyscan ssh scp ss curl cargo du df").split():
        require(shutil.which(tool), f"Нет {tool}")
    require(os.access(store.KEYRING, os.R_OK), "Нет ubuntu-cloudimage-keyring")
    require(os.access("/dev/kvm", os.R_OK | os.W_OK), "Нет доступа к KVM")
    require("user" in run(machine.QEMU, "-netdev", "help").split(), "Нет QEMU user")


def save(root, state):
    store.atomic(root / "runtime/state.json", json.dumps(state, indent=2))


def create(root, identity):
    machine.offline(root, identity)
    preflight()
    require(not any((root / "disks").iterdir()), "Нет описи имеющихся слоёв")
    base, data = store.image(root, True)
    keys = guest.bootstrap(root, identity, True)
    work = store.overlay(root, base, data["format"])
    state = {"id": identity, "keys": keys, "base": data["sha256"],
             "active": work.name, "port": 2222}
    save(root, state)
    print("Создан ng-lab", work.name)


def check_access(root, identity, state):
    require(state["keys"] == guest.bootstrap(root, identity, False), "Изменены ключи или seed")
    if "host_key_hash" in state:
        store.verify(root / "ssh/known_hosts", state["host_key_hash"])


def validate(root, identity, state):
    check_access(root, identity, state)
    base, data = store.image(root)
    require(state["base"] == data["sha256"], "Изменилась база")
    if machine.busy(root):
        machine.running(root, identity, state)
        return True
    machine.offline(root, identity)
    fmt = data["format"]
    if "checkpoint" in state:
        checkpoint = store.layer(root, state["checkpoint"])
        store.verify(checkpoint, state["checkpoint_sha"])
        store.check_layer(checkpoint, base, fmt)
        base, fmt = checkpoint, "qcow2"
    store.check_layer(store.layer(root, state["active"]), base, fmt)
    return False


def change_disk(root, identity, state, restore):
    machine.offline(root, identity)
    validate(root, identity, state)
    previous = state["active"]
    if restore:
        require("checkpoint" in state, "Сначала выполните snapshot")
        state.setdefault("retained", []).append(previous)
        state["deployed"] = state["checkpoint_build"]
    else:
        require("checkpoint" not in state, "lab-ready уже существует")
        require(state.get("tested") == previous and state.get("prepared") == previous,
                "Требуются успешные start, deploy и test")
        state["checkpoint"] = previous
        state["checkpoint_sha"] = store.digest(store.layer(root, previous))
        state["checkpoint_build"] = state["deployed"]
    checkpoint = store.layer(root, state["checkpoint"])
    fresh = store.overlay(root, checkpoint, "qcow2")
    state["active"] = fresh.name
    state.pop("tested", None)
    state.pop("prepared", None)
    save(root, state)
    checkpoint.chmod(0o400)
    print("lab-ready", checkpoint.name, "сохранён", previous, "новый слой", fresh.name)


def status(root, identity, state):
    if machine.busy(root):
        machine.usage(machine.running(root, identity, state))
    else:
        with store.locked(root, False):
            machine.offline(root, identity)
            print("VM выключена")
    print(f"SSH 127.0.0.1:{state['port']}, диск 20 GiB, слой {state['active']}")
    print("lab-ready", state.get("checkpoint", "—"))
    print(run("du", "-sh", root))
    print(run("df", "-h", root))


def main(args):
    require(os.getuid() != 0, "Запускайте без sudo")
    root = store.location()
    cmd = args.command
    with store.locked(root, cmd == "create", control=cmd in ("stop", "status")) as identity:
        record = root / "runtime/state.json"
        if cmd == "create" and not record.exists():
            return create(root, identity)
        state = json.loads(record.read_text())
        require(state["id"] == identity and 1024 <= state["port"] <= 65535,
                "Состояние не соответствует VM")
        session = root / "runtime/observation.json"
        if session.exists():
            if cmd in ("status", "stop"):
                state = observe.session_state(root, state)
                print("Временный слой наблюдения")
            else:
                observe.recover(root, identity, state)
        if cmd in ("observe-test", "enforcement-test", "revocation-test", "guard-test", "tree-test", "apps-test", "path-test"):
            machine.offline(root, identity)
            preflight()
            validate(root, identity, state)
            if cmd != "observe-test":
                if cmd == "path-test":
                    import path_trial as suite
                elif cmd == "apps-test":
                    import apps_trial as suite
                elif cmd == "tree-test":
                    import tree_trial as suite
                elif cmd == "guard-test":
                    import guard_test as suite
                elif cmd == "enforcement-test":
                    import enforcement as suite
                else:
                    import revocation as suite
                try:
                    return observe.execute(root, identity, state, suite)
                except evidence.Violation:
                    raise
                except (OSError, RuntimeError, ValueError, KeyError, TypeError, IndexError,
                        AttributeError, subprocess.SubprocessError) as error:
                    print("INCONCLUSIVE", error, file=sys.stderr)
                    return 1
            return observe.execute(root, identity, state)
        if cmd == "status":
            return status(root, identity, state)
        if cmd == "stop":
            return machine.stop(root, identity, state, external=True)
        if cmd in ("create", "start"):
            preflight()
            live = validate(root, identity, state)
            if cmd == "create":
                print("Кэш и лаборатория проверены", state["active"])
                return
            if not live:
                state.pop("tested", None)
                state.pop("prepared", None)
                state["port"] = machine.choose_port(state["port"])
                save(root, state)
                machine.launch(root, identity, state)
            guest.ready(root, identity, state)
            state["prepared"] = state["active"]
            save(root, state)
            return
        if cmd in ("snapshot", "restore"):
            return change_disk(root, identity, state, cmd == "restore")
        machine.running(root, identity, state)
        check_access(root, identity, state)
        guest.identify(root, identity, state)
        if cmd in ("deploy", "test"):
            require(state.get("prepared") == state["active"], "Дождитесь успешного start")
        if cmd == "deploy":
            state["deployed"] = guest.deploy(root, state)
            state.pop("tested", None)
            return save(root, state)
        if cmd == "test":
            guest.test(root, state)
            state["tested"] = state["active"]
            return save(root, state)
    child = subprocess.run([*guest.client(root, state), "--", "ng-lab", *args.remote],
                           timeout=300 if args.remote else None)
    return child.returncode


if __name__ == "__main__":
    parser = argparse.ArgumentParser(prog="lab", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("create", "start", "status", "stop", "deploy", "test", "snapshot",
                 "observe-test", "enforcement-test", "revocation-test", "guard-test", "tree-test", "apps-test", "path-test"):
        commands.add_parser(name)
    commands.add_parser("restore").add_argument("--confirm", required=True, choices=["lab-ready"])
    commands.add_parser("ssh").add_argument("remote", nargs=argparse.REMAINDER)
    try:
        sys.exit(main(parser.parse_args()))
    except evidence.Violation as error:
        print("VIOLATION", error, file=sys.stderr)
        sys.exit(2)
    except subprocess.CalledProcessError as error:
        print(f"{error.cmd[0]}: код {error.returncode}", error.stdout or "", error.stderr or "",
              file=sys.stderr)
        sys.exit(1)
    except subprocess.TimeoutExpired as error:
        print(f"{error.cmd[0]}: превышено время ожидания ({error.timeout} с)", file=sys.stderr)
        sys.exit(1)
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
        print("Ошибка:", error, file=sys.stderr)
        sys.exit(1)

"""Isolated checks, no existing VM, real images or Internet needed."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import guest
import machine
import main
import storage


class LabTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.root = self.tmp / "lab"
        self.enterContext(patch.dict(os.environ, XDG_RUNTIME_DIR=str(self.tmp),
                                    NG_LAB_DIR=str(self.root)))
        with storage.locked(self.root, True) as identity:
            self.identity = identity

    def test_location_rejects_unsafe_paths(self):
        self.assertEqual(storage.location(), self.root)
        for path in ("/", "/etc", Path.home(), storage.REPO, storage.REPO / "lab",
                     self.tmp / "all_researches", self.tmp / 'bad"', "../lab"):
            with self.subTest(path=path), patch.dict(os.environ, NG_LAB_DIR=str(path)):
                with self.assertRaises(RuntimeError):
                    storage.location()

    def test_unrelated_directory_remains_intact(self):
        path = self.tmp / "other"
        path.mkdir(mode=0o700)
        (path / "file").write_text("keep")
        with self.assertRaises(RuntimeError), storage.locked(path, True):
            self.fail()
        self.assertEqual([f.name for f in path.iterdir()], ["file"])

    def test_links_cannot_redirect_writes(self):
        file = self.tmp / "other"
        file.write_text("keep")
        link = self.root / "logs/console.log"
        link.symlink_to(file)
        with self.assertRaises(RuntimeError), storage.locked(self.root, False):
            self.fail()
        link.unlink()
        link.hardlink_to(file)
        with self.assertRaises(RuntimeError), storage.locked(self.root, False):
            self.fail()
        self.assertEqual(file.read_text(), "keep")

    def test_create_twice_and_concurrent_lock(self):
        with storage.locked(self.root, True) as same:
            self.assertEqual(same, self.identity)
            with self.assertRaises(RuntimeError), storage.locked(self.root, False):
                self.fail()
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)

    def test_occupied_port(self):
        with socket.socket() as taken:
            taken.bind(("127.0.0.1", 0))
            taken.listen()
            old = taken.getsockname()[1]
            port = machine.choose_port(old)
            self.assertNotEqual(port, old)
            self.assertEqual(machine.choose_port(port), port)

    def test_wrong_listener_or_pid(self):
        for line in ("LISTEN 0 1 0.0.0.0:2222 *:* pid=12,fd=1",
                     "LISTEN 0 1 127.0.0.1:2222 *:* pid=123,fd=1"):
            with patch("machine.run", return_value=line), self.assertRaises(RuntimeError):
                machine.check_listener(12, 2222)

    def test_stale_pid_never_targets_another_process(self):
        pid = machine.pid_file(self.root)
        pid.write_text(str(os.getpid()))
        with patch("machine.query") as qmp, self.assertRaises(RuntimeError):
            machine.stop(self.root, self.identity, {})
        qmp.assert_not_called()
        self.assertEqual(pid.read_text(), str(os.getpid()))
        pid.write_text("999999999")
        machine.offline(self.root, self.identity)

    def test_lifetime_lock_protects_disk_before_pid(self):
        with (self.root / "runtime/live.lock").open("a") as lease:
            machine.fcntl.flock(lease, machine.fcntl.LOCK_EX)
            with self.assertRaises(RuntimeError):
                main.change_disk(self.root, self.identity, {}, True)

    def test_corrupt_copy_is_rejected_without_replacement(self):
        source = self.tmp / "original"
        source.write_bytes(b"verified")
        damaged = self.root / "images" / storage.IMAGE
        damaged.write_bytes(source.read_bytes() + b"!")
        with patch("storage.signed_hash", return_value=storage.digest(source)), \
                patch("storage.download") as download, self.assertRaisesRegex(RuntimeError, "SHA256"):
            storage.image(self.root, True)
        download.assert_not_called()
        self.assertEqual(source.read_bytes(), b"verified")
        self.assertEqual(damaged.read_bytes(), b"verified!")

    def test_signed_manifest_requires_one_exact_name_and_signer(self):
        directory = self.root / "images"
        sums = directory / "SHA256SUMS"
        expected = "a" * 64
        row = f"{expected} *{storage.IMAGE}\n"
        sums.write_text(row + row.replace(".img", "v3.img"))
        with patch("storage.run", return_value="[GNUPG:] VALIDSIG " + storage.FINGERPRINT):
            self.assertEqual(storage.signed_hash(directory), expected)
            sums.write_text(row * 2)
            with self.assertRaises(RuntimeError):
                storage.signed_hash(directory)
        sums.write_text(row)
        with patch("storage.run", return_value="[GNUPG:] VALIDSIG unknown"), \
                self.assertRaises(RuntimeError):
            storage.signed_hash(directory)

    def test_disk_space_includes_expected_writes(self):
        with patch("storage.shutil.disk_usage") as usage:
            usage.return_value.free = storage.RESERVE + 50
            storage.space(self.root, 50)
            with self.assertRaises(RuntimeError):
                storage.space(self.root, 51)

    def test_unsafe_layer_names(self):
        for name in ("/tmp/disk", "../work-" + "a" * 32 + ".qcow2", "work-.qcow2"):
            with self.assertRaises(RuntimeError):
                storage.layer(self.root, name)

    def test_offline_snapshot_restore_keeps_layers(self):
        base = self.root / "images/synthetic.raw"
        base.write_bytes(b"\0" * 4096)
        info = {"sha256": storage.digest(base), "format": "raw"}
        with patch("storage.space"), patch("storage.image", return_value=(base, info)), \
                patch("main.check_access"):
            original = storage.overlay(self.root, base, "raw")
            state = {"active": original.name, "prepared": original.name,
                     "base": info["sha256"], "deployed": "synthetic"}
            with self.assertRaises(RuntimeError):
                main.change_disk(self.root, self.identity, state, False)
            state["tested"] = original.name
            main.change_disk(self.root, self.identity, state, False)
            previous = storage.layer(self.root, state["active"])
            self.assertEqual(original.stat().st_mode & 0o777, 0o400)
            main.change_disk(self.root, self.identity, state, True)
            saved = json.loads((self.root / "runtime/state.json").read_text())
            current = storage.layer(self.root, saved["active"])
            self.assertNotEqual(previous, current)
            self.assertIn(previous.name, saved["retained"])
            storage.check_layer(previous, original, "qcow2")
            storage.check_layer(current, original, "qcow2")
            storage.verify(original, saved["checkpoint_sha"])
            storage.verify(base, info["sha256"])

    def test_keyscan_comment_and_unique_endpoint(self):
        row = "[127.0.0.1]:2222 ssh-ed25519 synthetic"
        self.assertEqual(guest.parse_scan("# server info\n" + row, 2222), row)
        for scan in (row + "\n" + row, row.replace("2222", "33"), "# empty"):
            with self.assertRaises(RuntimeError):
                guest.parse_scan(scan, 2222)

    def test_console_mismatch_leaves_no_trusted_key(self):
        log = self.root / "logs/console.log"
        log.write_text(f"NG-LAB {self.identity} SHA256:" + "x" * 43)
        with patch("guest.run", side_effect=["[127.0.0.1]:2222 ssh-ed25519 synthetic",
                                             "256 SHA256:mismatch"]), self.assertRaises(RuntimeError):
            guest.trust_console(self.root, self.identity, 2222)
        self.assertFalse((self.root / "ssh/known_hosts").exists())

    def test_previous_binary_survives_transfer_mismatch(self):
        with patch("guest.build", return_value=(Path("ng-sim"), "good")), \
                patch("guest.run"), patch("guest.remote", return_value="bad file") as remote, \
                self.assertRaises(RuntimeError):
            guest.deploy(self.root, {"port": 2222})
        self.assertEqual(remote.call_count, 1)
        self.assertNotIn("mv ", remote.call_args.args[2])

    def test_changed_build_is_not_executed(self):
        with patch("guest.build", return_value=(None, "new")), patch("guest.remote") as remote, \
                self.assertRaises(RuntimeError):
            guest.test(self.root, {"deployed": "old"})
        remote.assert_not_called()

    def test_demo_needs_both_boundaries_and_zero(self):
        banner = "СИМУЛЯЦИЯ · Сетевая защита ОС не активирована"
        valid = f"{banner}\nНарушений — 0\n{banner}"
        guest.check_demo(valid)
        for invalid in (valid.replace("0", "01"), valid.replace("0", "1"),
                        valid.split("\n", 1)[1], valid[:-1], ""):
            with self.assertRaises(RuntimeError):
                guest.check_demo(invalid)

    def test_restore_requires_explicit_confirmation(self):
        result = subprocess.run([str(Path(__file__).with_name("lab")), "restore"],
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertIn("--confirm", result.stderr)

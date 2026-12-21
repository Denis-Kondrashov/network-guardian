"""Fault injection without a real QMP endpoint, VM or persistent lab."""
import argparse
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

import capture
import machine
import main
import observe
import storage


class SafetyTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / "lab"
        self.enterContext(patch.dict(os.environ, XDG_RUNTIME_DIR=temp.name))
        self.enterContext(patch("storage.location", return_value=self.root))
        with storage.locked(self.root, True) as identity:
            self.identity = identity
            self.disk = self.root / "disks" / ("work-" + "a" * 32 + ".qcow2")
            self.disk.write_bytes(b"parent")
            cp = self.disk.with_name("work-" + "b" * 32 + ".qcow2")
            cp.write_bytes(b"checkpoint")
            self.state = dict(id=identity, port=2222, active=self.disk.name, prepared=self.disk.name,
                              checkpoint=cp.name, checkpoint_sha=storage.digest(cp), host_key_hash="pinned")
            main.save(self.root, self.state)

    def test_control_does_not_report_off_while_start_holds_lock(self):
        with storage.locked(self.root, False):
            for command in ("stop", "status"):
                with self.subTest(command=command), self.assertRaises(RuntimeError):
                    main.main(argparse.Namespace(command=command))

    def fake_peer(self):
        pid = os.getpid()
        machine.pid_file(self.root).write_text(str(pid))
        sock = self.enterContext(patch("machine.socket.socket")).return_value.__enter__.return_value
        sock.getsockopt.return_value = struct.pack("3i", pid, os.getuid(), os.getgid())
        sock.makefile.return_value.__enter__.return_value.readline.return_value = b'{"QMP": {}}'
        self.enterContext(patch("machine.shutil.which", return_value=sys.executable))
        self.commands = []

        def call(stream, command):
            self.commands.append(command)
            return {"query-uuid": {"UUID": self.identity}, "query-name": {"name": "ng-lab"},
                    "query-kvm": {"enabled": True}, "query-status": {"status": "running"},
                    "query-block": [{"inserted": {"file": str(self.disk), "ro": False}}]}.get(command)
        self.enterContext(patch("machine.qmp_call", side_effect=call))

    def test_qmp_path_match_but_no_live_lease(self):
        self.fake_peer()
        (self.root / "runtime/live.lock").touch()
        with self.disk.open("rb"), self.assertRaises(RuntimeError):
            machine.query(self.root, self.identity, self.state, True)
        self.assertNotIn("system_powerdown", self.commands)

    def test_qmp_replaced_open_disk_cannot_receive_powerdown(self):
        self.fake_peer()
        with (self.root / "runtime/live.lock").open("a") as lease, self.disk.open("rb"):
            machine.fcntl.flock(lease, machine.fcntl.LOCK_EX)
            self.disk.rename(self.disk.with_suffix(".old"))
            self.disk.write_bytes(b"replacement")
            with self.assertRaises(RuntimeError):
                machine.query(self.root, self.identity, self.state, True)
            self.assertNotIn("system_powerdown", self.commands)

    def test_replaced_fifo_is_never_unlinked(self):
        fifo = self.base / "fifo"
        with self.assertRaises(RuntimeError):
            with capture.Capture(self.base, fifo):
                fifo.rename(self.base / "old")
                fifo.write_bytes(b"unrelated")
        self.assertEqual(fifo.read_bytes(), b"unrelated")
        self.assertFalse((self.base / "capture.done").exists())

    def test_fifo_open_failure_does_not_leave_a_pipe(self):
        fifo = self.base / "fifo"
        with patch("capture.os.open", side_effect=OSError("failed")), self.assertRaises(OSError):
            with capture.Capture(self.base, fifo):
                self.fail()
        self.assertFalse(fifo.exists())

    def test_atomic_publish_does_not_remove_reused_name(self):
        replaced = []
        rename = os.replace

        def publish(source, target):
            rename(source, target)
            Path(source).write_bytes(b"other")
            replaced.append(Path(source))

        with patch("storage.os.replace", side_effect=publish):
            storage.atomic(self.base / "file", "ok")
        self.assertEqual(replaced[0].read_bytes(), b"other")

    def test_supervisor_requests_acpi_even_if_console_write_fails(self):
        # Use a local child with no access to QMP. Simulate ENOSPC on the console only.
        with (self.root / "runtime/live.lock").open("a") as lease, \
                patch("machine.query") as query, patch("machine.shutil.disk_usage") as disk, \
                patch.object(Path, "write_bytes", side_effect=OSError("no space")):
            disk.return_value.free = storage.RESERVE
            with self.assertRaises(RuntimeError):
                machine.supervise(str(self.root), self.identity, str(lease.fileno()), "state",
                                  sys.executable, "-I", "-c", "print('test')")
            query.assert_called_once_with(self.root, self.identity, self.state, poweroff=True)

    def test_incomplete_overlay_is_reclaimed(self):
        def failed(*args):
            Path(args[-2]).write_bytes(b"partial")
            raise OSError("image creation failed")
        before = set(self.disk.parent.iterdir())
        with patch("storage.space"), patch("storage.run", side_effect=failed), self.assertRaises(OSError):
            storage.overlay(self.root, self.disk, "qcow2")
        self.assertEqual(set(self.disk.parent.iterdir()), before)

    def trial(self, publish, launch):
        def seed(directory):
            (directory / "seed.img").write_bytes(b"seed")

        def overlay(root, parent, fmt):
            trial = self.disk.with_name("work-" + "c" * 32 + ".qcow2")
            trial.write_bytes(b"trial")
            return trial

        before = set(self.disk.parent.iterdir())
        with patch("observe.atomic", side_effect=publish), patch("observe.restricted_seed", seed), \
                patch("observe.space"), patch("machine.choose_port", return_value=2222), \
                patch("storage.overlay", overlay), patch("storage.check_layer"), \
                patch("machine.launch", side_effect=launch), patch("machine.stop") as stop, \
                self.assertRaises(OSError):
            observe.execute(self.root, self.identity, self.state)
        self.assertEqual(set(self.disk.parent.iterdir()), before)
        self.assertFalse((self.root / "runtime/observation.json").exists())
        self.assertFalse(list((self.root / "logs").glob("*/seed.img")))
        self.assertEqual(self.disk.read_bytes(), b"parent")
        return stop

    def test_observation_publish_failure_reclaims_only_trial(self):
        self.trial(OSError("no space"), AssertionError).assert_not_called()

    def test_directory_sync_failure_after_publish(self):
        def publish(path, text):
            storage.atomic(path, text)
            raise OSError("directory sync")
        self.trial(publish, AssertionError).assert_not_called()

    def test_signal_during_launch_uses_stop_before_recovery(self):
        self.trial(storage.atomic, InterruptedError("signal")).assert_called_once()

    def test_seed_replacement_is_preserved(self):
        def launch(root, identity, session, **kwargs):
            seed = root / "logs" / session["run"] / "seed.img"
            seed.rename(seed.with_suffix(".old"))
            seed.write_bytes(b"foreign")
            raise InterruptedError("signal")
        with self.assertRaises(RuntimeError):
            self.trial(storage.atomic, launch)
        self.assertEqual(next((self.root / "logs").glob("*/seed.img")).read_bytes(), b"foreign")

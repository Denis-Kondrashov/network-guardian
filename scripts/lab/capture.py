"""Bounded PCAP sink for QEMU filter-dump, isolated from the disk image."""
import os
import stat
import time

from storage import atomic, digest, file_id, require, unlink_owned

LIMIT = 16 * 1024**2
SECONDS = 210


class Capture:
    def __init__(self, directory, fifo):
        self.directory = directory
        self.fifo = fifo
        self.path = directory / "management.pcap"
        self.end = time.monotonic() + SECONDS
        self.error = None

    def __enter__(self):
        self.output = self.path.open("xb")
        try:
            os.mkfifo(self.fifo, 0o600)
            self.created = file_id(self.fifo, stat.S_ISFIFO)
            # Keep a writer open until QEMU has exited, even before it opens its side.
            self.fd = os.open(self.fifo, os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW)
        except BaseException:
            self.output.close()
            if hasattr(self, "created"):
                unlink_owned(self.fifo, self.created, stat.S_ISFIFO)
            raise
        return self

    def drain(self):
        if time.monotonic() >= self.end:
            self.error = "Превышен срок записи QEMU"
        for _ in range(64):
            try:
                data = os.read(self.fd, 65536)
            except BlockingIOError:
                break
            if self.error:
                continue
            try:
                if self.output.tell() + len(data) > LIMIT:
                    self.error = "Превышен размер захвата QEMU"
                else:
                    self.output.write(data)
            except OSError as exc:
                # Keep draining until ACPI completes, otherwise QEMU could block on the FIFO.
                self.error = f"Ошибка записи захвата QEMU: {exc}"

    def __exit__(self, kind, error, trace):
        try:
            self.drain()
            self.output.flush()
            os.fsync(self.output.fileno())
        finally:
            os.close(self.fd)
            try:
                unlink_owned(self.fifo, self.created, stat.S_ISFIFO)
            finally:
                self.output.close()
        if self.error:
            atomic(self.directory / "capture.error", self.error)
        elif kind is None:
            atomic(self.directory / "capture.done", digest(self.path))


def verified(directory):
    failure = directory / "capture.error"
    if failure.exists():
        raise RuntimeError(failure.read_text().strip())
    path = directory / "management.pcap"
    done = directory / "capture.done"
    require(done.is_file() and 24 < path.stat().st_size <= LIMIT
            and digest(path) == done.read_text().strip(), "Захват QEMU не завершён или повреждён")
    return path.read_bytes()

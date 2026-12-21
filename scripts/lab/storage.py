"""Private lab state, authenticated Ubuntu image and offline QCOW2 operations."""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import uuid

REPO = Path(__file__).resolve().parents[2]
GIB = 1 << 30
RESERVE = 8 * GIB
DISK = 20 * GIB
URL = "https://cloud-images.ubuntu.com/releases/26.04/release/"
IMAGE = "ubuntu-26.04-server-cloudimg-amd64.img"
FINGERPRINT = "D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81"
KEYRING = "/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def unique_json(text):
    def object_from_pairs(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "Duplicate JSON key")
        return result

    return json.loads(text, object_pairs_hook=object_from_pairs)


def run(*cmd, timeout=30, **kwargs):
    result = subprocess.run(cmd, timeout=timeout, check=True, text=True,
                            stdout=subprocess.PIPE, **kwargs)
    return result.stdout.strip()


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def file_id(path, kind=stat.S_ISREG):
    info = path.lstat()
    require(kind(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
            and path.resolve() == path and info.st_dev == path.parent.stat().st_dev,
            f"Unexpected object: {path.name}")
    return [info.st_dev, info.st_ino]


def unlink_owned(path, expected, kind=stat.S_ISREG):
    require(file_id(path, kind) == expected, f"Replaced object: {path.name}")
    path.unlink()


def atomic(path, data):
    tmp = tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False)
    pending = Path(tmp.name)
    created = file_id(pending)
    try:
        with tmp:
            tmp.write(data + "\n")
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp.name, path)
        pending = None
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if pending is not None and pending.exists():
            unlink_owned(pending, created)


def space(path, expected):
    free = shutil.disk_usage(path).free
    require(free >= RESERVE + expected,
            f"Мало места в {path} ({free / GIB:.2f} GiB), резерв 8 GiB")
    return free


def private_dir(path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    require(path.is_dir() and not path.is_symlink() and info.st_uid == os.getuid()
            and info.st_mode & 0o777 == 0o700, f"Нужен собственный каталог 0700: {path}")


def location():
    home = Path.home()
    default = home / "Documents/my_apps/ng_lab"
    path = Path(os.environ.get("NG_LAB_DIR", str(default))).expanduser()
    require(path.is_absolute() and path == path.resolve() and path != home
            and path not in home.parents and path != REPO and REPO not in path.parents
            and path not in REPO.parents and "all_researches" not in path.parts
            and not any((p / ".git").exists() for p in [path, *path.parents])
            and re.fullmatch(r"[\w./ +@-]+", str(path)),
            "Небезопасный путь NG_LAB_DIR")
    require(home in path.parents or path.parts[1] in ("mnt", "media", "tmp"),
            "Выберите отдельный каталог пользователя или подключённого диска")
    require(path.parent.is_dir(), f"Нет родительского каталога {path.parent}")
    return path


@contextlib.contextmanager
def locked(root, create, *, control=False):
    marker = root / ".ng-lab"
    if not root.exists():
        require(create, "Сначала выполните create")
        root.mkdir(mode=0o700)
    private_dir(root)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        # Live controls use the authenticated QMP peer. Acquire the ordinary
        # lock separately before reporting "off" so an in-flight start cannot race it.
        if not control or create:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise RuntimeError("Другая команда лаборатории ещё работает") from exc
        if not marker.exists():
            require(create and not any(root.iterdir()), "Каталог не пуст или не принадлежит ng-lab")
            atomic(marker, str(uuid.uuid4()))
        require(not marker.is_symlink() and marker.is_file() and marker.stat().st_nlink == 1,
                "Некорректный маркер")
        identity = marker.read_text().strip()
        require(str(uuid.UUID(identity)) == identity, "Неизвестный экземпляр")
        for name in ("images", "disks", "cloud-init", "ssh", "logs", "runtime"):
            private_dir(root / name)
        # No links into user files, even when a partial setup is resumed.
        for entry in root.rglob("*"):
            try:
                meta = entry.lstat()
            except FileNotFoundError:
                if control:  # Atomic publication or log rotation during a live command.
                    continue
                raise
            require(meta.st_uid == os.getuid() and meta.st_dev == root.stat().st_dev
                    and (stat.S_ISDIR(meta.st_mode)
                         or (stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1)),
                    f"Недопустимая ссылка, тип или владелец {entry}")
        yield identity
    finally:
        os.close(fd)


def signed_hash(directory):
    sums = directory / "SHA256SUMS"
    with tempfile.TemporaryDirectory(dir=directory) as isolated:
        status = run("gpgv", "--homedir", isolated, "--keyring", KEYRING,
                     "--status-fd", "1", directory / "SHA256SUMS.gpg", sums,
                     stderr=subprocess.PIPE)
    valid = [line.split() for line in status.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")]
    require(len(valid) == 1 and FINGERPRINT in (valid[0][2], valid[0][-1]),
            "Нет ожидаемой подписи Ubuntu Cloud Image")
    matches = re.findall(r"^([0-9a-f]{64}) [ *]" + re.escape(IMAGE) + "$",
                         sums.read_text(), re.MULTILINE)
    require(len(matches) == 1, "Нет однозначного SHA256 для amd64")
    return matches[0]


def verify(path, expected):
    require(digest(path) == expected, f"Ошибка SHA256, использование запрещено: {path.name}")


def download(directory, name, limit):
    space(directory, limit + 64 * 1024**2)
    part = directory / (name + ".part")
    run("curl", "-q", "--proto", "=https", "--proto-redir", "=https", "-fsSL",
        "--retry", "3", "--connect-timeout", "20", "--max-time", "1200",
        "--max-filesize", str(limit), "-o", part, URL + name, timeout=4900)
    return part


def image(root, create=False):
    directory = root / "images"
    source = directory / IMAGE
    record = directory / "image.json"
    if not source.exists():
        require(create and not record.exists() and not any((root / "disks").iterdir()),
                "Отсутствует привязанная база. Восстановите исходный кэш")
        for name in ("SHA256SUMS", "SHA256SUMS.gpg"):
            download(directory, name, 1024**2).rename(directory / name)
        expected = signed_hash(directory)
        print(f"Подпись OK {FINGERPRINT}, загрузка {IMAGE}", flush=True)
        part = download(directory, IMAGE, 2 * GIB)
        verify(part, expected)
        part.chmod(0o400)
        part.rename(source)
    expected = signed_hash(directory)
    verify(source, expected)
    require(source.stat().st_mode & 0o222 == 0, "База должна быть только для чтения")
    if record.exists():
        data = json.loads(record.read_text())
        require(data["sha256"] == expected and data["source"] == URL + IMAGE
                and data["signer"] == FINGERPRINT and data["bytes"] == source.stat().st_size
                and data["format"] in ("qcow2", "raw") and 0 < data["virtual-size"] <= DISK,
                "Кэш не соответствует локальной описи")
    else:
        require(create, "Нет описи базы")
        info = json.loads(run("qemu-img", "info", "--output=json", source))
        require(info["format"] in ("qcow2", "raw") and not info.get("backing-filename")
                and 0 < info["virtual-size"] <= DISK, "Неподдерживаемая база")
        data = {"source": URL + IMAGE, "release": "26.04 LTS amd64",
                "signer": FINGERPRINT, "sha256": expected, "bytes": source.stat().st_size,
                "format": info["format"], "virtual-size": info["virtual-size"]}
        atomic(record, json.dumps(data, indent=2))
    return source, data


def layer(root, name):
    require(re.fullmatch(r"work-[0-9a-f]{32}\.qcow2", name), "Некорректное имя слоя")
    path = root / "disks" / name
    require(path.is_file() and not path.is_symlink(), f"Нет локального слоя {name}")
    return path


def check_layer(path, backing, fmt):
    info = json.loads(run("qemu-img", "info", "-f", "qcow2", "--output=json", path))
    features = info["format-specific"]["data"]
    require(info["virtual-size"] == DISK and info.get("full-backing-filename") == str(backing)
            and info.get("backing-filename-format") == fmt
            and not features.get("corrupt") and "data-file" not in features,
            f"Неверная цепочка дисков {path.name}")


def overlay(root, backing, fmt):
    directory = root / "disks"
    space(directory, GIB)
    path = directory / f"work-{uuid.uuid4().hex}.qcow2"
    path.touch(mode=0o600, exist_ok=False)
    created = file_id(path)
    try:
        run("qemu-img", "create", "-q", "-f", "qcow2", "-F", fmt, "-b", backing,
            path, str(DISK))
        require(file_id(path) == created, "Подменён новый слой")
        check_layer(path, backing, fmt)
    except BaseException:
        if path.exists():
            unlink_owned(path, created)
        raise
    return path

"""Seal a source tree into encrypted objects, and verify or unpack them again."""

from __future__ import annotations

import hashlib
import io
import json
import os
import secrets
import stat
import subprocess
import unicodedata
from contextlib import contextmanager, nullcontext
from pathlib import Path

from ingest import require, unique

EXCLUDED = {".git", ".hg", ".svn", ".venv", "__pycache__", ".pytest_cache", "node_modules"}
META = "meta.age"
CHUNK = 1 << 20
# The strictest byte limits among supported systems, so every sealed path can be unpacked.
NAME_LIMIT = 255
PATH_LIMIT = 1024


def scan(source: Path) -> list[dict]:
    """Describe every entry of the source, with "." for the source itself."""
    entries = []
    with steady(source) as (root, info):
        for entry, fd in walk(root, info):
            entries.append(entry if fd is None else {**entry, **pump(chunks(fd))})
    parents_first(entries)
    return sorted(entries, key=lambda entry: entry["path"])


def seal(source: Path, entries: list[dict], baseline: Path, identity: Path) -> str:
    """Encrypt the scanned source into a new baseline and return its manifest digest."""
    baseline.mkdir(mode=0o700)
    null = subprocess.DEVNULL
    subprocess.run(["age-keygen", "-o", identity.name], cwd=identity.parent,
                   stdin=null, stdout=null, stderr=null, check=True)
    for path in (identity, identity.parent):
        with handle(path) as fd:
            os.fsync(fd)
    pending = {entry["path"]: entry for entry in entries}
    objects = {}
    with handle(baseline) as target:
        with steady(source) as (root, info):
            for entry, fd in walk(root, info):
                expected = pending.pop(entry["path"])
                if fd is not None:
                    name = secrets.token_hex(16)
                    plain, cipher = encrypt(identity, chunks(fd), name, target)
                    entry = {**entry, **plain}
                    objects[entry["path"]] = [name, cipher]
                require(entry == expected)
        require(not pending)
        manifest = json.dumps({"version": 1, "entries": entries, "objects": objects})
        _, digest = encrypt(identity, [manifest.encode()], META, target)
        os.fsync(target)
    return digest


def check(baseline: Path, identity: Path, digest: str, output: Path | None = None) -> None:
    """Verify a whole baseline, and unpack it if given an empty folder.

    After a failure the folder may hold a partial copy, which the caller must discard.
    """
    with steady(baseline) as (sealed, _):
        data = io.BytesIO()
        decrypt(identity, META, sealed, digest, data)
        entries, objects = parse(data.getvalue())
        require(sorted(os.listdir(sealed)) == sorted([META, *(name for name, _ in objects.values())]))
        with nullcontext() if output is None else handle(output) as target:
            require(target is None or not os.listdir(target))
            for entry in entries:
                path = entry["path"]
                if entry["kind"] == "file":
                    name, cipher = objects[path]
                    with nullcontext() if target is None else create(path.encode(), target) as sink:
                        require({**entry, **decrypt(identity, name, sealed, cipher, sink)} == entry)
                elif entry["kind"] == "dir" and target is not None and path != ".":
                    os.mkdir(path.encode(), 0o700, dir_fd=target)
            if target is None:
                return
            for entry in reversed(entries):
                if entry["kind"] != "excluded":
                    with handle(entry["path"].encode(), target) as fd:
                        os.fchmod(fd, entry["mode"])
                        os.fsync(fd)


def parse(data):
    """Read an untrusted manifest, returning its entries and the object of each file."""
    manifest = json.loads(data, object_pairs_hook=unique)
    require(set(manifest) == {"version", "entries", "objects"} and manifest["version"] == 1)
    entries, objects = parents_first(manifest["entries"]), manifest["objects"]
    require(set(objects) == {entry["path"] for entry in entries if entry["kind"] == "file"})
    return entries, objects


def parents_first(entries):
    """Order entries by depth, refusing any that do not form one portable tree."""
    kinds = {entry["path"]: entry["kind"] for entry in entries}
    require(len(kinds) == len(entries) and kinds["."] == "dir")
    seen = set()
    for entry in entries:
        path, kind, mode = entry["path"], entry["kind"], entry["mode"]
        require(kind in ("file", "dir", "excluded"))
        require(set(entry) == {"path", "kind", "mode"} | ({"size", "sha256"} if kind == "file" else set()))
        require(type(mode) is int and 0 <= mode <= 0o1777)
        if path == ".":
            continue
        parts = path.split("/")
        require(not {"", ".", ".."} & set(parts))
        require(len(parts[-1].encode()) <= NAME_LIMIT and len(path.encode()) < PATH_LIMIT)
        require(not any(unicodedata.category(char) == "Cc" for char in path))
        parent = "/".join(parts[:-1]) or "."
        require(kinds[parent] == "dir")
        folded = unicodedata.normalize("NFD", unicodedata.normalize("NFD", parts[-1]).casefold())
        require((parent, folded) not in seen)
        seen.add((parent, folded))
    return sorted(entries, key=lambda entry: (entry["path"] != ".", entry["path"].count("/")))


def walk(fd, info, path=""):
    """Yield each entry of an open source folder, with a descriptor for each file."""
    yield {"path": path or ".", "kind": "dir", "mode": permissions(info)}, None
    for raw in os.listdir(fd):
        name = os.fsencode(raw).decode("utf-8")
        below = f"{path}/{name}" if path else name
        if name in EXCLUDED:
            mode = permissions(os.stat(raw, dir_fd=fd, follow_symlinks=False))
            yield {"path": below, "kind": "excluded", "mode": mode}, None
            continue
        with steady(raw, fd) as (child, found):
            if stat.S_ISDIR(found.st_mode):
                yield from walk(child, found, below)
            else:
                yield {"path": below, "kind": "file", "mode": permissions(found)}, child


def permissions(info):
    """Return the mode of a source entry, refusing links, special files and set-id bits."""
    require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    require(not info.st_mode & (stat.S_ISUID | stat.S_ISGID))
    return stat.S_IMODE(info.st_mode)


@contextmanager
def handle(name, parent=None):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def steady(name, parent=None):
    """Open a file or folder, refusing one that is special or changes while open."""
    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    require(stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode))
    with handle(name, parent) as fd:
        require(stamp(os.fstat(fd)) == stamp(info))
        yield fd, info
        require(stamp(os.fstat(fd)) == stamp(info))


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def create(name, parent):
    return open(name, "xb", opener=lambda path, flags: os.open(path, flags, 0o600, dir_fd=parent))


def chunks(fd):
    while chunk := os.read(fd, CHUNK):
        yield chunk


def pump(data, sink=None):
    """Measure data while copying it to the sink, if there is one."""
    size, digest = 0, hashlib.sha256()
    for chunk in data:
        size += len(chunk)
        digest.update(chunk)
        if sink is not None:
            sink.write(chunk)
    return {"size": size, "sha256": digest.hexdigest()}


@contextmanager
def age(option, identity, stdin, stdout):
    """Run age beside its key, so that no project path appears among its arguments."""
    with subprocess.Popen(["age", option, "-i", identity.name], cwd=identity.parent,
                          stdin=stdin, stdout=stdout, stderr=subprocess.DEVNULL) as process:
        yield process
    require(process.returncode == 0)


def encrypt(identity, data, name, parent):
    """Encrypt data into a new object, returning its measures and the object digest."""
    with create(name, parent) as sink:
        with age("-e", identity, subprocess.PIPE, sink) as process:
            plain = pump(data, process.stdin)
        os.fsync(sink.fileno())
    with steady(name, parent) as (fd, _):
        return plain, pump(chunks(fd))["sha256"]


def decrypt(identity, name, parent, digest, sink=None):
    """Decrypt an object that has the given digest, returning measures of its content."""
    with steady(name, parent) as (fd, _):
        require(pump(chunks(fd))["sha256"] == digest)
        os.lseek(fd, 0, os.SEEK_SET)
        with age("-d", identity, fd, subprocess.PIPE) as process:
            return pump(chunks(process.stdout.fileno()), sink)

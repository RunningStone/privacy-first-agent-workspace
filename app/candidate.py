"""Register a reviewed daily work package beside two projects, and verify it later."""

import json
import os
import re
import secrets
import signal
import stat
from pathlib import PurePosixPath

import store
from ingest import require
from jobs import interrupted
from migrate import drafted, encode, load, load_active, locate_apart, locked, parse, place, sha, sync, write

FOLDER = "daily-candidates"
LABEL = r"[a-z0-9][a-z0-9-]{0,63}"
FILE_LIMIT = 4 << 20
WORK_LIMIT = 16 << 20
CONTROL_LIMIT = 4 << 20
# Permission bits that nobody else may have on each side.
OPEN, CLOSED = 0o022, 0o077

SUFFIXES = {"py", "md", "txt", "csv", "jsonl"}
RESERVED = {"identity", "control", "private", "rules.json", "map.json", "state.json",
            "approval.json", "receipt.json"}
MARKERS = {"map", "identity", "control_version", "approval_sha256"}
SECRET = re.compile(r"[0-9a-f]{64}|AGE-SECRET-KEY-|-----BEGIN [A-Z0-9 ]*PRIVATE KEY", re.IGNORECASE)


def check_folder(folder, barred):
    info = folder.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & barred)


def check_roots(public, private):
    """Refuse a target that is sealed, nested in a version, or part of an unfinished migration."""
    for root, barred in ((public, OPEN), (private, CLOSED)):
        check_folder(root, OPEN)
        require(FOLDER not in [part.casefold() for part in root.parts])
        require(not any(os.path.lexists(root / name)
                        for name in (store.META, "tree.tar.age", "freeze.json")))
        found = [name for name in os.listdir(root) if name.casefold() == FOLDER]
        require(found in ([], [FOLDER]))
        if found:
            check_folder(root / FOLDER, barred)
    require(not os.path.lexists(public / "state.json") and not os.path.lexists(private / "paw.json"))
    if os.path.lexists(public / "paw.json") or os.path.lexists(private / "state.json"):
        check_folder(public / "baseline", OPEN)
        load_active(public, private)


def load_small(path):
    info = path.lstat()
    store.permissions(info)  # Refuses links, special files and set-id bits.
    require(info.st_size <= FILE_LIMIT)
    return load(path)


def parse_record(data):
    record = parse(data)
    require(type(record["format"]) is int and record["format"] == 1)
    return record


def parents(files):
    """Return every folder that the files need, with "." for the top."""
    return {str(parent) for path in files for parent in PurePosixPath(path).parents}


def read_tree(folder, approved, limit, barred):
    """Return the text of each file in a folder that holds exactly the approved files."""
    sizes = [item["size"] for item in approved.values()]
    require(all(type(size) is int and 0 <= size <= FILE_LIMIT for size in sizes))
    require(sizes and sum(sizes) <= limit)
    entries, files = [], {}
    with store.steady(folder) as (root, info):
        for entry, fd in store.walk(root, info):
            path = entry["path"]
            require(store.EXCLUDED.isdisjoint(path.casefold().split("/")) and "\\" not in path)
            require(os.stat(path.encode(), dir_fd=root, follow_symlinks=False).st_uid == os.geteuid())
            require(not entry["mode"] & barred)
            if fd is not None:
                require(os.fstat(fd).st_size == approved[path]["size"])
                data = b"".join(store.chunks(fd))
                found = {"size": len(data), "sha256": sha(data)}
                require(found == approved[path] and b"\0" not in data)
                files[path] = data.decode("utf-8")
                entry = {**entry, **found}
            entries.append(entry)
    store.parents_first(entries)
    require(files.keys() == approved.keys())
    require({entry["path"] for entry in entries if entry["kind"] == "dir"} == parents(files))
    return files


def marked(text):
    """Tell whether a text is a JSON object with a key that belongs to private control files."""
    try:
        value = json.loads(text.removeprefix("\ufeff"))
    except ValueError:
        return False
    return isinstance(value, dict) and not MARKERS.isdisjoint(value)


def screen(path, text):
    """Refuse a work file whose name or content is known control material."""
    parts = path.casefold().split("/")
    require(not any(part.startswith((".", "identity.")) or part in RESERVED for part in parts))
    name = path.rpartition("/")[2]
    require("." not in name or name.rpartition(".")[2] in SUFFIXES)
    require(not SECRET.search(text) and not marked(text))
    if name.endswith(".jsonl"):
        require(not any(marked(line) for line in text.split("\n")))


def examine(work, control, data, candidate):
    """Return the files of both trees after checking them against the approval."""
    approval = parse_record(data)
    require(set(approval) == {"format", "candidate", "control_version", "work", "control"})
    require(approval["candidate"] == candidate and re.fullmatch(LABEL, approval["control_version"]))
    files = read_tree(work, approval["work"], WORK_LIMIT, OPEN)
    notes = read_tree(control, approval["control"], CONTROL_LIMIT, CLOSED)
    for path, text in files.items():
        screen(path, text)
    require(set(files.values()).isdisjoint(notes.values()))
    return files, notes


def check_version(public, private, candidate, *receipt):
    """Check both folders of one version and return its approval."""
    for folder, barred in ((public, OPEN), (private, CLOSED)):
        check_folder(folder.parent, barred)
        check_folder(folder, barred)
    require(os.listdir(public) == ["work"])
    require(set(os.listdir(private)) == {"control", "approval.json", *receipt})
    data = load_small(private / "approval.json")
    examine(public / "work", private / "control", data, candidate)
    return data


def save(folder, files):
    """Write a new closed tree. Paths are relative to it, because full ones can be too long."""
    folder.mkdir(mode=0o700)
    folders = sorted(parents(files) - {"."})
    with store.handle(folder) as root:
        for path in folders:
            os.mkdir(path.encode(), 0o700, dir_fd=root)
        for path, text in files.items():
            with store.create(path.encode(), root) as sink:
                sink.write(text.encode())
                sink.flush()
                os.fsync(sink.fileno())
        for path in folders:
            with store.handle(path.encode(), root) as fd:
                os.fsync(fd)
        os.fsync(root)


def commit(folder, receipt):
    """Move a complete receipt into a version, which counts as registered from then on.

    After a failure the draft stays, because its path may hold a file of another run.
    """
    draft = folder.parent / f".paw-{secrets.token_hex(16)}"
    write(draft, encode(receipt))
    place(draft, folder / "receipt.json")
    sync(folder.parent)


def register_candidate(public, private, candidate, work, control, approval):
    signal.signal(signal.SIGTERM, interrupted)
    require(re.fullmatch(LABEL, candidate))
    public, private, work, control, approval = locate_apart(public, private, work, control, approval)
    with locked(public, private):
        check_roots(public, private)
        opened, closed = public / FOLDER / candidate, private / FOLDER / candidate
        require(not os.path.lexists(opened) and not os.path.lexists(closed))
        data = load_small(approval)
        files, notes = examine(work, control, data, candidate)

        def recheck(*version):
            require(check_version(*version, candidate) == data == load_small(approval))
            examine(work, control, data, candidate)

        for folder in (opened.parent, closed.parent):
            if not os.path.lexists(folder):
                folder.mkdir(mode=0o700)
                folder.chmod(0o700)  # Linux folders inherit a parent's setgid bit.
                sync(folder.parent)
        with drafted(opened) as stage:
            save(stage / "work", files)
            sync(stage)
            with drafted(closed) as record:  # The inner draft is published first.
                save(record / "control", notes)
                write(record / "approval.json", data)
                sync(record)
                recheck(stage, record)
        recheck(opened, closed)
        commit(closed, {"format": 1, "candidate": candidate, "approval_sha256": sha(data)})


def verify_candidate(public, private, candidate):
    require(re.fullmatch(LABEL, candidate))
    public, private = locate_apart(public, private)
    for root in (public, private):
        check_folder(root, OPEN)
    opened, closed = public / FOLDER / candidate, private / FOLDER / candidate
    data = check_version(opened, closed, candidate, "receipt.json")
    receipt = parse_record(load_small(closed / "receipt.json"))
    require(receipt == {"format": 1, "candidate": candidate, "approval_sha256": sha(data)})

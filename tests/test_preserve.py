"""Black-box tests for cold/preserve.py on Linux.

Run as an ordinary user with GNU tar 1.35, age and age-keygen 1.4.0 on PATH, and TMPDIR on ext4
with 1 GB free. Trees are synthetic. Archives are decrypted with the stock age CLI and streamed,
never extracted.
"""

import contextlib
import hashlib
import os
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "cold" / "preserve.py"
TIMEOUT = 120
SECOND = 1_000_000_000
MIB = 1 << 20
BULK_FILES = 64
NAME_MARK = b"hidden-name"
DATA_MARK = b"synthetic-plaintext-marker"
OK = (0, b"OK\n", b"")
DENIED = (1, b"", b"DENIED\n")


def setUpModule():
    if not sys.platform.startswith("linux"):
        raise unittest.SkipTest("cold preservation supports Linux only")
    if os.geteuid() == 0:
        raise RuntimeError("run these tests as an ordinary user")


def remove(root):
    for folder, names, _ in os.walk(root):
        for name in names:
            path = os.path.join(folder, name)
            if not os.path.islink(path):
                os.chmod(path, 0o700)
    shutil.rmtree(root)


def raw(text):
    return text.encode("utf-8", "surrogateescape")


def inventory(root):
    """Describe a live tree by relative byte path, without following links."""
    found = {}

    def visit(path, name):
        info = os.lstat(path)
        payload = None
        if stat.S_ISLNK(info.st_mode):
            kind, payload = "link", os.readlink(path)
        elif stat.S_ISDIR(info.st_mode):
            kind = "dir"
        elif stat.S_ISREG(info.st_mode):
            kind = "file"
            with open(path, "rb") as stream:
                payload = hashlib.sha256(stream.read()).hexdigest()
        else:
            kind = "special"
        attributes = {key: os.getxattr(path, key, follow_symlinks=False)
                      for key in os.listxattr(path, follow_symlinks=False) if key.startswith("user.")}
        found[name] = {"kind": kind, "mode": oct(stat.S_IMODE(info.st_mode)), "uid": info.st_uid,
                       "gid": info.st_gid, "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns,
                       "payload": payload, "xattrs": attributes}
        if kind == "dir":
            for child in os.listdir(path):
                visit(os.path.join(path, child), child if name == b"." else name + b"/" + child)

    visit(os.fsencode(root), b".")
    return found


def nanoseconds(member, field):
    value = member.pax_headers.get(field)
    if value is None and field == "mtime":
        value = member.mtime
    return None if value is None else int(Decimal(value) * SECOND)


def decrypt(public, private):
    return subprocess.Popen(
        ["age", "-d", "-i", private / "identity", public / "tree.tar.age"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)


def read_archive(public, private):
    """Return the archived inventory and the raw tar members, both by relative byte path."""
    found, members = {}, {}
    process = decrypt(public, private)
    with process, tarfile.open(fileobj=process.stdout, mode="r|", encoding="utf-8",
                               errors="surrogateescape") as archive:
        for member in archive:
            name = raw(member.name)
            name = name[2:] if name.startswith(b"./") else name
            if name in found:
                raise AssertionError(f"archived twice: {name!r}")
            payload = None
            if member.issym():
                kind, payload = "link", raw(member.linkname)
            elif member.isdir():
                kind = "dir"
            elif member.isreg():
                kind = "file"
                payload = hashlib.sha256(archive.extractfile(member).read()).hexdigest()
            else:
                kind = f"type {member.type!r}"
            prefix = "SCHILY.xattr."
            attributes = {key[len(prefix):]: raw(value) for key, value in member.pax_headers.items()
                          if key.startswith(prefix + "user.")}
            found[name] = {"kind": kind, "mode": oct(member.mode), "uid": member.uid, "gid": member.gid,
                           "mtime_ns": nanoseconds(member, "mtime"),
                           "ctime_ns": nanoseconds(member, "ctime"),
                           "payload": payload, "xattrs": attributes}
            members[name] = member
        while tail := archive.fileobj.read(65536):
            if any(tail):
                raise AssertionError("data after the end of the archive")
    if process.returncode:
        raise AssertionError(f"age could not decrypt the archive: exit {process.returncode}")
    return found, members


def file_bytes(root):
    return {name: item["payload"] for name, item in inventory(root).items() if item["kind"] == "file"}


class PreserveCase(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="paw-cold-"))
        self.addCleanup(remove, self.root)
        for name in ("source", "private", "public", "scratch", "outside"):
            (self.root / name).mkdir()
        self.source = self.root / "source"
        self.outside = self.root / "outside"
        self.environment = {"PATH": os.environ["PATH"], "HOME": str(self.root / "scratch"),
                            "TMPDIR": str(self.root / "scratch")}
        self.unit("K1")

    def unit(self, name):
        self.private = self.root / "private" / name
        self.public = self.root / "public" / name

    def path(self, name):
        return os.path.join(os.fsencode(self.source), os.fsencode(name))

    def write(self, name, data=b"synthetic\n", mode=0o644, mtime_ns=None):
        path = self.path(name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as stream:
            stream.write(data)
        os.chmod(path, mode)
        if mtime_ns is not None:
            os.utime(path, ns=(mtime_ns, mtime_ns))
        return path

    def link(self, name, target):
        path = self.path(name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        os.symlink(os.fsencode(target), path)
        return path

    def write_bulk(self):
        block = b"".join(DATA_MARK + os.urandom(4096 - len(DATA_MARK)) for _ in range(MIB // 4096))
        for number in range(BULK_FILES):
            self.write(NAME_MARK + b"-%03d" % number, block)

    def start(self, *arguments, cwd=None, before=None):
        process = subprocess.Popen(
            [sys.executable, "-IS", TOOL, *arguments], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=self.environment, cwd=cwd, preexec_fn=before,
            start_new_session=True)
        self.addCleanup(self.stop, process)
        return process

    def signal_group(self, process, number):
        """Signal the command's own process group, only while its unreaped leader reserves the group ID."""
        if process.poll() is None:
            os.killpg(process.pid, number)

    def stop(self, process):
        self.signal_group(process, signal.SIGKILL)
        if not process.stdout.closed:
            process.communicate(timeout=TIMEOUT)

    def finish(self, process):
        try:
            out, err = process.communicate(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            self.stop(process)
            self.fail(f"the command did not finish in {TIMEOUT} seconds")
        return process.returncode, out, err

    def begin(self, action, source=None, public=None, private=None, **options):
        roots = {
            "freeze": {"source": source or self.source},
            "compare": {"source": source or self.source},
            "seal": {"source": source or self.source, "public": public or self.public},
            "verify": {"public": public or self.public},
        }[action] | {"private": private or self.private}
        return self.start(action, *(part for flag, value in roots.items() for part in (f"--{flag}", value)),
                          **options)

    def accept(self, action, **options):
        self.assertEqual(self.finish(self.begin(action, **options)), OK, f"{action} was not accepted")

    def refuse(self, action, **options):
        self.assertEqual(self.finish(self.begin(action, **options)), DENIED, f"{action} was not refused")

    def seal_unit(self):
        self.accept("freeze")
        self.accept("seal")
        self.accept("verify")

    def assert_archived(self, expected):
        found, members = read_archive(self.public, self.private)
        self.assertEqual(found, expected)
        return members

    def assert_unpublished(self):
        self.assertFalse(os.path.lexists(self.public), "a refused seal left a public directory")

    def wait_until(self, process, condition):
        """Act on a running command at a known point, and fail when it ends before that point."""
        deadline = time.monotonic() + TIMEOUT
        while not condition():
            ended = process.poll() is not None or time.monotonic() > deadline
            if ended and not condition():
                self.fail("the command ended before the test could act")
            time.sleep(0.0002)

    def written(self):
        total = 0
        for name in ("private", "public", "scratch"):
            for folder, _, files in os.walk(self.root / name):
                for file in files:
                    with contextlib.suppress(FileNotFoundError):
                        total += os.lstat(os.path.join(folder, file)).st_size
        return total

    def seal_until(self, amount, **options):
        """Start a seal and return it, still running, once it has written this many bytes."""
        already = self.written()
        process = self.begin("seal", **options)
        self.wait_until(process, lambda: self.written() - already >= amount)
        return process

    def assert_no_plaintext(self):
        for name in ("private", "public", "scratch"):
            for folder, folders, files in os.walk(os.fsencode(self.root / name)):
                for entry in folders + files:
                    self.assertNotIn(NAME_MARK, entry)
                for file in files:
                    with open(os.path.join(folder, file), "rb") as stream:
                        data = stream.read()
                    self.assertFalse(NAME_MARK in data or DATA_MARK in data,
                                     f"plaintext was written under {name}")


class RoundTrip(PreserveCase):
    def test_archive_holds_every_entry_of_the_source(self):
        (self.outside / "followed").write_bytes(b"must not be archived\n")
        long_name = b"deep/" + b"/".join([b"segment-" + b"x" * 60] * 5) + b"/" + b"n" * 255
        files = {
            b"plain file.txt": b"plain\n", b"empty": b"", b" lead and trail ": b"spaces\n",
            b".hidden": b"dot\n", b".git/HEAD": b"ref: refs/heads/main\n",
            b".git/objects/ab/cdef": bytes(range(256)) * 40, b".gitignore": b"*\n",
            b"__pycache__/unit.cpython-312.pyc": b"\0cache",
            b".cache/CACHEDIR.TAG": b"Signature: 8a477f597d28d172789f06886806bc55\n",
            b".cache/entry": b"cached\n", b"backup~": b"backup\n", b"core.o": b"\x7fELF inert\n",
            b"README": b"upper\n", b"readme": b"lower\n",
            "caf\u00e9".encode(): b"composed\n", "cafe\u0301".encode(): b"decomposed\n",
            "\u6587\u4ef6 \U0001f4e6".encode(): b"wide\n", b"byte-\xff\xfe": b"not UTF-8\n",
            b"new\nline": b"newline\n", b"back\\slash": b"backslash\n", b"*[glob]?": b"glob\n",
            b"--exclude=README": b"option\n", b"-T": b"option\n", b"@list": b"at\n",
            b"holes": b"", long_name: b"long\n",
        }
        for name, data in files.items():
            self.write(name, data)
        os.truncate(self.path("holes"), MIB)
        with open(self.path("holes"), "ab") as stream:
            stream.write(b"end")
        links = {
            b"to-file": b"plain file.txt", b"to-directory": os.fsencode(self.outside),
            b"dangling": b"no/such/target", b"external": b"/etc/hostname", b"loop": b"loop",
            b"long-link": b"t/" * 150 + b"end", b"byte-link": b"to-\xff",
        }
        for name, target in links.items():
            self.link(name, target)
        os.utime(self.path("dangling"), ns=(SECOND, 1_500_000_000_000_000_007), follow_symlinks=False)
        os.mkdir(self.path("hollow"))
        for group in os.getgroups():
            with contextlib.suppress(OSError):
                os.chown(self.path("empty"), -1, group)
        for name, mode in {"plain file.txt": 0o4640, "empty": 0o2640, "readme": 0o6600, "README": 0o400,
                           "core.o": 0o755, "hollow": 0o3770, ".git/objects/ab": 0o500}.items():
            os.chmod(self.path(name), mode)
            self.assertEqual(stat.S_IMODE(os.lstat(self.path(name)).st_mode), mode)
        expected = {b".", b"hollow", *files, *links}
        for name in files:
            while name := os.path.dirname(name):
                expected.add(name)
        before = inventory(self.source)
        self.assertEqual(set(before), expected)

        self.accept("freeze")
        self.assertEqual(os.listdir(self.root / "public"), [])
        self.accept("compare")
        self.accept("seal")
        self.accept("verify")

        self.assertEqual(os.listdir(self.public), ["tree.tar.age"])
        self.assertEqual(os.listdir(self.root / "public"), ["K1"])
        self.assert_archived(before)
        self.assertEqual(inventory(self.source), before)

    def test_timestamps_keep_nanoseconds(self):
        moments = [0, 1, 999_999_999, 1_600_000_000 * SECOND, 1_600_000_000 * SECOND + 1,
                   1_600_000_000 * SECOND + 999_999_999, 2_500_000_000 * SECOND + 123_456_789,
                   -5 * SECOND, -5 * SECOND + 250_000_001]
        for number, moment in enumerate(moments):
            path = self.write(f"file-{number}", mtime_ns=moment)
            if os.lstat(path).st_mtime_ns != moment:
                self.skipTest("this filesystem does not store nanosecond times")
        os.utime(self.source, ns=(SECOND, 1_400_000_000_000_000_009))
        before = inventory(self.source)
        self.seal_unit()
        self.assert_archived(before)

    def test_empty_source(self):
        before = inventory(self.source)
        self.seal_unit()
        self.assertEqual(set(before), {b"."})
        self.assert_archived(before)

    def test_extended_attributes(self):
        path = self.write("tagged")
        try:
            os.setxattr(path, "user.paw", b"binary \0\n=\xff value")
            os.setxattr(self.source, "user.root", b"on the root")
        except OSError as error:
            self.skipTest(f"no user attributes here: {error.strerror}")
        before = inventory(self.source)
        self.assertEqual(before[b"tagged"]["xattrs"], {"user.paw": b"binary \0\n=\xff value"})
        self.seal_unit()
        self.assert_archived(before)

    def test_access_control_lists(self):
        path = self.write("shared", mode=0o640)
        entries = [(0x01, 6, 0xFFFFFFFF), (0x02, 4, 54321), (0x04, 4, 0xFFFFFFFF),
                   (0x10, 4, 0xFFFFFFFF), (0x20, 0, 0xFFFFFFFF)]
        try:
            os.setxattr(path, "system.posix_acl_access",
                        struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *item) for item in entries))
        except OSError as error:
            self.skipTest(f"no POSIX ACL here: {error.strerror}")
        before = inventory(self.source)
        self.seal_unit()
        members = self.assert_archived(before)
        self.assertIn("user:54321:r--", members[b"shared"].pax_headers.get("SCHILY.acl.access", ""))

    def test_archive_is_a_posix_tar_with_numeric_owners(self):
        self.write("folder/file name")
        self.link("link", "folder")
        before = inventory(self.source)
        self.seal_unit()
        for name, member in self.assert_archived(before).items():
            self.assertEqual((name, member.uname, member.gname), (name, "", ""))
        process = decrypt(self.public, self.private)
        with process:
            data = process.stdout.read()
        self.assertEqual(data[257:265], b"ustar\x0000")
        listing = subprocess.run(["tar", "-tf", "-"], input=data, capture_output=True, timeout=TIMEOUT)
        self.assertEqual((listing.returncode, listing.stderr), (0, b""))
        self.assertEqual(len(listing.stdout.splitlines()), len(before))

    def test_ambient_settings_do_not_change_the_archive(self):
        self.write("keep-this")
        self.write("caf\u00e9")
        self.write(b"byte-\xff")
        before = inventory(self.source)
        self.environment |= {"TAR_OPTIONS": "--exclude=keep*", "TAPE": str(self.root / "scratch" / "tape"),
                             "POSIXLY_CORRECT": "1", "LC_ALL": "C.UTF-8", "TZ": "Asia/Tokyo"}
        self.seal_unit()
        self.assert_archived(before)

    def test_verify_needs_neither_the_source_nor_the_original_location(self):
        self.write("file")
        before = inventory(self.source)
        self.seal_unit()
        self.source.rename(self.root / "gone")
        (self.root / "moved").mkdir()
        self.public = self.public.rename(self.root / "moved" / "open")
        self.private = self.private.rename(self.root / "moved" / "closed")
        sides = inventory(self.public), inventory(self.private)
        self.accept("verify")
        self.assertEqual((inventory(self.public), inventory(self.private)), sides)
        self.assert_archived(before)


class PrivateControl(PreserveCase):
    def assert_closed(self):
        for name, item in inventory(self.private).items():
            self.assertEqual((name, item["mode"]), (name, "0o700" if item["kind"] == "dir" else "0o600"))

    def test_control_is_closed_small_and_nameless_for_many_files(self):
        for number in range(5000):
            self.write(NAME_MARK + b"-%05d-" % number + b"n" * 80, b"")
        self.accept("freeze", before=lambda: os.umask(0))
        self.assert_closed()
        frozen = inventory(self.private)
        self.accept("compare")
        self.assertEqual(inventory(self.private), frozen)
        self.accept("seal", before=lambda: os.umask(0))
        self.assert_closed()
        self.assertLess(sum(path.stat().st_size for path in self.private.rglob("*") if path.is_file()), 65536)
        self.assert_no_plaintext()

    def test_only_seal_writes_bulk_data(self):
        import resource

        def small_files_only():
            resource.setrlimit(resource.RLIMIT_FSIZE, (MIB, MIB))

        self.write_bulk()
        self.accept("freeze", before=small_files_only)
        self.accept("compare", before=small_files_only)
        self.refuse("seal", before=small_files_only)
        self.assert_unpublished()
        self.unit("K2")
        self.accept("freeze")
        self.accept("seal")
        self.accept("verify", before=small_files_only)
        self.assert_no_plaintext()

    def test_command_lines_show_no_names_or_keys(self):
        self.write_bulk()
        for action in ("freeze", "compare", "seal", "verify"):
            with self.subTest(action):
                process = self.begin(action)
                seen = set()
                while process.poll() is None:
                    for entry in filter(str.isdigit, os.listdir("/proc")):
                        with contextlib.suppress(OSError):
                            if os.getsid(int(entry)) == process.pid:
                                seen.add(Path("/proc", entry, "cmdline").read_bytes())
                self.assertEqual(self.finish(process), OK)
                self.assertTrue(any(b"preserve.py" in line for line in seen))
                for line in seen:
                    self.assertNotIn(NAME_MARK, line)
                    self.assertNotIn(b"AGE-SECRET-KEY-", line)

    def test_nothing_in_the_source_is_executed(self):
        marker = self.outside / "ran"
        for name in ("tar", "age", "age-keygen", "python3", "git", ".git/hooks/post-index-change"):
            self.write(name, b"#!/bin/sh\ntouch '%s'\n" % os.fsencode(marker), mode=0o755)
        for name in ("hashlib", "json", "subprocess", "tarfile", "sitecustomize"):
            self.write(f"{name}.py", b"open(%r, 'w').close()\n" % str(marker).encode())
        self.write(".git/config", b"[core]\n\tfsmonitor = .git/hooks/post-index-change\n")
        self.write("--checkpoint=1")
        self.write("--checkpoint-action=exec=touch ran")
        before = inventory(self.source)
        for action in ("freeze", "compare", "seal", "verify"):
            self.accept(action, cwd=self.source)
        self.assertFalse(marker.exists())
        self.assertEqual(inventory(self.source), before)
        self.assert_archived(before)


class Refusals(PreserveCase):
    def children(self, parent):
        return {name: item for name, item in inventory(parent).items() if name != b"."}

    def fifo(self):
        os.mkfifo(self.path("entry"))

    def socket(self):
        bind = "import socket; socket.socket(socket.AF_UNIX).bind('entry')"
        subprocess.run([sys.executable, "-ISc", bind], cwd=self.source, check=True)

    def linked_inside(self):
        os.link(self.write("entry"), self.path("entry-2"))

    def linked_outside(self):
        os.link(self.write("entry"), self.outside / "other-name")

    def unreadable_file(self):
        self.write("entry", mode=0)

    def unlistable_folder(self):
        self.write("entry/file")
        os.chmod(self.path("entry"), 0o300)

    def unsearchable_folder(self):
        self.write("entry/file")
        os.chmod(self.path("entry"), 0o600)

    def test_unsupported_entries(self):
        for number, add in enumerate((self.fifo, self.socket, self.linked_inside, self.linked_outside,
                                      self.unreadable_file, self.unlistable_folder,
                                      self.unsearchable_folder)):
            with self.subTest(add.__name__):
                self.source = self.root / f"source-{number}"
                self.write("ordinary")
                self.unit(f"before-{number}")
                self.accept("freeze")
                add()
                self.refuse("compare")
                self.refuse("seal")
                self.assert_unpublished()
                self.unit(f"after-{number}")
                self.refuse("freeze")
                self.refuse("seal")
                self.assert_unpublished()

    def test_many_unreadable_files_do_not_stall(self):
        paths = [self.write(b"%05d-" % number + b"n" * 100) for number in range(5000)]
        self.accept("freeze")
        for path in paths:
            os.chmod(path, 0)
        self.refuse("compare")
        self.refuse("seal")
        self.assert_unpublished()
        self.unit("K2")
        self.refuse("freeze")

    def test_source_roots(self):
        self.write("folder/file")
        before = inventory(self.source)
        alias = self.root / "alias"
        alias.symlink_to(self.source)
        closed = self.root / "closed"
        closed.mkdir(mode=0)
        cases = {"link": alias, "link with slash": f"{alias}/", "missing": self.root / "missing",
                 "file": self.source / "folder" / "file", "unreadable": closed}
        for number, (label, source) in enumerate(cases.items()):
            with self.subTest(label):
                self.unit(f"K{number}")
                self.accept("freeze")
                self.refuse("compare", source=source)
                self.refuse("seal", source=source)
                self.assert_unpublished()
                self.refuse("freeze", source=source, private=self.root / "private" / f"new-{number}")
        self.unit("other")
        self.accept("freeze")
        self.refuse("compare", source=self.outside)
        self.refuse("seal", source=self.outside)
        self.assert_unpublished()
        self.assertEqual(inventory(self.source), before)

    def test_private_targets(self):
        self.write("folder/file")
        self.accept("freeze")
        self.accept("compare")
        before = inventory(self.source)
        alias = self.root / "alias"
        alias.symlink_to(self.source / "folder")
        parent = self.root / "private"
        (parent / "empty").mkdir()
        (parent / "file").write_bytes(b"kept\n")
        (parent / "dangling").symlink_to(self.outside / "target")
        existing = self.children(parent)
        cases = {"inside source": self.source / "V", "inside source by link": alias / "V",
                 "inside source by dots": f"{self.outside}/../source/folder/V", "source": self.source,
                 "empty folder": parent / "empty", "file": parent / "file",
                 "dangling link": parent / "dangling", "frozen already": self.private,
                 "missing parent": parent / "missing" / "V"}
        for label, private in cases.items():
            with self.subTest(label):
                self.refuse("freeze", private=private)
                self.assertEqual(inventory(self.source), before)
                self.assertEqual(self.children(parent), existing)
        self.assertEqual(os.listdir(self.outside), [])

    def test_public_targets(self):
        self.write("folder/file")
        before = inventory(self.source)
        alias = self.root / "alias"
        alias.symlink_to(self.source / "folder")
        parent = self.root / "public"
        (parent / "empty").mkdir()
        (parent / "full").mkdir()
        (parent / "full" / "kept").write_bytes(b"kept\n")
        (parent / "file").write_bytes(b"kept\n")
        (parent / "dangling").symlink_to(self.outside / "target")
        existing = self.children(parent)
        cases = {"inside source": self.source / "P", "inside source by link": alias / "P",
                 "inside source by dots": f"{self.outside}/../source/folder/P", "source": self.source,
                 "empty folder": parent / "empty", "full folder": parent / "full", "file": parent / "file",
                 "dangling link": parent / "dangling", "missing parent": parent / "missing" / "P"}
        for number, (label, public) in enumerate(cases.items()):
            with self.subTest(label):
                self.unit(f"K{number}")
                self.accept("freeze")
                self.refuse("seal", public=public)
                self.assertEqual(inventory(self.source), before)
                self.assertEqual(self.children(parent), existing)
        self.unit("inside")
        self.accept("freeze")
        for public in (self.private, self.private / "P"):
            self.refuse("seal", public=public)
        self.assertFalse((self.private / "P").exists())
        self.assertEqual(os.listdir(self.outside), [])

    def test_order_of_steps(self):
        self.write("file")
        for action in ("compare", "seal", "verify"):
            self.refuse(action)
        self.assertEqual(os.listdir(self.root / "private") + os.listdir(self.root / "public"), [])
        self.accept("freeze")
        self.refuse("verify")
        self.accept("seal")
        self.accept("verify")

    def test_links_to_a_sealed_pair(self):
        self.write("file")
        self.seal_unit()
        for name, target in {"open": self.public, "closed": self.private}.items():
            (self.root / name).symlink_to(target)
        self.refuse("verify", public=self.root / "open")
        self.refuse("verify", private=self.root / "closed")

    def test_command_line_errors(self):
        self.write("file")
        self.accept("freeze")
        source, private = ("--source", self.source), ("--private", self.private)
        for arguments in ((), ("unknown", *private), ("Compare", *source, *private), ("compare", *private),
                          ("compare", *source), ("compare", *source, *private, "extra"),
                          ("compare", *source, *private, "--force"), ("compare", *source, "--private"),
                          ("compare", *source, *private, "--public", self.public),
                          ("compare", "--source", "", *private), ("compare", *source, "--private", ""),
                          ("seal", *source, *private), ("verify", *private)):
            with self.subTest(arguments=arguments[:1] + arguments[-1:]):
                self.assertEqual(self.finish(self.start(*arguments)), DENIED)
        self.accept("compare")

    def test_unsupported_versions(self):
        self.write("file")
        self.seal_unit()
        sealed = self.public, self.private
        for number, (name, good, bad) in enumerate((("tar", "1.35", "1.34"), ("age", "1.4.0", "1.3.9"),
                                                    ("age-keygen", "1.4.0", "1.3.9"))):
            with self.subTest(name):
                real = shutil.which(name)
                banner = subprocess.run([real, "--version"], capture_output=True, text=True, check=True).stdout
                self.assertIn(good, banner)
                folder = self.root / f"tools-{number}"
                folder.mkdir()
                (folder / "banner").write_text(banner.replace(good, bad))
                (folder / name).write_text(
                    f'#!/bin/sh\necho used >> "{folder}/log"\n'
                    f'case "$*" in *-version*) exec cat "{folder}/banner";; esac\nexec "{real}" "$@"\n')
                (folder / name).chmod(0o755)
                ordinary = self.environment["PATH"]
                consulted = 0
                self.unit(f"frozen-{number}")
                self.accept("freeze")
                for action, public, private in (("compare", None, None), ("seal", None, None),
                                                ("freeze", None, self.root / "private" / f"new-{number}"),
                                                ("verify", *sealed)):
                    (folder / "log").unlink(missing_ok=True)
                    self.environment["PATH"] = f"{folder}:{ordinary}"
                    result = self.finish(self.begin(action, public=public, private=private))
                    self.environment["PATH"] = ordinary
                    self.assertIn(result, (OK, DENIED))
                    if (folder / "log").exists():
                        consulted += 1
                        self.assertEqual(result, DENIED, f"{action} accepted {name} {bad}")
                if not consulted:
                    self.skipTest(f"no action takes {name} from this PATH")


class Drift(PreserveCase):
    def rewrite(self):
        path = self.path("folder/file")
        times = os.lstat(path).st_mtime_ns
        with open(path, "r+b") as stream:
            stream.write(b"SYNTHETIC")
        os.utime(path, ns=(times, times))

    def append(self):
        with open(self.path("folder/file"), "ab") as stream:
            stream.write(b"more\n")

    def add_file(self):
        self.write("folder/new")

    def add_folder(self):
        os.mkdir(self.path("folder/new"))

    def delete(self):
        os.unlink(self.path("folder/file"))

    def rename(self):
        os.rename(self.path("folder/file"), self.path("folder/renamed"))

    def change_mode(self):
        os.chmod(self.path("folder/file"), 0o600)

    def change_time(self):
        os.utime(self.path("folder/file"), ns=(SECOND, SECOND))

    def change_link(self):
        os.unlink(self.path("link"))
        self.link("link", "elsewhere")

    def test_changes_after_the_freeze(self):
        for number, change in enumerate((self.rewrite, self.append, self.add_file, self.add_folder,
                                         self.delete, self.rename, self.change_mode, self.change_time,
                                         self.change_link)):
            with self.subTest(change.__name__):
                self.source = self.root / f"source-{number}"
                self.write("folder/file")
                self.link("link", "folder/file")
                self.unit(f"K{number}")
                self.accept("freeze")
                self.accept("compare")
                change()
                self.refuse("compare")
                self.refuse("seal")
                self.assert_unpublished()

    def test_changes_while_sealing(self):
        self.write_bulk()
        self.write("folder/file")
        for change in (self.rewrite, self.add_file):
            with self.subTest(change.__name__):
                self.unit(change.__name__)
                self.accept("freeze")
                process = self.seal_until(MIB)
                change()
                self.assertEqual(self.finish(process), DENIED)
                self.assert_unpublished()


class Tampering(PreserveCase):
    def setUp(self):
        super().setUp()
        self.write("file", os.urandom(300_000))
        self.sealed = {}
        for name in ("K1", "K2"):
            self.unit(name)
            self.accept("freeze")
        for name in ("K1", "K2"):
            self.unit(name)
            self.accept("seal")
            self.accept("verify")
            self.sealed[name] = self.public, self.private

    def copy(self, label):
        """Give each case its own writable copy, and prove the copy is good before changing it."""
        folder = self.root / f"copy of {label}"
        public, private = (shutil.copytree(side, folder / side.parent.name) for side in self.sealed["K1"])
        public.chmod(0o700)
        (public / "tree.tar.age").chmod(0o600)
        self.accept("verify", public=public, private=private)
        return public, private

    def test_changed_ciphertext(self):
        def flip(position):
            def change(data):
                data[position] ^= 1
                return data
            return change

        cases = {"first byte": flip(0), "header": flip(60), "middle": flip(150_000), "last byte": flip(-1),
                 "one byte short": lambda data: data[:-1], "half": lambda data: data[:len(data) // 2],
                 "one byte long": lambda data: data + b"\0", "empty": lambda data: b""}
        for label, change in cases.items():
            with self.subTest(label):
                public, private = self.copy(label)
                archive = public / "tree.tar.age"
                archive.write_bytes(change(bytearray(archive.read_bytes())))
                self.refuse("verify", public=public, private=private)
        public, private = self.copy("missing archive")
        (public / "tree.tar.age").unlink()
        self.refuse("verify", public=public, private=private)

    def test_valid_replacement_encrypted_to_the_same_key(self):
        public, private = self.copy("replacement")
        archive = public / "tree.tar.age"
        process = decrypt(public, private)
        with process:
            plain = process.stdout.read()
        recipient = subprocess.run(["age-keygen", "-y", private / "identity"], capture_output=True,
                                   text=True, check=True).stdout.strip()
        for label, data in {"same content": plain, "other content": plain.replace(b"file", b"fake")}.items():
            with self.subTest(label):
                archive.write_bytes(subprocess.run(["age", "-r", recipient], input=data,
                                                   capture_output=True, check=True).stdout)
                self.refuse("verify", public=public, private=private)

    def test_wrong_or_missing_key(self):
        other_public, other_private = self.sealed["K2"]
        self.refuse("verify", public=self.sealed["K1"][0], private=other_private)
        self.refuse("verify", public=other_public, private=self.sealed["K1"][1])
        public, private = self.copy("other key")
        shutil.copyfile(other_private / "identity", private / "identity")
        self.refuse("verify", public=public, private=private)
        shutil.copyfile(other_public / "tree.tar.age", public / "tree.tar.age")
        self.refuse("verify", public=public, private=private)
        public, private = self.copy("missing key")
        (private / "identity").unlink()
        self.refuse("verify", public=public, private=private)

    def test_completed_pair_is_never_replaced(self):
        public, private = self.sealed["K1"]
        published, control = inventory(public), file_bytes(private)
        new = self.root / "private" / "K3"
        self.refuse("freeze", private=private)
        self.refuse("seal", public=public, private=private)
        self.refuse("seal", public=self.root / "public" / "K3", private=private)
        self.assertFalse((self.root / "public" / "K3").exists())
        self.accept("freeze", private=new)
        self.refuse("seal", public=public, private=new)
        self.assertEqual(inventory(public), published)
        self.assertLessEqual(control.items(), file_bytes(private).items())
        self.accept("verify", public=public, private=private)


class Interruption(PreserveCase):
    def setUp(self):
        super().setUp()
        self.write_bulk()
        self.before = inventory(self.source)

    def test_killed_seal(self):
        size = BULK_FILES * MIB
        for label, amount in {"started": 65536, "half": size // 2, "whole archive": size,
                              "published": None}.items():
            with self.subTest(label):
                self.unit(f"killed-{label}")
                self.accept("freeze")
                if amount:
                    process = self.seal_until(amount)
                else:
                    process = self.begin("seal")
                    self.wait_until(process, self.public.exists)
                self.stop(process)
                if self.public.exists():
                    self.assertEqual(os.listdir(self.public), ["tree.tar.age"])
                    self.accept("verify")
                    self.assert_archived(self.before)
                else:
                    self.refuse("verify")
                self.assert_no_plaintext()
                debris = [file_bytes(self.root / side) for side in ("private", "public")]
                self.unit(f"fresh-{label}")
                self.seal_unit()
                for side, files in zip(("private", "public"), debris):
                    self.assertLessEqual(files.items(), file_bytes(self.root / side).items())
                self.assertEqual(inventory(self.source), self.before)

    def test_killed_freeze_is_never_published_unverified(self):
        process = self.begin("freeze")
        self.wait_until(process, self.private.exists)
        self.stop(process)
        left = file_bytes(self.private)
        self.refuse("freeze")
        self.assertEqual(file_bytes(self.private), left)
        result = self.finish(self.begin("seal"))
        self.assertIn(result, (OK, DENIED))
        if result == OK:
            self.accept("verify")
            self.assert_archived(self.before)
        else:
            self.assert_unpublished()
        self.unit("K2")
        self.seal_unit()

    def test_stopped_seal_says_nothing_private(self):
        for number in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(number.name):
                self.unit(number.name)
                self.accept("freeze")
                process = self.seal_until(MIB, before=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
                if number == signal.SIGINT:
                    self.signal_group(process, number)
                else:
                    process.send_signal(number)
                code, out, err = self.finish(process)
                self.assertNotEqual(code, 0)
                self.assertIn((out, err), ((b"", b""), DENIED[1:]))
                self.assert_unpublished()

    def test_public_folder_created_while_sealing_is_kept(self):
        self.accept("freeze")
        process = self.seal_until(MIB)
        self.public.mkdir()
        created = self.public.stat().st_ino
        self.assertEqual(self.finish(process), DENIED)
        self.assertEqual((self.public.stat().st_ino, os.listdir(self.public)), (created, []))

    def test_two_freezes_of_one_unit(self):
        results = [self.finish(process) for process in [self.begin("freeze"), self.begin("freeze")]]
        self.assertCountEqual(results, [OK, DENIED])
        self.accept("seal")
        self.accept("verify")

    def test_two_seals_of_one_unit(self):
        self.accept("freeze")
        targets = [self.root / "public" / name for name in ("left", "right")]
        running = [self.begin("seal", public=public) for public in targets]
        results = [self.finish(process) for process in running]
        self.assertCountEqual(results, [OK, DENIED])
        self.public = targets[results.index(OK)]
        self.assertFalse(targets[results.index(DENIED)].exists())
        self.accept("verify")
        self.assert_archived(self.before)

    def test_two_units_sealed_to_one_place(self):
        units = [self.root / "private" / name for name in ("left", "right")]
        for private in units:
            self.accept("freeze", private=private)
        running = [self.begin("seal", private=private) for private in units]
        results = [self.finish(process) for process in running]
        self.assertCountEqual(results, [OK, DENIED])
        self.accept("verify", private=units[results.index(OK)])
        self.refuse("verify", private=units[results.index(DENIED)])


if __name__ == "__main__":
    unittest.main()

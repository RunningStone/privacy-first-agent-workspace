"""Preserve a whole source tree as one encrypted GNU tar archive, and verify the pair later."""

import argparse
import fcntl
import hashlib
import json
import os
import resource
import secrets
import signal
import stat
import subprocess
import sys
import tarfile
from contextlib import contextmanager
from itertools import permutations
from pathlib import Path
from select import select

ARCHIVE = "tree.tar.age"
IDENTITY = "identity"
FROZEN = "freeze.json"
PINS = "seal.json"
CHUNK = 1 << 20
VERSIONS = {"tar": b"tar (GNU tar) 1.35", "age": b"1.4.0", "age-keygen": b"1.4.0"}
# The frozen digest covers every byte that tar writes, so other flags would refuse older freezes.
TAR = ("tar", "-c", "--format=posix", "--sort=name", "--numeric-owner", "--one-file-system",
       "--acls", "--xattrs", "--xattrs-include=*", "--atime-preserve=system",
       "--pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime", "-f", "-", ".")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError


def require(condition):
    if not condition:
        raise ValueError


def freeze(source, private):
    """Record what a source holds now, without storing any name."""
    require(private.parent.is_dir() and not os.path.lexists(private))
    record = observe(source)
    make_folder(private)
    with locked(private):
        write(private / FROZEN, record)
        sync(private)
        sync(private.parent)


def compare(source, private):
    """Check that a source is still exactly what was frozen."""
    with locked(private):
        require(read(private / FROZEN) == observe(source))


def seal(source, public, private):
    """Encrypt a frozen source, and publish the archive only after it decrypts to the frozen bytes."""
    with locked(private):
        require(os.listdir(private) == [FROZEN] and not os.path.lexists(public))
        frozen = read(private / FROZEN)
        require(survey(source)[1] == frozen["tree_sha256"])
        stage = public.parent / f".cold-{secrets.token_hex(16)}"
        make_folder(stage)
        with child("age-keygen", "-o", IDENTITY, cwd=private):
            pass
        for path in (private / IDENTITY, private, stage.parent):
            sync(path)
        encrypt(source, private, stage / ARCHIVE)
        sync(stage)
        pins = measure(stage, private)
        prove(stage, private, frozen)
        require(survey(source)[1] == frozen["tree_sha256"])
        write(private / PINS, pins)
        sync(private)
        require(not os.path.lexists(public))
        stage.rename(public)
        sync(public.parent)


def verify(public, private):
    """Check a pair without its source."""
    with locked(private):
        require(read(private / PINS) == measure(public, private))
        prove(public, private, read(private / FROZEN))


def observe(source):
    """Measure a source that holds still, and prove that tar archives every entry of it."""
    names, tree = survey(source)
    with archived(source) as stream:
        with tarfile.open(fileobj=stream, mode="r|", bufsize=CHUNK, encoding="utf-8",
                          errors="surrogateescape") as archive:
            found = [member.name.encode("utf-8", "surrogateescape") for member in archive]
        while stream.read():
            pass
    require(sorted(found) == sorted(names))
    require(survey(source)[1] == tree)
    return {"entries": len(names), "tree_sha256": tree, "archive_sha256": stream.sha256.hexdigest()}


def survey(source):
    """Return the archive name of every entry, and one digest of all names and metadata."""
    root, names, digest = os.fsencode(source), [], hashlib.sha256()
    device = os.lstat(root).st_dev
    pending = [b"."]
    while pending:
        name = pending.pop()
        path = os.path.join(root, name)
        info = os.lstat(path)
        require(info.st_dev == device)
        target = None
        if stat.S_ISDIR(info.st_mode):
            pending += [name + b"/" + below for below in sorted(listing(path))]
        else:
            require(info.st_nlink == 1)
            if stat.S_ISLNK(info.st_mode):
                target = os.readlink(path)
            else:
                require(stat.S_ISREG(info.st_mode))
        names.append(name)
        digest.update(repr((name, target, info.st_mode, info.st_uid, info.st_gid, info.st_size,
                            info.st_mtime_ns, info.st_ctime_ns, info.st_ino)).encode())
    return names, digest.hexdigest()


def listing(path):
    """List a folder without changing its access time."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NOATIME)
    try:
        return [os.fsencode(name) for name in os.listdir(fd)]
    finally:
        os.close(fd)


class TarStream:
    """The output of tar, hashed as it is read. Any message from tar refuses the whole stream."""

    def __init__(self, process):
        self.process, self.sha256 = process, hashlib.sha256()

    def read(self, size=CHUNK):
        output, messages = self.process.stdout, self.process.stderr
        # Waiting on both pipes keeps tar from blocking on a full one while this side reads the other.
        ready, _, _ = select([output, messages], [], [])
        require(messages not in ready or not messages.read(1))
        data = output.read(size)
        require(data or not messages.read(1))
        self.sha256.update(data)
        return data


@contextmanager
def archived(source):
    with child(*TAR, cwd=source, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as tar:
        yield TarStream(tar)


def encrypt(source, private, path):
    with open(path, "xb") as sink:
        with (archived(source) as stream,
              child("age", "-e", "-i", IDENTITY, cwd=private, stdin=subprocess.PIPE, stdout=sink) as age):
            while data := stream.read():
                age.stdin.write(data)
        os.fsync(sink.fileno())


def measure(folder, private):
    """Return the pins of a folder that holds one archive and nothing else."""
    require(os.listdir(folder) == [ARCHIVE])
    with opened_control(private / IDENTITY) as identity, opened(folder / ARCHIVE) as archive:
        return {"identity_sha256": hashlib.file_digest(identity, "sha256").hexdigest(),
                "ciphertext_sha256": hashlib.file_digest(archive, "sha256").hexdigest()}


def prove(folder, private, frozen):
    """Require the archive to decrypt, with authentication, to the frozen bytes."""
    with opened(folder / ARCHIVE) as archive:
        with child("age", "-d", "-i", IDENTITY, cwd=private, stdin=archive,
                   stdout=subprocess.PIPE) as age:
            digest = hashlib.file_digest(age.stdout, "sha256").hexdigest()
    require(digest == frozen["archive_sha256"])


@contextmanager
def child(*command, **options):
    """Run a tool that must succeed, and stop it if this side fails first."""
    options = {"stdin": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, **options}
    with subprocess.Popen(command, **options) as process:
        try:
            yield process
        except BaseException:
            process.kill()
            raise
    require(process.returncode == 0)


@contextmanager
def locked(private):
    fd = os.open(private, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        require(closed(os.fstat(fd)))
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def make_folder(path):
    path.mkdir(mode=0o700)
    path.chmod(0o700)  # Linux folders inherit a parent's setgid bit.


def closed(info):
    """Tell whether an item belongs to the operator and shuts out every other user."""
    return info.st_uid == os.geteuid() and not info.st_mode & 0o077


def opened(path):
    require(stat.S_ISREG(os.lstat(path).st_mode))
    return open(path, "rb")


def opened_control(path):
    """Open a file of PRIVATE, refusing one that is reachable by another user or another name."""
    info = os.lstat(path)
    require(closed(info) and info.st_nlink == 1)
    return opened(path)


def read(path):
    with opened_control(path) as stream:
        return json.load(stream)


def write(path, record):
    with open(path, "x", encoding="ascii") as stream:
        json.dump(record, stream, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def sync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def locate(text):
    """Return an absolute path that neither is a link nor passes through one."""
    path = os.path.abspath(text)
    require(text and os.path.realpath(text) == path)
    given = Path(text)
    # A link followed by ".." can resolve back to the same path.
    require(not any(part.is_symlink() for part in (given, *given.parents)))
    return Path(path)


def check_tools():
    """Require the supported versions, from folders that do not depend on where a tool runs."""
    require(sys.platform == "linux" and sys.version_info[:2] == (3, 12))
    require(all(map(os.path.isabs, os.environ["PATH"].split(os.pathsep))))
    for name, version in VERSIONS.items():
        with child(name, "--version", stdout=subprocess.PIPE) as tool:
            shown = tool.stdout.read()
        require(shown.split(b"\n")[0].removeprefix(b"v") == version)


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    cli = Parser(add_help=False, allow_abbrev=False)
    commands = cli.add_subparsers(required=True)
    for action, roots in ((freeze, ("source", "private")), (compare, ("source", "private")),
                          (seal, ("source", "public", "private")), (verify, ("public", "private"))):
        sub = commands.add_parser(action.__name__, add_help=False, allow_abbrev=False)
        for root in roots:
            sub.add_argument(f"--{root}", required=True)
        sub.set_defaults(action=action)
    given = vars(cli.parse_args())
    action = given.pop("action")
    places = {root: locate(text) for root, text in given.items()}
    require(not any(inner.is_relative_to(outer) for inner, outer in permutations(places.values(), 2)))
    search = os.environ["PATH"]
    os.environ.clear()  # Settings such as TAR_OPTIONS would change what the tools do.
    os.environ.update(PATH=search, LC_ALL="C")
    check_tools()
    action(**places)
    print("OK", flush=True)


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        print("DENIED", file=sys.stderr)
        sys.exit(1)

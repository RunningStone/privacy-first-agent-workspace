"""Black-box checks for project migration. Need age and age-keygen 1.4.0 on PATH."""

import errno
import functools
import json
import os
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from test_import import BASE, sha

EXCLUDED = {".git", ".hg", ".svn", ".venv", "__pycache__", ".pytest_cache", "node_modules"}
CODE = b"Orchid = 7\nprint(Orchid)\n"
NOTE = b"HiddenAuthor wrote this\n"
FILES = {"Orchid.py": CODE, "notes/HiddenAuthor.txt": NOTE}
POLICY = {"map": {"Orchid": "X001"}, "allow": ["py", "print", "7"],
          "publish": {"Orchid.py": sha(CODE)}}
KEY = b"AGE-SECRET-KEY-"
ORIGINALS = [b"HiddenAuthor", b"OriginSecret"]
SECRETS = [*ORIGINALS, KEY, b"Orchid", sha(CODE).encode(), sha(NOTE).encode()]

OK = (0, b"OK\n", b"")
DENIED = (1, b"", b"DENIED\n")
DONE = (0, b"OK sealed=2 masked=1 excluded=1\n", b"")
SEALED = (0, b"OK sealed=2 masked=0 excluded=1\n", b"")

# Runs the archive and stops, fails or pauses it just before its Nth change.
FAULTS = r"""
import errno, os, runpy, signal, sys, time

mode, at, log, go = sys.argv[1:5]
sys.argv = sys.argv[5:]
at = int(at)
log = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
WRITES = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC
EVENTS = {"os.chmod", "os.link", "os.mkdir", "os.posix_spawn", "os.remove", "os.rename",
          "os.rmdir", "os.symlink", "os.truncate", "subprocess.Popen"}
seen = 0


def hook(event, args):
    global seen
    if event == "open":
        if args[0] == os.devnull or not (args[2] or 0) & WRITES:
            return
    elif event not in EVENTS:
        return
    seen += 1
    os.write(log, f"{event} {args!r}\n".encode("utf-8", "backslashreplace"))
    if seen != at:
        return
    if mode == "kill":
        os.kill(os.getpid(), signal.SIGKILL)
    if mode == "raise":
        raise OSError(errno.ENOSPC, "injected")
    os.write(log, b"PAUSED\n")
    while not os.path.exists(go):
        time.sleep(0.01)


sys.addaudithook(hook)
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def setUpModule():
    global BOX, APP, PROBE, TOOLS, REAL
    REAL = {name: shutil.which(name) for name in ("age", "age-keygen")}
    if None in REAL.values():
        raise RuntimeError("Need age and age-keygen on PATH")
    tmp = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(tmp.cleanup)
    BOX = Path(tmp.name).resolve()
    APP = BOX / "paw.pyz"
    subprocess.run([sys.executable, "-IS", "-m", "zipapp", BASE / "app", "-o", APP,
                    "-p", "/usr/bin/env -S python3 -IS"], check=True)
    PROBE = BOX / "faults.py"
    PROBE.write_text(FAULTS)
    TOOLS = toolbox()


def toolbox(**scripts):
    """Make a PATH directory. None leaves a tool out, text runs before the real one."""
    folder = Path(tempfile.mkdtemp(dir=BOX))
    for name, real in REAL.items():
        script = scripts.get(name.replace("-", "_"), "")
        if script:
            put(folder / name, f'#!/bin/sh\n{script}\nexec {shlex.quote(real)} "$@"\n'.encode(), 0o755)
        elif script is not None:
            shutil.copy(real, folder / name)
    return folder


def failing(kind, at):
    """Shell text that fails the Nth encryption or decryption."""
    count = shlex.quote(str(Path(tempfile.mkdtemp(dir=BOX), "count")))
    return f"""mode=decrypt
for arg; do case "$arg" in
  --version) mode=version ;;
  -r*|-R*|-e|--encrypt|--recipient*) mode=encrypt ;;
esac; done
if [ $mode = {kind} ]; then
  n=0; [ -f {count} ] && read n < {count}; n=$((n+1)); echo $n > {count}
  [ $n -eq {at} ] && exit 1
fi"""


def put(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)


def snapshot(root, skip=(), exact=False):
    """Map each entry below root to its mode and content, and its times if exact."""
    found = {}
    for folder, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in skip]
        for name in dirs + [name for name in files if name not in skip]:
            path = Path(folder, name)
            info = path.lstat()
            body = sha(path.read_bytes()) if stat.S_ISREG(info.st_mode) else None
            found[path.relative_to(root).as_posix()] = (
                oct(info.st_mode), body,
                (info.st_ino, info.st_mtime_ns, info.st_ctime_ns) if exact else None)
    return found


def held(target):
    """Snapshot a target, which may be a folder, a file, a link or absent."""
    return {name: entry for name, entry in snapshot(target.parent).items()
            if name.split("/")[0] == target.name}


def leaks(root, words):
    return [name for folder, dirs, files in os.walk(root) for name in dirs + files
            if any(word in os.fsencode(name) for word in words)
            or name in files and any(word in Path(folder, name).read_bytes() for word in words)]


def objects(public):
    return sorted(p for p in (public / "baseline").iterdir() if p.name != "meta.age")


def flip(path):
    data = bytearray(path.read_bytes())
    data[-1] ^= 1
    path.write_bytes(data)


class Lab:
    """One synthetic project and its two targets, in one shared or three separate parents."""

    def __init__(self, shared=False, files=FILES):
        self.top = Path(tempfile.mkdtemp(dir=BOX))
        areas = ["общая area"] * 3 if shared else ["source area", "public зона", "private área"]
        self.areas = [self.top / name for name in areas]
        for area in self.areas:
            area.mkdir(exist_ok=True)
            area.chmod(0o777)
        self.source = self.areas[0] / "Orchid проект"
        self.public = self.areas[1] / "open 公开"
        self.private = self.areas[2] / "clé privée"
        self.home, self.tmp = self.top / "home", self.top / "tmp"
        self.home.mkdir()
        self.tmp.mkdir()
        self.log, self.go = self.top / "log", self.top / "go"
        for name, data in files.items():
            put(self.source / name, data, 0o644)
        (self.source / "empty").mkdir()
        put(self.source / ".git/config", b"OriginSecret")
        self.policy = self.top / "policy.json"
        self.approve(POLICY)

    def approve(self, policy, mode=0o600):
        put(self.policy, policy if isinstance(policy, bytes) else json.dumps(policy).encode(), mode)

    def start(self, *args, fault=None, tools=None, python=sys.executable, umask=0o022):
        probe = [PROBE, fault[0], str(fault[1]), self.log, self.go] if fault else []
        return subprocess.Popen(
            [python, "-IS", *probe, APP, *args], cwd=self.top, umask=umask,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={"PATH": str(tools or TOOLS), "HOME": str(self.home),
                 "TMPDIR": str(self.tmp), "LC_ALL": "C"})

    @staticmethod
    def finish(proc):
        try:
            out, err = proc.communicate(timeout=60)
        finally:
            proc.kill()
        return proc.returncode, out, err

    def run(self, *args, **options):
        return self.finish(self.start(*args, **options))

    def migration(self, *extra, **paths):
        paths = {"source": self.source, "public": self.public, "private": self.private,
                 "policy": self.policy, **paths}
        flags = [part for key, value in paths.items() if value for part in (f"--{key}", value)]
        return ["migrate", *flags, *extra]

    def migrate(self, *extra, fault=None, tools=None, python=sys.executable, umask=0o022, **paths):
        return self.run(*self.migration(*extra, **paths),
                        fault=fault, tools=tools, python=python, umask=umask)

    def pair(self):
        return ["--public", self.public, "--private", self.private]

    def verify(self, **options):
        return self.run("verify", *self.pair(), **options)

    def restore(self, out, **options):
        return self.run("restore", *self.pair(), "--output", out, **options)

    def extend(self, terms, mode=0o600, **options):
        path = self.top / "map.json"
        put(path, terms if isinstance(terms, bytes) else json.dumps(terms).encode(), mode)
        return self.run("extend-map", *self.pair(), "--map", path, **options)

    def fresh(self):
        return Path(tempfile.mkdtemp(dir=self.top)) / "восстановлено out"

    def steps(self):
        return len(self.log.read_text().splitlines())

    def pause(self, *args, at):
        proc = self.start(*args, fault=("pause", at))
        limit = time.monotonic() + 60
        while proc.poll() is None and time.monotonic() < limit:
            if self.log.exists() and "PAUSED\n" in self.log.read_text():
                break
            time.sleep(0.01)
        return proc

    def exposed(self):
        """Names of plaintext originals and loosely held keys outside the source."""
        found = leaks(self.tmp, SECRETS)
        if self.areas[1] != self.areas[0]:
            found += leaks(self.areas[1], SECRETS)
        for area in set(self.areas):
            for folder, dirs, files in os.walk(area):
                dirs[:] = [name for name in dirs if Path(folder, name) != self.source]
                for name in files:
                    path = Path(folder, name)
                    data = path.read_bytes()
                    if any(word in data for word in ORIGINALS) or (
                            KEY in data and path.stat().st_mode & 0o077):
                        found.append(name)
        return found

    def sides(self):
        return os.path.lexists(self.public), os.path.lexists(self.private)

    def copy(self):
        """Back both sides up to new places and return a lab that uses the copies."""
        twin = object.__new__(Lab)
        twin.__dict__.update(self.__dict__)
        folder = Path(tempfile.mkdtemp(dir=self.top))
        twin.public = shutil.copytree(self.public, folder / "a public copy")
        twin.private = shutil.copytree(self.private, folder / "other" / "a private copy")
        return twin


class Case(unittest.TestCase):
    def recovers(self, lab, expected=None):
        self.assertEqual(lab.verify(), OK)
        out = lab.fresh()
        self.assertEqual(lab.restore(out), OK)
        self.assertEqual(snapshot(out), expected or snapshot(lab.source, EXCLUDED))

    def each(self, items, check):
        """Check every item in parallel and report all failures together."""
        def guarded(item):
            try:
                check(item)
            except (AssertionError, OSError, subprocess.TimeoutExpired) as error:
                return f"{item}: {error}"
        with ThreadPoolExecutor(2) as pool:
            problems = [text for text in pool.map(guarded, items) if text]
        self.assertFalse(problems, "\n".join(problems[:5]))


class MigrateTest(Case):
    def test_seal_and_recover(self):
        big = os.urandom(5 << 20)
        files = {**FILES, "big.bin": big, "zero": b"", "-rf": b"dash", "deep/a b/Отчёт.txt": b"text",
                 "my.git/kept": b"kept", "run.sh": b"#!/bin/sh\n", "fixed/read only": b"locked"}
        lab = Lab(files=files)
        for name in ("deep/node_modules/bin", "deep/.venv", "__pycache__"):
            (lab.source / name).mkdir(parents=True)
            (lab.source / name / "link").symlink_to(lab.home)
        put(lab.source / "module/.git", b"OriginSecret")
        for name, mode in {"run.sh": 0o755, "zero": 0o640, "fixed/read only": 0o444,
                           "fixed": 0o555, "empty": 0o750}.items():
            (lab.source / name).chmod(mode)
        lab.source.chmod(0o750)
        before = snapshot(lab.source, exact=True)
        expected = snapshot(lab.source, EXCLUDED)
        done = (0, f"OK sealed={len(files)} masked=0 excluded=5\n".encode(), b"")

        self.assertEqual(lab.migrate(policy=None, umask=0, fault=("count", 0)), done)
        self.assertEqual(snapshot(lab.source, exact=True), before)
        self.assertNotIn(KEY.decode(), lab.log.read_text())
        self.assertEqual({p.name for p in lab.public.iterdir()}, {"work", "baseline", "paw.json"})
        self.assertEqual(list((lab.public / "work").iterdir()), [])
        plain = [sha(data).encode() for data in files.values()]
        self.assertEqual(leaks(lab.public, [*SECRETS, *plain, "Отчёт".encode()]), [])
        self.assertEqual(lab.exposed(), [])
        for path in (lab.public / "baseline").iterdir():
            self.assertTrue(path.read_bytes().startswith(b"age-encryption.org/v1\n"))
        self.assertEqual(stat.S_IMODE(lab.private.stat().st_mode), 0o700)
        for name in ("identity", "rules.json", "state.json"):
            self.assertEqual(stat.S_IMODE((lab.private / name).stat().st_mode), 0o600)
        self.assertEqual(json.loads((lab.private / "state.json").read_bytes())["phase"], "active")
        self.assertLess(sum(p.stat().st_size for p in lab.private.rglob("*")), 1 << 16)
        manifest = subprocess.run([REAL["age"], "-d", "-i", lab.private / "identity",
                                   lab.public / "baseline/meta.age"], capture_output=True, check=True)
        self.assertIn(b"Orchid.py", manifest.stdout)

        backup = lab.copy()
        for gone in (lab.source, lab.public, lab.private):
            gone.rename(gone.with_name("gone"))
        self.assertEqual(backup.verify(), OK)
        out = backup.fresh()
        self.assertEqual(backup.restore(out, umask=0o077), OK)
        self.assertEqual(snapshot(out), expected)
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o750)

    def test_tool_arguments(self):
        """Other local users can read arguments, so tools must not receive secrets there."""
        record = Path(tempfile.mkdtemp(dir=BOX), "arguments")
        script = f'{{ printf "%s " "$@"; echo; }} >> {shlex.quote(str(record))}'
        tools = toolbox(age=script, age_keygen=script)
        lab = Lab()
        out = lab.fresh()
        for run, expected in ((lambda: lab.migrate(tools=tools), DONE),
                              (lambda: lab.verify(tools=tools), OK),
                              (lambda: lab.restore(out, tools=tools), OK)):
            record.write_bytes(b"")
            self.assertEqual(run(), expected)
            calls = record.read_bytes()
            self.assertTrue([line for line in calls.splitlines() if line.strip() != b"--version"])
            self.assertEqual([word for word in SECRETS if word in calls], [])

    def test_editable_mask(self):
        lab = Lab()
        before = snapshot(lab.top)
        self.assertEqual(lab.migrate("--dry-run"), DONE)
        self.assertEqual(lab.migrate("--dry-run", policy=None), SEALED)
        self.assertEqual(snapshot(lab.top), before)
        self.assertEqual(lab.migrate(), DONE)
        self.assertEqual(leaks(lab.public, SECRETS), [])
        self.assertEqual(json.loads((lab.private / "rules.json").read_bytes()), POLICY)
        work = lab.public / "work"
        script = work / "X001.py"
        self.assertEqual([p.name for p in work.iterdir()], ["X001.py"])

        def output():
            return subprocess.check_output([sys.executable, "-IB", script])

        self.assertEqual(output(), b"7\n")
        script.write_text(script.read_text().replace("7", "8"))
        put(work / "new/idea.txt", b"daily edit")
        self.assertEqual(output(), b"8\n")
        self.recovers(lab)
        kept = snapshot(lab.public), snapshot(lab.private)
        self.assertEqual(lab.migrate(), DENIED)
        self.assertEqual(lab.migrate(policy=None), DENIED)
        self.assertEqual((snapshot(lab.public), snapshot(lab.private)), kept)
        shutil.rmtree(work / "new")
        script.unlink()
        self.recovers(lab)

    def test_opaque_names(self):
        first, second = Lab(), Lab()
        for lab in (first, second):
            self.assertEqual(lab.migrate(), DONE)
        self.assertFalse({p.name for p in objects(first.public)}
                         & {p.name for p in objects(second.public)})

    def test_relative_paths(self):
        lab = Lab(shared=True)
        paths = {name: os.path.relpath(getattr(lab, name), lab.top)
                 for name in ("source", "public", "private", "policy")}
        self.assertEqual(lab.migrate(**paths), DONE)
        self.recovers(lab)

    def test_masked_text(self):
        text = rb"\frac{OrchidBloom}{Orchid_2}"
        lab = Lab(files={"Orchid/OrchidBloom.tex": text, "notes.txt": NOTE})
        lab.approve({"map": {"Orchid": "X001", "OrchidBloom": "X002"}, "allow": ["tex", "frac", "2"],
                     "publish": {"Orchid/OrchidBloom.tex": sha(text)}})
        self.assertEqual(lab.migrate(), DONE)
        self.assertEqual((lab.public / "work/X001/X002.tex").read_bytes(), rb"\frac{X002}{X001_2}")

    def test_text_limit(self):
        for extra, result in ((1, DENIED), (0, DONE)):
            text = b"\n" * ((4 << 20) + extra)
            lab = Lab(files={"7.py": text, "notes.txt": NOTE})
            lab.approve({**POLICY, "publish": {"7.py": sha(text)}})
            self.assertEqual(lab.migrate(), result)
            self.assertEqual(lab.sides(), (not extra, not extra))

    def test_policy_rejected(self):
        texts = {"clash.txt": b"X001 7\n", "accent.txt": "é 7\n".encode(), "raw.txt": b"\xff 7\n",
                 "é.txt": b"7\n", "formula.tex": rb"\frac{7}{7}", "plain.txt": b"7\n"}
        lab = Lab(files={**FILES, **texts})
        for name in (".git/plain.txt", "../plain.txt"):
            put(lab.source / name, b"7\n")
        words = [*POLICY["allow"], "clash", "accent", "raw", "txt", "formula", "tex", "plain",
                 "git", "absent", "empty"]

        def publish(name, data, **changes):
            return {**POLICY, "allow": words, "publish": {**POLICY["publish"], name: sha(data)}, **changes}

        def aliases(**terms):
            return {**POLICY, "map": terms}

        good = json.dumps(POLICY).encode()
        cases = {
            "unknown field": {**POLICY, "extra": []},
            "missing field": {"map": POLICY["map"], "publish": POLICY["publish"]},
            "wrong type": {**POLICY, "map": []},
            "not an object": b"[]",
            "malformed": good[:-1],
            "not UTF-8": good.replace(b"print", b"print\xff"),
            "duplicate field": b'{"allow": [], ' + good[1:],
            "duplicate term": good.replace(b'{"Orchid"', b'{"Orchid": "X001", "Orchid"', 1),
            "short alias": aliases(Orchid="X01"),
            "other alias": aliases(Orchid="Y001"),
            "lower alias": aliases(Orchid="x001"),
            "shared alias": aliases(Orchid="X001", Rose="X001"),
            "alias allowed as word": {**POLICY, "allow": [*POLICY["allow"], "X001"]},
            "unapproved word": {**POLICY, "allow": ["py", "7"]},
            "unapproved name": {**POLICY, "allow": ["print", "7"]},
            "stale digest": {**POLICY, "publish": {"Orchid.py": sha(NOTE)}},
            "upper digest": {**POLICY, "publish": {"Orchid.py": sha(CODE).upper()}},
            "absent file": publish("absent.txt", b"7\n"),
            "folder": publish("empty", b""),
            "outside": publish("../plain.txt", b"7\n"),
            "dotted path": publish("./plain.txt", b"7\n"),
            "excluded file": publish(".git/plain.txt", b"7\n"),
            "existing alias": publish("clash.txt", texts["clash.txt"]),
            "accented text": publish("accent.txt", texts["accent.txt"]),
            "accented name": publish("é.txt", b"7\n"),
            "binary text": publish("raw.txt", texts["raw.txt"]),
            "command as term": publish("formula.tex", texts["formula.tex"],
                                       map={"Orchid": "X001", "frac": "X002"}),
        }
        for name, policy in cases.items():
            with self.subTest(name):
                lab.approve(policy)
                self.assertEqual(lab.migrate("--dry-run"), DENIED)
                self.assertEqual(lab.migrate(), DENIED)
                self.assertEqual(lab.sides(), (False, False))
        lab.approve(publish("plain.txt", b"7\n"))
        self.assertEqual(lab.migrate(), (0, b"OK sealed=8 masked=2 excluded=1\n", b""))

    def test_policy_file_rejected(self):
        lab = Lab()
        for mode in (0o644, 0o620):
            lab.approve(POLICY, mode)
            self.assertEqual(lab.migrate(), DENIED)
        lab.approve(POLICY)
        link = lab.top / "link.json"
        link.symlink_to(lab.policy)
        inside = lab.source / "policy.json"
        shutil.copy2(lab.policy, inside)
        for path in (link, inside, lab.home, lab.top / "absent.json"):
            self.assertEqual(lab.migrate(policy=path), DENIED)
        inside.unlink()
        self.assertEqual(lab.sides(), (False, False))
        self.assertEqual(lab.migrate(), DONE)


class GuardTest(Case):
    def test_source_entries(self):
        lab = Lab()
        bad = lab.source / "notes/bad"
        outside = lab.top / "outside"
        put(outside, b"outside")

        def special(mode, folder=False):
            def make():
                bad.mkdir() if folder else bad.touch()
                bad.chmod(mode)
            return bad, make

        def at(path, make):
            return path, lambda: make(path)

        cases = {
            "file link": at(bad, lambda p: p.symlink_to(outside)),
            "folder link": at(bad, lambda p: p.symlink_to(lab.home)),
            "broken link": at(bad, lambda p: p.symlink_to(lab.top / "absent")),
            "hard link": at(bad, lambda p: os.link(lab.source / "Orchid.py", p)),
            "outside hard link": at(bad, lambda p: os.link(outside, p)),
            "pipe": at(bad, os.mkfifo),
            "setuid": special(0o4755),
            "setgid folder": special(0o2755, folder=True),
            "line break": at(bad.with_name("a\nb"), Path.touch),
            "control character": at(bad.with_name("a\x7fb"), Path.touch),
            "excluded link": at(bad.with_name(".venv"), lambda p: p.symlink_to(lab.home)),
            "excluded pipe": at(bad.with_name("node_modules"), os.mkfifo),
        }
        for name, (path, make) in cases.items():
            with self.subTest(name):
                make()
                self.assertEqual(lab.migrate("--dry-run"), DENIED)
                self.assertEqual(lab.migrate(), DENIED)
                self.assertEqual(lab.sides(), (False, False))
                path.rmdir() if path.is_dir() and not path.is_symlink() else path.unlink()
        self.assertEqual(outside.read_bytes(), b"outside")
        self.assertEqual(lab.migrate(), DONE)

    def test_ambiguous_names(self):
        tried = 0
        for names in ((b"case", b"CASE"), ("é".encode(), "e\u0301".encode()),
                      ("straße".encode(), b"strasse"), (b"\xff",)):
            lab = Lab()
            folder = os.fsencode(lab.source / "empty")
            try:
                for name in names:
                    os.close(os.open(os.path.join(folder, name), os.O_CREAT, 0o600))
            except OSError:
                continue
            if len(os.listdir(folder)) < len(names):
                continue
            tried += 1
            with self.subTest(names):
                self.assertEqual(lab.migrate(), DENIED)
                self.assertEqual(lab.sides(), (False, False))
                for name in names:
                    os.unlink(os.path.join(folder, name))
                self.assertEqual(lab.migrate(), DONE)
        if not tried:
            self.skipTest("This filesystem merges or refuses these names")

    def test_long_names(self):
        """A name over 255 bytes cannot be restored on every filesystem."""
        lab = Lab()
        folder = lab.source / "notes"
        put(folder / ("я" * 127 + "a"), b"255 bytes")
        long = folder / ("я" * 128)
        try:
            put(long, b"256 bytes")
        except OSError as error:
            if error.errno != errno.ENAMETOOLONG:
                raise
        else:
            self.assertEqual(lab.migrate("--dry-run"), DENIED)
            self.assertEqual(lab.migrate(), DENIED)
            self.assertEqual(lab.sides(), (False, False))
            long.unlink()
        self.assertEqual(lab.migrate(), (0, b"OK sealed=3 masked=1 excluded=1\n", b""))
        self.recovers(lab)

    def test_paths(self):
        lab = Lab()
        link = lab.top / "link"
        link.symlink_to(lab.top)
        area = lab.source.parent.name
        cases = {
            "same targets": {"private": lab.public},
            "public is source": {"public": lab.source},
            "public in source": {"public": lab.source / "new"},
            "private in source": {"private": lab.source / "new"},
            "public in source by dots": {"public": lab.public.parent / ".." / area / lab.source.name / "new"},
            "public in source by case": {"public": lab.source.with_name(lab.source.name.upper()) / "new"},
            "public parent absent": {"public": lab.top / "absent/new"},
            "private parent absent": {"private": lab.top / "absent/new"},
            "public through link": {"public": link / "new"},
            "private through link": {"private": link / "new"},
            "source through link": {"source": link / area / lab.source.name},
            "source absent": {"source": lab.top / "absent"},
            "source is a file": {"source": lab.source / "Orchid.py"},
            "source holds public": {"source": lab.public.parent, "policy": None},
        }
        before = snapshot(lab.source, exact=True)
        for name, paths in cases.items():
            with self.subTest(name):
                self.assertEqual(lab.migrate("--dry-run", **paths), DENIED)
                self.assertEqual(lab.migrate(**paths), DENIED)
                self.assertEqual(lab.sides(), (False, False))
                self.assertFalse((lab.top / "new").exists())
        self.assertEqual(snapshot(lab.source, exact=True), before)
        self.assertEqual(lab.migrate(), DONE)

    def test_existing_targets(self):
        lab = Lab()
        for target in (lab.public, lab.private):
            for make in (Path.mkdir, Path.touch, lambda p: p.symlink_to(lab.top / "absent"),
                         lambda p: put(p / "work/mine", b"mine")):
                make(target)
                before = held(target)
                self.assertTrue(before)
                self.assertEqual(lab.migrate("--dry-run"), DENIED)
                self.assertEqual(lab.migrate(), DENIED)
                self.assertEqual(held(target), before)
                self.assertEqual(sum(lab.sides()), 1)
                target.unlink() if target.is_symlink() or target.is_file() else shutil.rmtree(target)
        self.assertEqual(lab.migrate(), DONE)

    def test_usage(self):
        lab = Lab()
        for args in (["migrate"], lab.migration(private=None), lab.migration("--force")):
            self.assertEqual(lab.run(*args), DENIED)
        self.assertEqual(lab.run(*lab.migration()), DONE)
        for args in (["verify"], ["verify", *lab.pair()[:2]], ["restore", *lab.pair()],
                     ["extend-map", *lab.pair()]):
            self.assertEqual(lab.run(*args), DENIED)
        self.recovers(lab)

    def test_tampering(self):
        lab, other = Lab(), Lab()
        for item in (lab, other):
            self.assertEqual(item.migrate(), DONE)
            self.recovers(item)

        def swap(lab):
            first, second = objects(lab.public)
            data = first.read_bytes()
            first.write_bytes(second.read_bytes())
            second.write_bytes(data)

        def reseal(lab):
            identity = lab.private / "identity"
            to = subprocess.check_output([REAL["age-keygen"], "-y", identity], text=True).strip()
            subprocess.run([REAL["age"], "-r", to, "-o", objects(lab.public)[0]],
                           input=CODE, check=True)

        def new_key(lab):
            (lab.private / "identity").unlink()
            subprocess.run([REAL["age-keygen"], "-o", lab.private / "identity"],
                           check=True, capture_output=True)

        def inactive(lab):
            path = lab.private / "state.json"
            path.write_text(json.dumps({**json.loads(path.read_bytes()), "phase": "prepared"}))

        def foreign(side, name):
            return lambda lab: shutil.copy2(getattr(other, side) / name, getattr(lab, side) / name)

        def rules(lab):
            path = lab.private / "rules.json"
            path.write_bytes(path.read_bytes().replace(b"Orchid", b"Orchis"))

        cases = {
            "untouched": lambda lab: None,
            "changed object": lambda lab: flip(objects(lab.public)[0]),
            "changed last object": lambda lab: flip(objects(lab.public)[-1]),
            "changed manifest": lambda lab: flip(lab.public / "baseline/meta.age"),
            "short object": lambda lab: os.truncate(objects(lab.public)[0], 40),
            "missing object": lambda lab: objects(lab.public)[0].unlink(),
            "missing manifest": lambda lab: (lab.public / "baseline/meta.age").unlink(),
            "extra object": lambda lab: shutil.copy2(
                objects(lab.public)[0], lab.public / "baseline" / ("0" * 32)),
            "extra empty object": lambda lab: (lab.public / "baseline/extra").touch(),
            "swapped objects": swap,
            "resealed object": reseal,
            "missing pointer": lambda lab: (lab.public / "paw.json").unlink(),
            "foreign pointer": foreign("public", "paw.json"),
            "foreign state": foreign("private", "state.json"),
            "foreign key": foreign("private", "identity"),
            "new key": new_key,
            "missing key": lambda lab: (lab.private / "identity").unlink(),
            "inactive": inactive,
            "changed rules": rules,
            "mixed pair": lambda lab: setattr(lab, "private", other.private),
        }

        def check(name):
            copy = lab.copy()
            cases[name](copy)
            expected = OK if name == "untouched" else DENIED
            self.assertEqual(copy.verify(), expected)
            out = copy.fresh()
            self.assertEqual(copy.restore(out), expected)
            self.assertEqual(out.exists(), expected == OK)

        self.each(cases, check)

    def test_restore_targets(self):
        lab = Lab()
        self.assertEqual(lab.migrate(), DONE)
        link = lab.top / "link"
        link.symlink_to(lab.home)
        full = lab.top / "full"
        put(full / "mine", b"mine")
        before = [snapshot(root) for root in (lab.public, lab.private, lab.home, full)]
        for out in (full, lab.home, lab.policy, lab.public, lab.public / "new", lab.private / "new",
                    lab.public / "work/new", lab.top / "absent/new", link / "new", link):
            with self.subTest(out.name):
                self.assertEqual(lab.restore(out), DENIED)
        self.assertEqual([snapshot(root) for root in (lab.public, lab.private, lab.home, full)], before)
        self.recovers(lab)

    def test_extend_map(self):
        lab = Lab()
        self.assertEqual(lab.migrate(), DONE)
        script = lab.public / "work/X001.py"
        script.write_text("print(8)\n")
        work, baseline = (snapshot(lab.public / name) for name in ("work", "baseline"))
        for terms in ({}, {"Orchid": "X002"}, {"Rose": "X001"}, {"Rose": "X002", "Orchid": "X003"},
                      {"Rose": "X002", "Lily": "X002"}, {"Rose": "Y002"}, {"Rose": 2}, b"[]",
                      b'{"Rose": "X002", "Rose": "X003"}', b'{"Rose": "X002"'):
            with self.subTest(terms):
                self.assertEqual(lab.extend(terms), DENIED)
        self.assertEqual(lab.extend({"Rose": "X002"}, mode=0o644), DENIED)
        self.assertEqual(lab.extend({"Rose": "X002"}), OK)
        for terms in ({"Rose": "X003"}, {"Lily": "X002"}, {"Orchid": "X003"}, {"Lily": "X001"}):
            with self.subTest(terms):
                self.assertEqual(lab.extend(terms), DENIED)
        self.assertEqual(lab.extend({"Lily": "X003", "Fern": "X004"}), OK)
        self.recovers(lab)
        self.assertEqual(snapshot(lab.public / "work"), work)
        self.assertEqual(snapshot(lab.public / "baseline"), baseline)
        self.assertEqual(leaks(lab.public, [*SECRETS, b"Rose", b"Lily", b"Fern"]), [])
        for path in lab.private.rglob("*"):
            self.assertFalse(path.stat().st_mode & 0o077)

        copy = lab.copy()
        self.assertEqual(copy.verify(), OK)
        history = [p for p in copy.private.rglob("*") if p.is_file() and b"Rose" in p.read_bytes()]
        self.assertTrue(history)
        for path in history:
            path.write_bytes(path.read_bytes().replace(b"Rose", b"Rosa"))
        self.assertEqual(copy.verify(), DENIED)


@functools.lru_cache
def stops():
    """Group the positions where a killed migration stops by what it has published."""
    lab = Lab()
    result = lab.migrate(fault=("count", 0))
    if result != DONE:
        raise AssertionError(f"{result} != {DONE}")

    def stop(at):
        lab = Lab()
        lab.migrate(fault=("kill", at))
        return (*lab.sides(), lab.verify() == OK)

    found = {}
    with ThreadPoolExecutor(2) as pool:
        for at, state in enumerate(pool.map(stop, range(1, lab.steps() + 1)), 1):
            found.setdefault(state, []).append(at)
    return found


class InterruptionTest(Case):
    def positions(self):
        return range(1, max(max(group) for group in stops().values()) + 1)

    def check_migration(self, mode, shared):
        states = set()

        def check(at):
            lab = Lab(shared)
            before = snapshot(lab.source, exact=True)
            result = lab.migrate(fault=(mode, at))
            if mode == "kill" and result != DONE:
                self.assertEqual(result[0], -signal.SIGKILL)
            elif mode == "raise":
                self.assertIn(result, (DONE, DENIED))
            self.assertEqual(lab.exposed(), [])
            complete = lab.verify() == OK
            if result == DONE:
                self.assertTrue(complete)
            states.add((*lab.sides(), complete))
            self.assertEqual(lab.migrate(), DENIED if complete else DONE)
            self.recovers(lab)
            self.assertEqual([p.name for p in (lab.public / "work").iterdir()], ["X001.py"])
            self.assertEqual(snapshot(lab.source, exact=True), before)

        self.each(self.positions(), check)
        self.assertIn((False, False, False), states)
        self.assertTrue(states & {(True, False, False), (False, True, False), (True, True, False)})

    def test_killed_separate(self):
        self.check_migration("kill", shared=False)

    def test_killed_shared(self):
        self.check_migration("kill", shared=True)

    def test_failed_separate(self):
        self.check_migration("raise", shared=False)

    def test_failed_shared(self):
        self.check_migration("raise", shared=True)

    def test_partial_conflicts(self):
        """Only the same source and policy, with one intact copy, may finish."""
        attacked = 0
        for state, group in stops().items():
            if state[2] or not any(state):
                continue
            for at in sorted({group[0], group[-1]}):
                with self.subTest(state=state, at=at):
                    lab = Lab()
                    lab.migrate(fault=("kill", at))
                    self.assertEqual((*lab.sides(), False), state)

                    def denied(**paths):
                        before = held(lab.public), held(lab.private)
                        self.assertEqual(lab.migrate(**paths), DENIED)
                        self.assertEqual((held(lab.public), held(lab.private)), before)

                    denied(policy=None)
                    other = lab.source.with_name("other")
                    shutil.copytree(lab.source, other)
                    put(other / "Later.txt", b"later")
                    denied(source=other)
                    for target in (lab.public, lab.private):
                        if not target.exists():
                            put(target / "mine", b"mine")
                            denied()
                            shutil.rmtree(target)
                    sealed = [p for p in lab.areas[1].rglob("*") if p.is_file()
                              and p.read_bytes().startswith(b"age-encryption.org/")]
                    for path in sealed:
                        data = path.read_bytes()
                        flip(path)
                        self.assertEqual(lab.migrate(), DENIED)
                        self.assertNotEqual(lab.verify(), OK)
                        path.write_bytes(data)
                    if sealed and not lab.public.exists():
                        staged = lab.areas[1] / sealed[0].relative_to(lab.areas[1]).parts[0]
                        shutil.copytree(staged, lab.public)
                        denied()
                        shutil.rmtree(lab.public)
                    attacked += len(sealed)
                    self.assertEqual(lab.migrate(), DONE)
                    self.recovers(lab)
        self.assertTrue(attacked)

    def test_live_owner(self):
        def check(at):
            lab = Lab()
            owner = lab.pause(*lab.migration(), at=at)
            published = any(lab.sides())
            rival = lab.start(*lab.migration())
            try:
                rival.wait(10)
            except subprocess.TimeoutExpired:
                pass
            lab.go.touch()
            results = [lab.finish(owner), lab.finish(rival)]
            self.assertEqual(sorted(results), [DONE, DENIED])
            if published:
                self.assertEqual(results, [DONE, DENIED])
            self.recovers(lab)

        self.each(self.positions(), check)

    def test_source_changes(self):
        """A change during the run is refused unless it falls wholly outside the reads."""
        results = set()

        def check(case):
            at, change = case
            lab = Lab()
            old = snapshot(lab.source, EXCLUDED)
            proc = lab.pause(*lab.migration(policy=None), at=at)
            if change == "content":
                for name in FILES:
                    path = lab.source / name
                    info = path.stat()
                    path.write_bytes(path.read_bytes().swapcase())
                    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
            else:
                put(lab.source / "empty/late", b"late")
            new = snapshot(lab.source, EXCLUDED)
            lab.go.touch()
            result = lab.finish(proc)
            results.add((change, result))
            if result[0] == 0:
                out = lab.fresh()
                self.assertEqual((lab.verify(), lab.restore(out)), (OK, OK))
                self.assertIn(snapshot(out), (old, new))
            else:
                self.assertEqual(result, DENIED)
                self.assertNotEqual(lab.verify(), OK)
                if lab.sides() == (False, False):
                    self.assertEqual(lab.migrate(policy=None)[0], 0)
                    self.recovers(lab, new)

        self.each([(at, change) for at in self.positions() for change in ("content", "added")], check)
        self.assertLessEqual({("content", DENIED), ("added", DENIED)}, results)

    def test_tool_failures(self):
        for tools in (toolbox(age=failing("encrypt", 1)), toolbox(age=failing("encrypt", 3)),
                      toolbox(age_keygen='[ "$1" = --version ] || exit 1')):
            lab = Lab()
            self.assertEqual(lab.migrate(tools=tools), DENIED)
            self.assertNotEqual(lab.verify(), OK)
            self.assertEqual(lab.migrate(), DONE)
            self.recovers(lab)
        for at in (1, 2):
            out = lab.fresh()
            self.assertEqual(lab.restore(out, tools=toolbox(age=failing("decrypt", at))), DENIED)
            self.assertFalse(out.exists())
        self.recovers(lab)

    def check_command(self, prepare, command, check):
        """Interrupt every step of a command that follows a finished migration."""
        lab = prepare()
        self.assertEqual(command(lab, fault=("count", 0)), OK)
        cases = [(mode, at) for mode in ("kill", "raise") for at in range(1, lab.steps() + 1)]

        def interrupt(fault):
            lab = prepare()
            result = command(lab, fault=fault)
            if fault[0] == "kill" and result != OK:
                self.assertEqual(result[0], -signal.SIGKILL)
            elif fault[0] == "raise":
                self.assertIn(result, (OK, DENIED))
            check(lab, result)

        self.assertTrue(cases)
        self.each(cases, interrupt)

    def migrated(self):
        lab = Lab()
        self.assertEqual(lab.migrate(), DONE)
        return lab

    def test_interrupted_extension(self):
        def check(lab, result):
            self.recovers(lab)
            self.assertIn(lab.extend({"Rose": "X002"}), (DENIED,) if result == OK else (OK, DENIED))
            self.assertEqual(lab.extend({"Rose": "X003"}), DENIED)
            self.assertEqual(lab.extend({"Fern": "X002"}), DENIED)
            self.assertEqual(lab.extend({"Fern": "X003"}), OK)
            self.recovers(lab)

        self.check_command(self.migrated, lambda lab, fault: lab.extend({"Rose": "X002"}, fault=fault), check)

    def test_interrupted_restore(self):
        def check(lab, result):
            out = lab.top / "out"
            if out.exists():
                self.assertEqual(snapshot(out), snapshot(lab.source, EXCLUDED))
            else:
                self.assertNotEqual(result, OK)
                self.assertEqual(lab.restore(out), OK)
            self.recovers(lab)

        self.check_command(self.migrated, lambda lab, fault: lab.restore(lab.top / "out", fault=fault), check)


class DoctorTest(Case):
    def check_tools(self, tools, *states):
        report = "".join(f"{name} {state}\n" for name, state in
                         zip(("python", "age", "age-keygen"), states)).encode()
        ready = set(states) == {"OK"}
        lab = Lab()
        before = snapshot(lab.top)
        self.assertEqual(lab.run("doctor", tools=tools),
                         (0, report, b"") if ready else (1, report, b"DENIED\n"))
        self.assertEqual(snapshot(lab.top), before)
        self.assertEqual(lab.migrate("--dry-run", tools=tools), DONE if ready else DENIED)
        self.assertEqual(snapshot(lab.top), before)
        self.assertEqual(lab.migrate(tools=tools), DONE if ready else DENIED)
        if not ready:
            self.assertEqual(lab.sides(), (False, False))
            self.assertEqual(lab.migrate(), DONE)
        self.assertEqual(lab.verify(tools=tools), OK if ready else DENIED)
        out = lab.fresh()
        self.assertEqual(lab.restore(out, tools=tools), OK if ready else DENIED)
        self.assertEqual(out.exists(), ready)

    def test_ready(self):
        self.check_tools(TOOLS, "OK", "OK", "OK")

    def test_missing(self):
        self.check_tools(toolbox(age=None), "OK", "MISSING", "OK")
        self.check_tools(toolbox(age_keygen=None), "OK", "OK", "MISSING")
        self.check_tools(toolbox(age=None, age_keygen=None), "OK", "MISSING", "MISSING")

    def test_unsupported(self):
        old = 'if [ "$1" = --version ]; then echo v1.3.1; exit; fi'
        self.check_tools(toolbox(age=old), "OK", "UNSUPPORTED", "OK")
        self.check_tools(toolbox(age_keygen=old), "OK", "OK", "UNSUPPORTED")

    def test_old_python(self):
        probe = "import sys; print(sys.executable if sys.version_info < (3, 11) else '')"
        for name in ("/usr/bin/python3", "python3.9", "python3.10"):
            found = shutil.which(name)
            old = found and subprocess.run([found, "-IS", "-c", probe], text=True, check=False,
                                           capture_output=True).stdout.strip()
            if old:
                break
        else:
            self.skipTest("Need a Python older than 3.11")
        lab = Lab()
        self.assertEqual(lab.run("doctor", python=old),
                         (1, b"python UNSUPPORTED\nage OK\nage-keygen OK\n", b"DENIED\n"))
        self.assertEqual(lab.migrate(python=old), DENIED)
        self.assertEqual(lab.sides(), (False, False))
        self.assertEqual(lab.migrate(), DONE)

    def test_launcher(self):
        folder = toolbox()
        launcher = folder / "python3"
        launcher.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@"\n')
        launcher.chmod(0o755)
        for args, expected in ((["--version"], (0, b"2.1.0\n", b"")),
                               (["doctor"], (0, b"python OK\nage OK\nage-keygen OK\n", b"")),
                               (["doctor", "extra"], DENIED)):
            result = subprocess.run([APP, *args], capture_output=True, check=False,
                                    env={"PATH": str(folder)})
            self.assertEqual((result.returncode, result.stdout, result.stderr), expected)

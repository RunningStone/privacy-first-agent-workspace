"""Black-box checks for reviewed daily candidate registration. No age needed."""

import itertools
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import unicodedata
import unittest
import zipapp
from pathlib import Path, PurePosixPath

from test_import import BASE, sha
from test_migrate import DENIED, OK, put, snapshot

DAILY = "daily-candidates"
MIB = 1 << 20
CODE = b"from pathlib import Path\nPath('ran').touch()\n"
WORK = {
    "inner/a b.py": CODE,
    "inner/deep/twin.py": CODE,
    "inner/Makefile": b"all:\n\ttrue\n",
    "заметки/café 说明.md": "# Правка\n".encode(),
    "table.csv": b"a,b\n1,2\n",
    "rows.jsonl": b'{"loss": 1}\n{"loss": 2}\n',
    "near.txt": b"a" * 63 + b"\n",
    "zero.txt": b"",
    "one.txt": b"1",
}
CONTROL = {
    "chain.json": json.dumps({"control_version": "c7", "baseline": sha(b"r1")}).encode(),
    "история/r1 решение.md": b"Reviewed r1\n",
}

FEW = {"inner/a b.py": CODE, "note.md": b"Edit me\n"}
PACK = {"chain.json": CONTROL["chain.json"]}

# Runs the archive and acts once, just before its Nth change to the file system.
FAULTS = r"""
import errno, os, runpy, signal, sys

mode, at, log, spare, target = sys.argv[1:6]
sys.argv = sys.argv[6:]
at = int(at)
log = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
signal.signal(signal.SIGINT, signal.default_int_handler)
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
    if mode == "occupy" and not (event == "open" and args[2] & os.O_EXCL and os.path.basename(
            os.path.dirname(os.fsdecode(args[0]))) == "daily-candidates"):
        return
    seen += 1
    os.write(log, b".")
    if seen != at:
        return
    if mode == "kill":
        os.kill(os.getpid(), signal.SIGKILL)
    if mode == "interrupt":
        signal.raise_signal(signal.SIGINT)
    if mode == "fail":
        raise OSError(errno.ENOSPC, "injected")
    if mode == "drift" or mode == "foreign" and not os.path.lexists(target):
        os.rename(spare, target)
    if mode == "occupy":
        os.symlink(args[0], target)
        os.rename(spare, args[0])


sys.addaudithook(hook)
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def setUpModule():
    global BOX, APP, PROBE
    tmp = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(tmp.cleanup)
    unittest.addModuleCleanup(os.umask, os.umask(0o077))
    BOX = Path(tmp.name).resolve()
    APP = BOX / "paw.pyz"
    zipapp.create_archive(BASE / "app", APP, "/usr/bin/env -S python3 -IS")
    PROBE = BOX / "faults.py"
    PROBE.write_text(FAULTS)


def approval(candidate="r2", work=WORK, control=CONTROL):
    sides = {side: {name: {"size": len(data), "sha256": sha(data)} for name, data in files.items()}
             for side, files in (("work", work), ("control", control))}
    return {"format": 1, "candidate": candidate, "control_version": "c7", **sides}


def tree(files):
    """The snapshot of operator-only folders and files that hold exactly these bytes."""
    found = {}
    for name, data in files.items():
        found[name] = (oct(0o100600), sha(data), None)
        for parent in PurePosixPath(name).parents[:-1]:
            found[str(parent)] = (oct(0o40700), None, None)
    return found


class Lab:
    """Two synthetic project roots in one shared parent, and one reviewed package."""

    def __init__(self):
        self.top = Path(tempfile.mkdtemp(dir=BOX))
        self.area = self.top / "общая area"
        self.public, self.private = self.area / "open 公开", self.area / "clé privée"
        self.work, self.control = self.top / "work 工作", self.top / "control pack"
        self.approval = self.top / "approval r2.json"
        for folder in (self.area, self.public, self.private, self.top / "home", self.top / "tmp"):
            folder.mkdir()
        self.area.chmod(0o777)
        self.public.chmod(0o755)
        put(self.public / "work/now.py", b"keep = 1\n", 0o644)
        put(self.private / "notes.md", b"keep\n")
        self.stage()

    def stage(self, candidate="r2", work=WORK, control=CONTROL):
        for folder, files in ((self.work, work), (self.control, control)):
            shutil.rmtree(folder, ignore_errors=True)
            folder.mkdir()
            for name, data in files.items():
                put(folder / name, data)
        self.approve(approval(candidate, work, control))

    def approve(self, value):
        self.approval.unlink(missing_ok=True)
        put(self.approval, value if isinstance(value, bytes)
            else json.dumps(value, ensure_ascii=False).encode())

    def run(self, *args, app=None, umask=0o022, fault=None):
        kind, at, *paths = fault or ("", 0)
        probe = [PROBE, kind, str(at), self.top / "log", *(paths or ["", ""])] if fault else []
        done = subprocess.run(
            [sys.executable, "-ISB", *probe, app or APP, *args], cwd=self.top, umask=umask, timeout=60,
            stdin=subprocess.DEVNULL, capture_output=True, check=False,
            env={"PATH": os.environ["PATH"], "HOME": str(self.top / "home"),
                 "TMPDIR": str(self.top / "tmp"), "LC_ALL": "C"})
        return done.returncode, done.stdout, done.stderr

    def flags(self, *names, **changes):
        values = {name: getattr(self, name, "r2") for name in names} | changes
        return [part for name, value in values.items() for part in (f"--{name}", value)]

    def register(self, *, umask=0o022, fault=None, **changes):
        return self.run("register-candidate", *self.flags(
            "public", "private", "candidate", "work", "control", "approval", **changes),
            umask=umask, fault=fault)

    def verify(self, *, app=None, **changes):
        return self.run("verify-candidate",
                        *self.flags("public", "private", "candidate", **changes), app=app)

    def steps(self):
        return (self.top / "log").stat().st_size

    def folders(self, candidate="r2"):
        return self.public / DAILY / candidate, self.private / DAILY / candidate

    def started(self, candidate="r2"):
        return [os.path.lexists(folder) for folder in self.folders(candidate)]

    def daily(self, *candidates):
        """Exact state of the named versions, or of everything registered."""
        return [{name: entry for name, entry in snapshot(root / DAILY, exact=True).items()
                 if not candidates or name.split("/")[0] in candidates}
                for root in (self.public, self.private)]

    def twin(self):
        """Copy everything to a new place and return a lab that uses the copy."""
        top = Path(tempfile.mkdtemp(dir=BOX), "lab")
        shutil.copytree(self.top, top, symlinks=True)
        twin = object.__new__(Lab)
        twin.__dict__ = {name: top / path.relative_to(self.top)
                         for name, path in self.__dict__.items()}
        return twin


def add(side, name, data=b"x = 1\n"):
    """Stage a package that also holds this file, listed correctly in its approval."""
    files = {"work": WORK, "control": CONTROL}[side] | {name: data}
    return lambda lab: lab.stage(**{side: files})


def edit(**fields):
    return lambda lab: lab.approve(approval() | fields)


def entry(name="one.txt", old="one.txt", **fields):
    """Change one approved work entry or its name."""
    def change(lab):
        value = approval()
        value["work"][name] = value["work"].pop(old) | fields
        lab.approve(value)
    return change


def text(old, new):
    """Change the first match in the approval text, which JSON parsing could hide."""
    def change(lab):
        raw = lab.approval.read_bytes()
        assert old in raw
        lab.approve(raw.replace(old, new, 1))
    return change


def mode(path, bits):
    return lambda lab: path(lab).chmod(bits)


def link(name):
    """Replace a work entry by a link to the same content elsewhere."""
    def change(lab):
        spare = Path(tempfile.mkdtemp(dir=lab.top), "spare")
        (lab.work / name).rename(spare)
        (lab.work / name).symlink_to(spare)
    return change


def link_approval(lab):
    spare = Path(tempfile.mkdtemp(dir=lab.top), "spare")
    lab.approval.rename(spare)
    lab.approval.symlink_to(spare)


def hard_link(lab):
    os.link(lab.work / "table.csv", Path(tempfile.mkdtemp(dir=lab.top), "second"))


def collide(lab):
    lab.stage(work=WORK | {"Case.md": b"one\n", "case.md": b"two\n"})
    if len({"Case.md", "case.md"} & set(os.listdir(lab.work))) < 2:
        raise unittest.SkipTest("This file system folds case")


def long_name(lab):
    try:
        add("work", "\u4e00" * 85 + ".md")(lab)
    except OSError as error:
        raise unittest.SkipTest("This file system limits names to 255 bytes") from error


class Case(unittest.TestCase):
    def denies(self, cases):
        """Each change alone is denied and leaves V free, so the plain package then registers."""
        for name, change in cases.items():
            with self.subTest(name):
                lab = Lab()
                change(lab)
                self.assertEqual(lab.register(), DENIED)
                self.assertEqual(lab.started(), [False, False])
        lab.stage()
        self.assertEqual(lab.register(), OK)

    def registered(self):
        """A lab that holds r1 and has r2 ready to register."""
        lab = Lab()
        lab.stage("r1", FEW, PACK)
        self.assertEqual(lab.register(candidate="r1"), OK)
        lab.stage("r2", FEW | {"note.md": b"Edited\n"}, PACK)
        return lab


class RegisterTest(Case):
    def test_register_and_verify(self):
        lab = Lab()
        def inputs():
            return snapshot(lab.top, {lab.area.name, "home", "tmp"}, exact=True)
        def others():
            return [snapshot(root, {DAILY}, exact=True) for root in (lab.public, lab.private)]
        before = inputs(), others()
        self.assertEqual(lab.register(umask=0), OK)
        self.assertEqual((inputs(), others()), before)
        self.assertEqual(list((lab.top / "tmp").iterdir()), [])
        self.assertEqual([oct(p.stat().st_mode & 0o777) for p in (
            lab.area, lab.public, lab.private, lab.public / DAILY, lab.private / DAILY)],
            ["0o777", "0o755", "0o700", "0o700", "0o700"])

        stored = lab.approval.read_bytes()
        receipt = (lab.private / DAILY / "r2/receipt.json").read_bytes()
        self.assertEqual(json.loads(receipt),
                         {"format": 1, "candidate": "r2", "approval_sha256": sha(stored)})
        self.assertEqual(snapshot(lab.public / DAILY),
                         tree({f"r2/work/{name}": data for name, data in WORK.items()}))
        self.assertEqual(snapshot(lab.private / DAILY), tree({
            "r2/approval.json": stored, "r2/receipt.json": receipt,
            **{f"r2/control/{name}": data for name, data in CONTROL.items()}}))

        shutil.rmtree(lab.work)
        shutil.rmtree(lab.control)
        lab.approval.unlink()
        for side in ("public", "private"):
            moved = lab.top / f"moved {side}" / "проект"
            moved.parent.mkdir()
            setattr(lab, side, getattr(lab, side).rename(moved))
        placed = snapshot(lab.top, {"home", "tmp"}, exact=True)
        self.assertEqual(lab.verify(), OK)
        self.assertEqual(lab.verify(app=BASE / "app"), OK)
        self.assertEqual(snapshot(lab.top, {"home", "tmp"}, exact=True), placed)

    def test_version_and_help(self):
        lab = Lab()
        self.assertEqual(lab.run("--version"), (0, b"2.1.0\n", b""))
        shown = b"".join(lab.run(*args)[1] for args in (
            ["--help"], ["register-candidate", "--help"], ["verify-candidate", "--help"]))
        for word in ("register-candidate", "verify-candidate", "--public", "--private",
                     "--candidate", "--work", "--control", "--approval"):
            self.assertIn(word.encode(), shown)

    def test_usage(self):
        lab = Lab()
        for command, names in (
                ("register-candidate",
                 ("public", "private", "candidate", "work", "control", "approval")),
                ("verify-candidate", ("public", "private", "candidate"))):
            for missing in names:
                with self.subTest(command, missing=missing):
                    given = [name for name in names if name != missing]
                    self.assertEqual(lab.run(command, *lab.flags(*given)), DENIED)
            self.assertEqual(lab.run(command, *lab.flags(*names), "extra"), DENIED)
            self.assertEqual(lab.run(command, *lab.flags(*names)), OK)

    def test_labels(self):
        lab = Lab()
        for label in ("", "-r2", "R2", "r_2", "r.2", "../r2", "r2/", "r2 ", "r2\n", "\u4e8c", "a" * 65):
            with self.subTest(label):
                lab.stage(label)
                self.assertEqual(lab.register(candidate=label), DENIED)
                self.assertEqual(lab.verify(candidate=label), DENIED)
        for label in ("0", "r-2-", "a" * 64):
            with self.subTest(label):
                lab.stage(label)
                self.assertEqual(lab.register(candidate=label), OK)
                self.assertEqual(lab.verify(candidate=label), OK)

    def test_work_content(self):
        names = (".hidden.md", "a/.env/x.md", "identity", "identity.txt", "inner/control", "private",
                 "data.json", "run.sh", "__pycache__/m.py", "node_modules/m.py", "a\\b.py")
        contents = {
            "age key": b"AGE-SECRET-KEY-" + b"1QQQQ\n",
            "PEM key": b"-----BEGIN " + b"PRIVATE KEY-----\n",
            "OpenSSH key": b"-----BEGIN OPENSSH " + b"PRIVATE KEY-----\n",
            "digest": b"see " + sha(b"r1").encode() + b"\n",
            "upper digest": sha(b"r1").upper().encode(),
            "control copy": CONTROL["история/r1 решение.md"],
            "escaped marker": b'{"\\u006dap": {}}',
            "NUL": b"a\0b",
            "not UTF-8": b"caf\xe9",
            **{f"{key} marker": json.dumps({"a": 1, key: {}}, indent=1).encode()
               for key in ("map", "identity", "control_version", "approval_sha256")}}
        self.denies({name: add("work", name) for name in names}
                    | {name: add("work", "note.txt", data) for name, data in contents.items()}
                    | {"control NUL": add("control", "note.md", b"a\0b"),
                       "control not UTF-8": add("control", "note.md", b"caf\xe9"),
                       "sides swapped": lambda lab: lab.stage(work=CONTROL, control=WORK),
                       "name over 255 bytes": long_name, "names that collide": collide})

    def test_trees(self):
        def work(name=""):
            return lambda lab: lab.work / name
        def control(name=""):
            return lambda lab: lab.control / name
        self.denies({
            "no work": lambda lab: lab.stage(work={}),
            "no control": lambda lab: lab.stage(control={}),
            "changed work": lambda lab: put(lab.work / "table.csv", b"a,b\n1,3\n"),
            "changed control": lambda lab: put(lab.control / "история/r1 решение.md",
                                               b"Reviewed r9\n"),
            "missing work": lambda lab: (lab.work / "zero.txt").unlink(),
            "missing control": lambda lab: (lab.control / "chain.json").unlink(),
            "extra work": lambda lab: put(lab.work / "inner/extra.md", b"x\n"),
            "extra control": lambda lab: put(lab.control / "extra.md", b"x\n"),
            "extra repository": lambda lab: put(lab.work / ".git/config", b"x\n"),
            "empty work folder": lambda lab: (lab.work / "inner/empty").mkdir(),
            "empty control folder": lambda lab: (lab.control / "empty").mkdir(),
            "file link": link("table.csv"), "folder link": link("inner"), "hard link": hard_link,
            "approval link": link_approval, "no approval": lambda lab: lab.approval.unlink(),
            "extra FIFO": lambda lab: os.mkfifo(lab.work / "pipe"),
            "set-id": mode(work("table.csv"), 0o4600),
            "writable work file": mode(work("table.csv"), 0o620),
            "writable work folder": mode(work("inner"), 0o702),
            "readable control file": mode(control("chain.json"), 0o604),
            "readable control folder": mode(control(), 0o750),
            "readable approval": mode(lambda lab: lab.approval, 0o640),
        })

    def test_readable_work(self):
        lab = Lab()
        for path in (lab.work, *lab.work.rglob("*")):
            path.chmod(0o755 if path.is_dir() else 0o644)
        self.assertEqual(lab.register(), OK)
        self.assertEqual(snapshot(lab.folders()[0] / "work"), tree(WORK))

    def test_approvals(self):
        digest = sha(b"1")
        cases = {
            "other candidate": edit(candidate="r3"), "extra key": edit(note="x"),
            "list": lambda lab: lab.approve([approval()]), "empty": lambda lab: lab.approve(b""),
            "nested": lambda lab: lab.approve(b"[" * 100_000),
            "UTF-16": lambda lab: lab.approve(json.dumps(approval()).encode("utf-16")),
            "duplicate key": text(b'"format": 1', b'"format": 1, "format": 1'),
            "duplicate size": text(b'"size"', b'"size": 0, "size"'),
            "extra entry key": entry(mode=1), "changed digest": entry(sha256=sha(b"2")),
            "upper digest": entry(sha256=digest.upper()), "short digest": entry(sha256=digest[:-1]),
            "decomposed name": entry(unicodedata.normalize("NFD", "заметки/café 说明.md"),
                                     "заметки/café 说明.md"),
        }
        for value in (True, 1.0, "1", 2, None):
            cases[f"format {value!r}"] = edit(format=value)
        for value in (True, 1.0, "1", 2, -1, None):
            cases[f"size {value!r}"] = entry(size=value)
        for value in ("C7", "", "c7\n", 7):
            cases[f"control version {value!r}"] = edit(control_version=value)
        for name in ("ONE.txt", "./one.txt", "inner/../one.txt", "/one.txt", ".//one.txt"):
            cases[f"name {name}"] = entry(name)
        for key in approval():
            cases[f"no {key}"] = lambda lab, key=key: lab.approve(
                {name: value for name, value in approval().items() if name != key})
        self.denies(cases)

    def test_limits(self):
        work = {f"part{n}.txt": b"x" * (4 * MIB) for n in range(3)}
        work |= {"\u4e00" * 84 + ".md": b"x" * (4 * MIB)}
        control = {"a.md": b"y" * (4 * MIB)}
        lab = Lab()
        def pad(size):
            lab.approve(lab.approval.read_bytes().ljust(size))
        for name, more, extra in (("work total", {"one.txt": b"1"}, {}),
                                  ("control total", {}, {"one.md": b"1"})):
            with self.subTest(name):
                lab.stage(work=work | more, control=control | extra)
                self.assertEqual(lab.register(), DENIED)
        with self.subTest("one file"):
            lab.stage(work={"big.txt": b"x" * (4 * MIB + 1)})
            self.assertEqual(lab.register(), DENIED)
        with self.subTest("approval"):
            lab.stage()
            pad(4 * MIB + 1)
            self.assertEqual(lab.register(), DENIED)
        self.assertEqual(lab.started(), [False, False])
        lab.stage(work=work, control=control)
        pad(4 * MIB)
        self.assertEqual(lab.register(), OK)
        self.assertEqual(lab.verify(), OK)


class TargetTest(Case):
    def test_paths(self):
        lab = self.registered()
        alias = lab.top / "alias"
        alias.symlink_to(lab.top)
        inside = lab.public / "private"
        inside.mkdir()
        def inner(root, path):
            target = root / f"inner {path.name}"
            (shutil.copytree if path.is_dir() else shutil.copy)(path, target)
            return target
        public, private = lab.folders("r1")
        before = lab.daily()
        for name, changes in {
                "one root": {"private": lab.public}, "nested roots": {"private": inside},
                "work in public": {"work": inner(lab.public, lab.work)},
                "work in private": {"work": inner(lab.private, lab.work)},
                "control in private": {"control": inner(lab.private, lab.control)},
                "approval in private": {"approval": inner(lab.private, lab.approval)},
                "work as control": {"control": lab.work}, "no public": {"public": lab.top / "none"},
                "public in version": {"public": public}, "private in version": {"private": private},
                **{f"linked {side}": {side: alias / getattr(lab, side).relative_to(lab.top)}
                   for side in ("public", "private", "work", "control", "approval")}}.items():
            with self.subTest(name):
                self.assertEqual(lab.register(**changes), DENIED)
                self.assertEqual(lab.daily(), before)
                self.assertFalse((inside / DAILY).exists())
        for side in ("public", "private"):
            self.assertEqual(lab.verify(candidate="r1", **{
                side: alias / getattr(lab, side).relative_to(lab.top)}), DENIED)
        self.assertEqual(lab.verify(candidate="r1"), OK)
        self.assertEqual(lab.register(), OK)

    def test_root_state(self):
        lab = Lab()
        for side, name in (("public", "tree.tar.age"), ("public", "freeze.json"),
                           ("private", "tree.tar.age"), ("private", "freeze.json"),
                           ("public", "paw.json"), ("private", "state.json")):
            with self.subTest(side, name=name):
                marker = getattr(lab, side) / name
                put(marker, b'{"phase": "unfinished"}')
                self.assertEqual(lab.register(), DENIED)
                self.assertEqual(lab.started(), [False, False])
                marker.unlink()
        for side in ("public", "private"):
            with self.subTest(side, mode="writable"):
                root = getattr(lab, side)
                bits = root.stat().st_mode & 0o777
                root.chmod(bits | 0o020)
                self.assertEqual(lab.register(), DENIED)
                self.assertEqual(root.stat().st_mode & 0o777, bits | 0o020)
                root.chmod(bits)
        self.assertEqual(lab.register(), OK)

    @unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"), "Needs age")
    def test_migrated_pair(self):
        lab = Lab()
        put(lab.top / "source/a.py", CODE)
        lab.public, lab.private = lab.area / "masked", lab.area / "sealed"
        self.assertEqual(lab.run("migrate", *lab.flags("public", "private"),
                                 "--source", lab.top / "source")[0], 0)
        state = lab.private / "state.json"
        active = state.read_bytes()
        put(state, json.dumps(json.loads(active) | {"phase": "unfinished"}).encode())
        self.assertEqual(lab.register(), DENIED)
        put(state, active)
        self.assertEqual(lab.register(), OK)
        self.assertEqual(lab.verify(), OK)
        self.assertEqual(lab.run("verify", *lab.flags("public", "private")), OK)

    def test_existing_objects(self):
        occupy = {
            "empty": lambda path: path.mkdir(parents=True),
            "partial": lambda path: put(path / "work/note.md", b"other\n"),
            "file": lambda path: put(path, b"other\n"),
            "dangling link": lambda path: (path.parent.mkdir(), path.symlink_to("nowhere"))}
        for side in (0, 1):
            for name, make in occupy.items():
                with self.subTest(name, side=side):
                    lab = Lab()
                    make(lab.folders()[side])
                    before = lab.daily("r2")
                    self.assertEqual(lab.register(), DENIED)
                    self.assertEqual(lab.daily("r2"), before)
                    self.assertEqual(lab.verify(), DENIED)
                    lab.stage("r3")
                    self.assertEqual(lab.register(candidate="r3"), OK)
                    self.assertEqual(lab.daily("r2"), before)

    def test_no_overwrite(self):
        lab = self.registered()
        first = lab.daily("r1")
        self.assertEqual(lab.register(), OK)
        self.assertEqual(lab.daily("r1"), first)
        both = lab.daily()
        self.assertEqual({name.split("/")[0] for side in both for name in side}, {"r1", "r2"})
        self.assertEqual(lab.register(), DENIED)
        lab.stage()
        self.assertEqual(lab.register(), DENIED)
        self.assertEqual(lab.daily(), both)
        self.assertEqual([lab.verify(candidate=name) for name in ("r1", "r2")], [OK, OK])

    def test_linked_store(self):
        for side in ("public", "private"):
            with self.subTest(side):
                lab = Lab()
                elsewhere = lab.top / "elsewhere"
                elsewhere.mkdir()
                store = getattr(lab, side) / DAILY
                store.symlink_to(elsewhere)
                self.assertEqual(lab.register(), DENIED)
                self.assertEqual(list(elsewhere.iterdir()), [])
                store.unlink()
                self.assertEqual(lab.register(), OK)


class VerifyTest(Case):
    def test_changes(self):
        def receipt(change):
            def rewrite(public, private):
                path = private / "receipt.json"
                put(path, change(json.loads(path.read_bytes())))
            return rewrite
        def fields(**changes):
            return receipt(lambda value: json.dumps(value | changes).encode())
        def swap_link(public, private):
            (public / "work/note.md").rename(public.parent / "spare")
            (public / "work/note.md").symlink_to(public.parent / "spare")
        cases = {
            "changed work": lambda a, b: put(a / "work/note.md", b"edited\n"),
            "missing work": lambda a, b: (a / "work/note.md").unlink(),
            "extra work": lambda a, b: put(a / "work/extra.md", b"x\n"),
            "extra work folder": lambda a, b: (a / "work/empty").mkdir(),
            "beside work": lambda a, b: put(a / "extra.md", b"x\n"),
            "folder beside work": lambda a, b: (a / "empty").mkdir(),
            "linked work": swap_link,
            "no public": lambda a, b: shutil.rmtree(a),
            "changed control": lambda a, b: put(b / "control/chain.json", b"{}"),
            "missing control": lambda a, b: (b / "control/chain.json").unlink(),
            "extra control": lambda a, b: put(b / "control/extra.md", b"x\n"),
            "beside receipt": lambda a, b: put(b / "extra.md", b"x\n"),
            "folder beside receipt": lambda a, b: (b / "empty").mkdir(),
            "no private": lambda a, b: shutil.rmtree(b),
            "changed approval": lambda a, b: put(b / "approval.json",
                                                (b / "approval.json").read_bytes() + b"\n"),
            "no approval": lambda a, b: (b / "approval.json").unlink(),
            "no receipt": lambda a, b: (b / "receipt.json").unlink(),
            "empty receipt": receipt(lambda value: b""),
            "duplicate receipt key": receipt(lambda value: json.dumps(value).encode().replace(
                b'"format": 1', b'"format": 1, "format": 1')),
            "receipt format": fields(format=True), "receipt candidate": fields(candidate="r1"),
            "receipt digest": fields(approval_sha256=sha(b"x")), "receipt key": fields(note="x"),
            "readable receipt": lambda a, b: (b / "receipt.json").chmod(0o604),
            "readable approval": lambda a, b: (b / "approval.json").chmod(0o640),
            "readable control": lambda a, b: (b / "control/chain.json").chmod(0o640),
            "open control folder": lambda a, b: (b / "control").chmod(0o750),
            "open private folder": lambda a, b: b.chmod(0o755),
        }
        whole = self.registered()
        self.assertEqual(whole.register(), OK)
        self.assertEqual(whole.twin().verify(), OK)
        for name, change in cases.items():
            with self.subTest(name):
                lab = whole.twin()
                change(*lab.folders())
                before = lab.daily()
                self.assertEqual(lab.verify(), DENIED)
                self.assertEqual(lab.daily(), before)
                self.assertEqual(lab.verify(candidate="r1"), OK)
        self.assertEqual(whole.verify(), OK)

    def test_swapped_versions(self):
        lab = self.registered()
        self.assertEqual(lab.verify(), DENIED)
        self.assertEqual(lab.register(), OK)
        self.assertEqual(lab.verify(candidate="r9"), DENIED)
        for first, second in zip(lab.folders("r1"), lab.folders("r2")):
            spare = first.with_name("spare")
            def swap():
                first.rename(spare)
                second.rename(first)
                spare.rename(second)
            swap()
            self.assertEqual([lab.verify(candidate=name) for name in ("r1", "r2")], [DENIED] * 2)
            swap()
            self.assertEqual([lab.verify(candidate=name) for name in ("r1", "r2")], [OK] * 2)
        for old, new in zip(lab.folders("r1"), lab.folders("r9")):
            old.rename(new)
        self.assertEqual(lab.verify(candidate="r9"), DENIED)

    def test_receipt_binds_approval(self):
        lab = Lab()
        self.assertEqual(lab.register(), OK)
        public, private = lab.folders()
        put(public / "work/one.txt", b"2")
        forged = json.dumps(approval(work=WORK | {"one.txt": b"2"})).encode()
        put(private / "approval.json", forged)
        self.assertEqual(lab.verify(), DENIED)
        # Replacing the receipt too defeats verify, so its digest must be kept elsewhere.
        put(private / "receipt.json", json.dumps(
            {"format": 1, "candidate": "r2", "approval_sha256": sha(forged)}).encode())
        self.assertEqual(lab.verify(), OK)


class InterruptionTest(Case):
    def count(self, ready):
        lab = ready.twin()
        self.assertEqual(lab.register(fault=("count", 0)), OK)
        self.assertGreater(lab.steps(), 1)
        return range(1, lab.steps() + 1)

    def check_every_step(self, kind):
        ready = self.registered()
        for at in self.count(ready):
            with self.subTest(at=at):
                lab = ready.twin()
                first = lab.daily("r1")
                inputs = [snapshot(lab.work), snapshot(lab.control), lab.approval.read_bytes()]
                code, out, err = lab.register(fault=(kind, at))
                verified = lab.verify()
                if kind == "kill":
                    self.assertEqual(code, -signal.SIGKILL)
                elif code == 0:
                    self.assertEqual((out, err, verified), (b"OK\n", b"", OK))
                else:
                    self.assertEqual(out, b"")
                    self.assertIn(err, [b"DENIED\n"] if kind == "fail" else [b"DENIED\n", b""])
                receipt = lab.folders()[1] / "receipt.json"
                done = receipt.exists() and receipt.stat().st_size
                self.assertEqual(verified, OK if done else DENIED)
                self.assertEqual(
                    [snapshot(lab.work), snapshot(lab.control), lab.approval.read_bytes()], inputs)

                started, left = any(lab.started()), lab.daily("r2")
                self.assertEqual(lab.register(), DENIED if started else OK)
                if started:
                    self.assertEqual(lab.daily("r2"), left)
                    self.assertEqual(lab.verify(), verified)
                lab.stage("r3", FEW, PACK)
                self.assertEqual(lab.register(candidate="r3"), OK)
                self.assertEqual(lab.verify(candidate="r3"), OK)
                self.assertEqual(lab.daily("r1"), first)

    def test_killed(self):
        self.check_every_step("kill")

    def test_interrupted(self):
        self.check_every_step("interrupt")

    def test_failed_write(self):
        self.check_every_step("fail")

    def test_drift(self):
        """Change one input just before the first write."""
        ready = self.registered()
        for name, find, data in (
                ("unrelated", lambda lab: lab.top / "other", b"x\n"),
                ("work", lambda lab: lab.work / "note.md", b"edited\n"),
                ("extra work", lambda lab: lab.work / "extra.md", b"x\n"),
                ("control", lambda lab: lab.control / "chain.json", b"{}"),
                ("approval", lambda lab: lab.approval, ready.approval.read_bytes() + b"\n")):
            with self.subTest(name):
                lab = ready.twin()
                put(lab.top / "spare", data)
                result = lab.register(fault=("drift", 1, lab.top / "spare", find(lab)))
                self.assertFalse((lab.top / "spare").exists())
                self.assertEqual(result, OK if name == "unrelated" else DENIED)
                self.assertEqual(lab.verify(), result)

    def test_other_run(self):
        """Let another run create the same version just before each write."""
        ready = self.registered()
        steps = self.count(ready)
        for side in (0, 1):
            met = 0
            for at in steps:
                with self.subTest(side=side, at=at):
                    lab = ready.twin()
                    spare, target = lab.top / "spare", lab.folders()[side]
                    put(spare / "work/other.md", b"other\n")
                    theirs = snapshot(spare)
                    result = lab.register(fault=("foreign", at, spare, target))
                    if spare.exists():
                        self.assertEqual(result, OK)
                        continue
                    met += 1
                    self.assertEqual(result, DENIED)
                    self.assertEqual(snapshot(target), theirs)
                    self.assertEqual(lab.verify(), DENIED)
            self.assertGreater(met, 0)

    def test_occupied_name(self):
        """Put another file at each name that the command creates exclusively beside the versions."""
        ready = self.registered()
        for at in itertools.count(1):
            lab = ready.twin()
            spare, mark = lab.top / "spare", lab.top / "mark"
            put(spare, b"other\n")
            theirs = snapshot(lab.top)["spare"]
            result = lab.register(fault=("occupy", at, spare, mark))
            if spare.exists():
                break
            with self.subTest(at=at):
                taken = Path(os.readlink(mark))
                self.assertIn(result, (OK, DENIED))
                self.assertEqual(snapshot(taken.parent).get(taken.name), theirs)
        self.assertEqual(result, OK)
        if at == 1:
            self.skipTest("No exclusive file create seen beside the versions")


if __name__ == "__main__":
    unittest.main()

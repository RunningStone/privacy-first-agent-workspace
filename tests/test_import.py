import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipapp
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sample(root):
    for name in ("control", "source", "papers"):
        (root / name).mkdir(mode=0o700)
    source = root / "source"
    (source / "Orchid").mkdir()
    files = {
        "Orchid/Orchid.py": "Orchid_loss = 2\n",
        "Orchid/doc.md": "Orchid loss\n",
        "Orchid/formula.tex": r"\frac{Orchid_loss}{2}",
        "Orchid/test.log": "loss Orchid\n",
        "Orchid/trial.json": '{"Orchid": 2}\n',
        "Orchid/unknown.md": "Unreviewed\n",
    }
    for name, content in files.items():
        (source / name).write_text(content)
    (source / ".git").mkdir()
    (source / ".git" / "config").write_text("OriginSecret")
    (source / "Unlisted.txt").write_text("NeverRelease")
    (source / "raw.bin").write_bytes(b"\x00Orchid")
    paper = b"HiddenAuthor\nOrchid loss\n$Orchid_{2}$\nSecretContext\n"
    (root / "papers" / "Original.txt").write_bytes(paper)
    return {
        "map": {"Orchid": "X001"},
        "allow": ["py", "loss", "2", "doc", "md", "formula", "tex", "frac", "test", "log", "trial", "json", "unknown"],
        "publish": {k: sha(v.encode()) for k, v in files.items()},
        "extracts": [
            {"file": "Original.txt", "sha256": sha(paper), "kind": kind, "line": n}
            for n, kind in [(2, "algorithm"), (3, "formula")]
        ],
    }


class ImportTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        folder = Path(tmp.name).resolve()
        self.root = folder / "project"
        self.root.mkdir(mode=0o755)
        self.policy = sample(self.root)
        self.app = folder / "paw.pyz"
        zipapp.create_archive(BASE / "app", self.app)

    def run_import(self, ok=False):
        (self.root / "control/policy.json").write_text(json.dumps(self.policy))
        run = subprocess.run([sys.executable, "-I", self.app, "import", self.root],
                             capture_output=True, check=False)
        self.assertEqual((run.returncode, run.stdout, run.stderr),
                         (0, b"OK\n", b"") if ok else (1, b"", b"DENIED\n"))

    def test_daily(self):
        self.run_import(ok=True)
        daily = self.root / "daily"
        view = {p.relative_to(daily).as_posix(): p.read_text()
                for p in daily.rglob("*") if p.is_file()}
        pending = json.loads(view.pop("pending.json"))
        self.assertEqual(pending, ["q0001", "q0002", "q0003"])
        self.assertEqual(view, {
            "work/X001/X001.py": "X001_loss = 2\n",
            "work/X001/doc.md": "X001 loss\n",
            "work/X001/formula.tex": r"\frac{X001_loss}{2}",
            "work/X001/test.log": "loss X001\n",
            "work/X001/trial.json": '{"X001": 2}\n',
            "notes/algorithm-0001.md": "X001 loss\n",
            "notes/formula-0002.md": "$X001_{2}$\n",
        })
        for private in ("vault", "library"):
            self.assertEqual((self.root / private).stat().st_mode & 0o777, 0o700)
        for original, copy in (("source", "vault/original"), ("papers", "library")):
            src = self.root / original
            for p in src.rglob("*"):
                if p.is_file() and ".git" not in p.parts:
                    self.assertEqual((self.root / copy / p.relative_to(src)).read_bytes(),
                                     p.read_bytes())
        self.assertFalse((self.root / "vault/original/.git").exists())
        self.assertEqual((self.root / "source/.git/config").read_text(), "OriginSecret")
        self.run_import()
        self.assertEqual((daily / "work/X001/doc.md").read_text(), "X001 loss\n")

    def test_changed_and_unknown(self):
        (self.root / "source/Orchid/doc.md").write_text("loss")
        (self.root / "papers/Original.txt").write_text("loss")
        self.run_import(ok=True)
        self.assertFalse((self.root / "daily/work/X001/doc.md").exists())
        self.assertEqual(list((self.root / "daily/notes").glob("*")), [])

    def test_conflicting_alias(self):
        self.policy["map"]["Rose"] = "X001"
        self.run_import()
        self.assertFalse((self.root / "daily").exists())

    def test_collision(self):
        self.policy["map"]["Rose"] = "X002"
        self.policy["allow"].append("X001")
        self.run_import()
        self.assertFalse((self.root / "daily").exists())

    def test_unknown_key(self):
        self.policy["model"] = "auto"
        self.run_import()

    def test_insecure_source(self):
        (self.root / "source").chmod(0o755)
        self.run_import()

    def test_link(self):
        (self.root / "source/link").symlink_to(self.root / "control")
        self.run_import()
        self.assertFalse((self.root / "daily").exists())

    def test_hardlink(self):
        os.link(self.root / "source/raw.bin", self.root / "source/in")
        self.run_import()
        self.assertFalse((self.root / "daily").exists())

    def test_git_parent(self):
        (self.root.parent / ".git").mkdir()
        self.run_import()

    def test_no_overwrite(self):
        daily = self.root / "daily"
        daily.mkdir()
        (daily / "new").write_text("existing")
        self.run_import()
        self.assertEqual((daily / "new").read_text(), "existing")

    def test_latex_command_collision(self):
        self.policy["map"]["frac"] = "X002"
        self.policy["allow"].remove("frac")
        self.run_import(ok=True)
        self.assertFalse((self.root / "daily/work/X001/formula.tex").exists())

    def test_raw_alias_and_unapproved_binary(self):
        doc = self.root / "source/Orchid/doc.md"
        doc.write_bytes(b"X001")
        self.policy["publish"]["Orchid/doc.md"] = sha(doc.read_bytes())
        self.run_import(ok=True)
        self.assertFalse((self.root / "daily/work/X001/doc.md").exists())
        self.assertFalse((self.root / "daily/work/raw.bin").exists())

    def test_duplicate_json(self):
        duplicate = '{"map": {}, ' + json.dumps(self.policy)[1:]
        (self.root / "control/policy.json").write_text(duplicate)
        p = subprocess.run([sys.executable, "-I", self.app, "import", self.root],
                           capture_output=True, check=False)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (1, b"", b"DENIED\n"))

    def test_empty_policy(self):
        self.policy = {"map": {}, "allow": [], "publish": {}, "extracts": []}
        self.run_import(ok=True)
        daily = self.root / "daily"
        self.assertEqual([p.name for p in daily.iterdir()], ["pending.json"])
        self.assertEqual(len(json.loads((daily / "pending.json").read_text())), 9)

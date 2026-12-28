"""Run this file as a non-root Linux user with local rootless Podman."""

import json
import os
import secrets
import select
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import zipapp
from pathlib import Path

from test_import import BASE, sample, sha
from test_torch import SAMPLES


def worker(uid):
    return ["podman", "unshare", "setpriv", f"--reuid={uid}", f"--regid={uid}",
            "--clear-groups", "--no-new-privs"]


def host_uid(uid):
    mapping = subprocess.check_output(["podman", "unshare", "cat", "/proc/self/uid_map"])
    for row in mapping.splitlines():
        start, real, count = map(int, row.split())
        if start <= uid < start + count:
            return real + uid - start
    raise RuntimeError("Need subordinate UID mappings")


class Linux(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if sys.platform != "linux" or not os.getuid():
            raise RuntimeError("Need a non-root Linux user")
        cls.uid = host_uid(310)
        cls.other = host_uid(311)
        cls.image = os.environ["PAW_TEST_IMAGE"]
        print(f"owner={os.getuid()} worker={cls.uid} other={cls.other}", flush=True)

    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(scratch.cleanup)
        self.lab = Path(scratch.name)
        self.lab.chmod(0o755)
        self.app = self.lab / "paw.pyz"
        zipapp.create_archive(BASE / "app", self.app)
        self.app.chmod(0o644)
        self.cli = [sys.executable, "-I", "-S", str(self.app)]
        self.root = self.lab / "project"
        self.root.mkdir()
        self.root.chmod(0o755)
        self.control = self.root / "control"
        self.vault = self.root / "vault"
        policy = sample(self.root)
        (self.root / "source/training.bin").write_bytes(SAMPLES)
        (self.control / "policy.json").write_text(json.dumps(policy))
        subprocess.run(self.cli + ["import", self.root], check=True, capture_output=True)
        self.new()

    def new(self):
        self.task = secrets.token_hex(16)
        self.record = self.vault / "tasks" / self.task
        self.gate = self.root / "gates" / self.task
        self.req = {"task": self.task, "worker": self.uid, "ttl": 15, "operation": "restore",
                    "alias": "X001", "tool_sha256": sha(self.app.read_bytes())}

    def issue(self, ready=True):
        (self.control / "approval.json").write_text(json.dumps(self.req))
        self.server = subprocess.Popen(self.cli + ["grant", self.root],
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(self.stop, self.server)
        if ready:
            self.assertTrue(select.select([self.server.stdout], [], [], 10)[0])
            self.assertEqual(self.server.stdout.readline(), b"READY\n")

    @staticmethod
    def stop(proc):
        if proc.poll() is None:
            proc.kill()
        proc.communicate()

    def finish(self, ok):
        out, err = self.server.communicate(timeout=12)
        self.assertEqual((self.server.returncode, out, err),
                         (0, b"OK\n", b"") if ok else (1, b"", b"DENIED\n"))

    def client(self, uid=310):
        return subprocess.Popen(worker(uid) + self.cli + ["run", self.root, self.task],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def check_client(self, proc, ok):
        out, err = proc.communicate(timeout=90)
        self.assertEqual((proc.returncode, out, err),
                         (0, b"OK\n", b"") if ok else (1, b"", b"DENIED\n"))

    def test_real_permissions_and_restore(self):
        self.issue()
        self.check_client(self.client(311), False)
        self.check_client(self.client(), True)
        self.finish(True)
        self.assertEqual((self.record / "restored").read_text(), "Orchid")
        self.check_client(self.client(), False)
        self.issue(False)
        self.finish(False)
        for uid in (310, 311):
            for path in ("control/approval.json", "source/raw.bin", "vault/policy.json",
                         "papers/Original.txt", "library/Original.txt",
                         "vault/original/raw.bin", self.record / "restored"):
                p = subprocess.run(worker(uid) + ["cat", self.root / path], capture_output=True,
                                   env=dict(os.environ, LC_ALL="C"), check=False)
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(p.stdout, b"")
                self.assertIn(b"Permission denied", p.stderr)
            allowed = subprocess.check_output(worker(uid) + ["cat", self.root / "daily/work/X001/doc.md"])
            self.assertEqual(allowed, b"X001 loss\n")
            result = subprocess.run(worker(uid) + self.cli + ["grant", self.root],
                                    capture_output=True, check=False)
            self.assertEqual((result.returncode, result.stderr), (1, b"DENIED\n"))

    def test_expired_and_interrupted(self):
        self.req["ttl"] = 1
        self.issue()
        self.finish(False)
        self.check_client(self.client(), False)
        self.new()
        self.issue()
        self.stop(self.server)
        self.check_client(self.client(), False)
        self.issue(False)
        self.finish(False)
        self.assertFalse((self.record / "restored").exists())

    def test_bad_approval(self):
        for field, value in (("worker", os.getuid()), ("worker", 0), ("ttl", 0),
                             ("ttl", True), ("tool_sha256", "f" * 64),
                             ("task", "../other"), ("alias", "X999"), ("extra", "bad")):
            with self.subTest(field=field):
                self.new()
                self.req[field] = value
                self.issue(False)
                self.finish(False)

    def test_race(self):
        self.issue()
        a, b = self.client(), self.client()
        outputs = [p.communicate(timeout=8) for p in (a, b)]
        self.assertCountEqual(outputs, [(b"OK\n", b""), (b"", b"DENIED\n")])
        self.finish(True)

    def program(self, code):
        f = self.control / "program.py"
        f.write_text(code)
        self.req.pop("alias")
        self.req.update(operation="train", image=self.image, program_sha256=sha(f.read_bytes()),
                        data="raw.bin", sha256=sha(b"\x00Orchid"), ttl=60)

    def test_approved_job(self):
        self.program("""from pathlib import Path
import os
assert os.geteuid() != 0
assert Path('/input/data').read_bytes() == b'\\x00Orchid'
assert set(p.name for p in Path('/input').iterdir()) <= {'data', 'program.py', 'lease'}
assert not Path('/control').exists()
assert not os.environ.get('HTTP_PROXY')
assert not Path('/sys/class/net/eth0').exists()
print('Orchid')
Path('checkpoint.pt').write_bytes(b'private checkpoint')
""")
        self.issue()
        self.check_client(self.client(), True)
        self.finish(True)
        path = self.record / "checkpoint.pt"
        self.assertEqual(path.read_bytes(), b"private checkpoint")
        self.assertNotEqual(subprocess.call(worker(310) + ["test", "-r", path]), 0)
        self.assertFalse((self.record / "scratch").exists())
        self.recover(self.task)
        self.assertEqual(path.read_bytes(), b"private checkpoint")

    def test_unapproved(self):
        for key, value in (("program_sha256", "f" * 64), ("sha256", "f" * 64),
                           ("image", "latest"), ("data", "../policy.json")):
            self.new()
            self.program("print('Orchid')")
            self.req[key] = value
            self.issue(False)
            self.finish(False)

    def test_failure_and_tamper(self):
        for code in ("raise Exception('Orchid')",
                     "from pathlib import Path\nPath('checkpoint.pt').symlink_to('/input/data')"):
            self.new()
            self.program(code)
            self.issue()
            self.check_client(self.client(), False)
            self.finish(False)
            self.assertFalse((self.record / "checkpoint.pt").exists())
        self.new()
        self.program("print('safe')")
        self.issue()
        (self.control / "program.py").write_text("raise Exception('Orchid')")
        self.check_client(self.client(), False)
        self.finish(False)

    def recover(self, task, ok=True, prefix=()):
        run = subprocess.run([*prefix, *self.cli, "recover", self.root, task],
                             timeout=10, capture_output=True, check=False)
        self.assertEqual((run.returncode, run.stdout, run.stderr),
                         (0, b"OK\n", b"") if ok else (1, b"", b"DENIED\n"))

    def running(self):
        info = self.record / "runtime.json"
        end = time.monotonic() + 8
        while not info.exists() and time.monotonic() < end:
            time.sleep(0.02)
        meta = json.loads(info.read_text())
        cid, guard = meta["id"], meta["pid"]
        command = """from pathlib import Path
import time
m = Path('/proc/self/mountinfo').read_text().splitlines()
for name in ('/input', '/work'):
    assert any(line.split()[4] == name and ' - tmpfs ' in line for line in m)
for _ in range(100):
    if Path('/work/ticks').is_file(): break
    time.sleep(0.02)
assert Path('/work/ticks').is_file()
"""
        subprocess.run(["podman", "exec", cid, "python3", "-IS", "-c", command],
                       check=True, timeout=5)
        pids = subprocess.check_output(["podman", "top", cid, "hpid"], text=True)
        processes = {int(x) for x in pids.splitlines()[1:]}
        self.assertIn(guard, processes)
        processes.remove(guard)
        self.assertEqual(len(processes), 1)
        fds = [os.pidfd_open(pid) for pid in (processes.pop(), guard)]
        for fd in fds:
            self.addCleanup(os.close, fd)
        self.assertFalse(select.select(fds, [], [], 0)[0])
        self.assertFalse((self.record / "scratch").exists())
        for uid, path in ((310, "input/data"), (311, "work/ticks")):
            self.assertNotEqual(subprocess.call(
                worker(uid) + ["test", "-r", f"/proc/{guard}/root/{path}"]), 0)
        return cid, fds

    def gone(self, state, start):
        cid, fds = state
        elapsed = []
        for fd in fds:
            self.assertTrue(select.select([fd], [], [], 6)[0])
            elapsed.append((time.monotonic() - start) * 1000)
        while True:
            exists = subprocess.call(["podman", "container", "exists", cid], timeout=5)
            if exists == 1:
                break
            self.assertEqual(exists, 0)
            self.assertLess(time.monotonic() - start, 8)
            time.sleep(0.02)
        elapsed.append((time.monotonic() - start) * 1000)
        print("observed_ms program={:.3f} pid1={:.3f} removed={:.3f}".format(*elapsed), flush=True)

    def busy_job(self, seconds=20, ttl=40):
        self.program(f"""from pathlib import Path
import time
Path("checkpoint.pt").write_bytes(b"uncommitted")
Path("ticks").write_text("ready")
time.sleep({seconds})
Path("checkpoint.pt").write_bytes(b"private final")
""")
        self.req["ttl"] = ttl
        self.issue()
        proc = self.client()
        self.addCleanup(self.stop, proc)
        return proc, self.running()

    def refused(self, record):
        for name in ("scratch", "checkpoint.pt", "done", "restored"):
            self.assertFalse((record / name).exists())

    def test_timeout(self):
        start = time.monotonic()
        proc, state = self.busy_job(seconds=7, ttl=4)
        self.check_client(proc, False)
        self.finish(False)
        self.gone(state, start)
        self.recover(self.task)
        self.check_client(self.client(), False)
        self.refused(self.record)

    def test_running_interrupt(self):
        proc, state = self.busy_job()
        self.recover(self.task, False)
        start = time.monotonic()
        self.server.kill()
        self.gone(state, start)
        self.stop(self.server)
        self.check_client(proc, False)
        self.assertFalse((self.record / "scratch").exists(), "private staging survived SIGKILL")
        self.refused(self.record)
        self.recover(self.task, False, worker(310))
        self.recover(self.task)
        self.recover(self.task)
        self.assertFalse(self.gate.exists())
        self.check_client(self.client(), False)
        self.issue(False)
        self.finish(False)
        self.refused(self.record)

    def test_recover_waiting(self):
        self.issue()
        self.recover(self.task, False)
        self.stop(self.server)
        self.assertTrue(self.gate.is_socket())
        self.recover(self.task)
        self.assertFalse(self.gate.exists())
        self.recover(self.task)
        self.check_client(self.client(), False)
        self.issue(False)
        self.finish(False)

    def test_recover_while_container_still_alive(self):
        proc, state = self.busy_job()
        cid, fds = state
        subprocess.run(["podman", "pause", cid], check=True, stdout=subprocess.DEVNULL, timeout=5)
        try:
            self.stop(self.server)
            self.check_client(proc, False)
            self.assertFalse(select.select(fds, [], [], 0)[0])
            self.recover(self.task, False)
            self.assertTrue(self.gate.is_socket())
            self.assertFalse(select.select(fds, [], [], 0)[0])
        finally:
            subprocess.run(["podman", "unpause", cid], check=True, stdout=subprocess.DEVNULL, timeout=5)
        self.gone(state, time.monotonic())
        self.recover(self.task)
        self.refused(self.record)

    def test_foreign_resource(self):
        self.issue()
        self.stop(self.server)
        self.gate.unlink()
        with socket.socket(socket.AF_UNIX) as foreign:
            foreign.bind(str(self.gate))
            self.recover(self.task, False)
            self.assertTrue(self.gate.is_socket())
        self.gate.unlink()
        self.gate.write_text("unrelated")
        self.recover(self.task, False)
        self.assertEqual(self.gate.read_text(), "unrelated")
        self.recover("../original", False)
        self.recover("f" * 32, False)

    def test_uncertain(self):
        self.issue()
        self.stop(self.server)
        (self.record / "launch.json").write_text(json.dumps({"name": "paw-" + self.task}))
        self.recover(self.task, False)
        self.assertTrue(self.gate.is_socket())
        self.new()
        self.issue()
        self.stop(self.server)
        scratch = self.record / "scratch"
        scratch.mkdir()
        (scratch / "keep").write_text("unrelated")
        self.recover(self.task, False)
        self.assertEqual((scratch / "keep").read_text(), "unrelated")

    def test_reject_mismatched_runtime(self):
        self.issue()
        self.stop(self.server)
        (self.record / "launch.json").write_text(json.dumps(
            {"name": "paw-" + self.task, "task": self.task}))
        (self.record / "runtime.json").write_text(json.dumps(
            {"task": "e" * 32, "id": "a" * 64, "pid": 2000000000}))
        self.recover(self.task, False)
        self.assertTrue(self.gate.is_socket())

    def stopped_fixture(self):
        name = "paw-" + secrets.token_hex(16)
        cid = subprocess.check_output([
            "podman", "run", "-d", "--pull=never", "--network=none", "--read-only",
            "--log-driver=none", "--name", name, self.image, "python3", "-IS", "-c",
            "import time; time.sleep(1)",
        ], text=True, timeout=8).strip()
        self.assertRegex(cid, r"^[a-f0-9]{64}$")
        self.addCleanup(subprocess.run, ["podman", "rm", "--ignore", cid], check=True,
                        stdout=subprocess.DEVNULL, timeout=5)
        pid = int(subprocess.check_output(
            ["podman", "container", "inspect", "--format", "{{.State.Pid}}", cid]))
        self.assertGreater(pid, 1)
        self.assertEqual(subprocess.check_output(["podman", "wait", cid], timeout=6).strip(), b"0")
        return name, cid, pid

    def test_stopped_container_scope(self):
        self.program("print('synthetic')")
        self.issue()
        self.stop(self.server)
        name, cid, pid = self.stopped_fixture()
        other, other_id, _ = self.stopped_fixture()
        launch = self.record / "launch.json"
        launch.write_text(json.dumps({"name": other, "task": self.task}))
        (self.record / "runtime.json").write_text(json.dumps(
            {"id": cid, "pid": pid, "task": self.task}))
        self.recover(self.task, False)
        self.assertEqual(subprocess.call(["podman", "container", "exists", cid]), 0)
        launch.write_text(json.dumps({"name": name, "task": self.task}))
        self.recover(self.task)
        self.assertEqual(subprocess.call(["podman", "container", "exists", cid]), 1)
        self.assertEqual(subprocess.call(["podman", "container", "exists", other_id]), 0)

    def test_concurrent(self):
        original = {p: p.read_bytes() for d in (self.vault / "original", self.root / "library")
                    for p in d.rglob("*") if p.is_file()}
        original[self.vault / "policy.json"] = (self.vault / "policy.json").read_bytes()
        first, state = self.busy_job()
        server, task, record = self.server, self.task, self.record
        self.new()
        self.req["worker"] = self.other
        self.program("""from pathlib import Path
import time
Path("ticks").write_text("active")
time.sleep(4)
Path("checkpoint.pt").write_bytes(b"only second")
""")
        self.issue()
        second = self.client(311)
        self.addCleanup(self.stop, second)
        second_state = self.running()
        start = time.monotonic()
        server.kill()
        self.gone(state, start)
        self.check_client(first, False)
        self.recover(task)
        self.refused(record)
        self.assertFalse(select.select(second_state[1], [], [], 0)[0])
        self.recover(self.task, False)
        self.check_client(second, True)
        self.finish(True)
        self.recover(self.task)
        self.assertEqual((self.record / "checkpoint.pt").read_bytes(), b"only second")
        self.assertTrue((self.record / "done").is_file())
        self.assertEqual({p: p.read_bytes() for p in original}, original)

    def test_disconnected(self):
        self.program("""from pathlib import Path
import time
Path("ticks").touch()
time.sleep(10)
Path("checkpoint.pt").write_bytes(b"late")
""")
        self.issue()
        code = """import socket,sys
with socket.socket(socket.AF_UNIX) as s:
    s.connect(sys.argv[1])
    s.sendall(b'RUN')
    sys.stdin.buffer.read(1)
"""
        with subprocess.Popen(worker(310) + [sys.executable, "-IS", "-c", code, self.gate],
                              stdin=subprocess.PIPE) as sender:
            state = self.running()
            start = time.monotonic()
            sender.communicate(input=b"x", timeout=4)
            self.gone(state, start)
        self.finish(False)
        self.recover(self.task)
        self.refused(self.record)
        self.check_client(self.client(), False)

    def test_arguments(self):
        self.program("""import sys
from pathlib import Path
assert sys.argv[1:] == ["--input", "/input/data", "--save", "/work/checkpoint.pt"]
Path(sys.argv[4]).write_bytes(Path(sys.argv[2]).read_bytes())
""")
        self.req["args"] = ["--input", "/input/data", "--save", "/work/checkpoint.pt"]
        self.issue()
        self.check_client(self.client(), True)
        self.finish(True)
        self.assertEqual((self.record / "checkpoint.pt").read_bytes(), b"\x00Orchid")

    @unittest.skipIf(os.environ.get("PAW_NO_TORCH") == "1", "CPU image lacks PyTorch")
    def test_torch(self):
        fit = BASE / "tests/fit.py"
        checks = self.lab / "checks"
        checks.mkdir()
        (checks / "compare.py").write_bytes((BASE / "tests/compare.py").read_bytes())
        prior = None
        for name, epochs in (("first", 1), ("resumed", 1), ("direct", 2)):
            self.new()
            self.program(fit.read_text())
            self.assertEqual(self.req["program_sha256"], sha(fit.read_bytes()))
            args = ["--input", "/input/data", "--save", "/work/checkpoint.pt",
                    "--epochs", str(epochs)]
            self.req.update(data="training.bin", sha256=sha(SAMPLES), args=args)
            if name == "resumed":
                self.req.update(resume=prior, resume_sha256=sha((checks / "first").read_bytes()))
                args.extend(["--resume", "/input/resume.pt"])
            started = time.monotonic()
            self.issue()
            self.check_client(self.client(), True)
            self.finish(True)
            print(f"{name} grant to completion {time.monotonic() - started:.3f}s", flush=True)
            (checks / name).write_bytes((self.record / "checkpoint.pt").read_bytes())
            prior = self.task
        subprocess.run(["podman", "run", "--rm", "--pull=never", "--network=none",
                        "--read-only", "--volume", f"{checks}:/check:ro,Z", "--workdir=/check",
                        self.image, "python3", "-I", "compare.py", "first", "resumed", "direct"],
                       check=True, timeout=60)


if __name__ == "__main__":
    unittest.main(verbosity=2)

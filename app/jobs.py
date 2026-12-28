import fcntl
import hashlib
import inspect
import json
import os
import re
import secrets
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import runner
from ingest import check_root, private, read_json, regular, require, write_json


def now():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def valid_id(value):
    require(re.fullmatch("[0-9a-f]{32}", value))
    return value


def verify(path, digest):
    regular(path)
    with path.open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == digest)


def sources(root, spec):
    path = Path(spec["data"])
    require(not path.is_absolute() and path.parts and ".." not in path.parts)
    original = root / "vault/original"
    private(original)
    data = original / path
    require(data.resolve(strict=True) == data)
    files = {"data": (data, spec["sha256"]),
             "program.py": (root / "control/program.py", spec["program_sha256"])}
    if "resume" in spec:
        previous = root / "vault/tasks" / valid_id(spec["resume"])
        private(previous)
        require((previous / "done").is_file())
        prior = read_json(previous / "approval.json")
        require(all(prior[key] == spec[key] for key in
                    ("operation", "program_sha256", "sha256", "image", "tool_sha256")))
        files["resume.pt"] = (previous / "checkpoint.pt", spec["resume_sha256"])
    return files


def authority(root):
    require(sys.platform == "linux" and os.getuid() == os.geteuid() != 0)
    check_root(root)
    for name in ("source", "papers", "library", "vault", "vault/tasks"):
        private(root / name)
    gates = (root / "gates").lstat()
    require(stat.S_ISDIR(gates.st_mode) and gates.st_uid == os.getuid()
            and stat.S_IMODE(gates.st_mode) == 0o711)


def approval(root):
    authority(root)
    spec = read_json(root / "control/approval.json")
    common = {"task", "worker", "ttl", "operation", "tool_sha256"}
    valid_id(spec["task"])
    require(type(spec["worker"]) is int and 0 < spec["worker"] < 2**32 - 1
            and spec["worker"] not in (65534, os.getuid()))
    require(type(spec["ttl"]) is int and 1 <= spec["ttl"] <= 3600)
    verify(Path(sys.argv[0]), spec["tool_sha256"])
    if spec["operation"] == "restore":
        require(set(spec) == common | {"alias"})
        mapping = read_json(root / "vault/policy.json")["map"]
        original, = (k for k, v in mapping.items() if v == spec["alias"])
        return spec, original
    require(spec["operation"] == "train")
    fields = common | {"data", "sha256", "image", "program_sha256"}
    if "args" in spec:
        fields.add("args")
        require(isinstance(spec["args"], list) and len(spec["args"]) <= 64)
        for arg in spec["args"]:
            require(arg in ("/input/data", "/input/resume.pt", "/work/checkpoint.pt")
                    or re.fullmatch(r"--?[A-Za-z][A-Za-z0-9_-]*|[0-9]+(\.[0-9]+)?", arg))
    require(set(spec) in (fields, fields | {"resume", "resume_sha256"}))
    require(re.fullmatch("sha256:[0-9a-f]{64}", spec["image"]))
    require(re.fullmatch(r"/[A-Za-z0-9_./-]+", str(root)))
    for path, digest in sources(root, spec).values():
        verify(path, digest)
    return spec, None


def connected(peer, deadline):
    require(now() < deadline and not select.select([peer], [], [], 0)[0])


PODMAN = ["/usr/bin/podman", "--remote=false", "--runtime=crun"]


def container_info(name):
    result = subprocess.check_output(
        [*PODMAN, "container", "inspect", "--format",
         "{{.Id}} {{.State.Pid}} {{.Name}} {{.State.Status}}", name],
        stderr=subprocess.DEVNULL, timeout=5, text=True,
    )
    cid, pid, actual, state = result.split()
    require(re.fullmatch("[0-9a-f]{64}", cid))
    return cid, int(pid), actual, state


def stopped(record, reclaim=False):
    launch = read_json(record / "launch.json")
    runtime = read_json(record / "runtime.json")
    require(launch["task"] == runtime["task"] == record.name)
    cid, pid = runtime["id"], runtime["pid"]
    require(re.fullmatch("[0-9a-f]{64}", cid) and type(pid) is int and pid > 1)
    require(re.fullmatch("paw-[0-9a-f]{32}", launch["name"]))
    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        pass
    else:
        try:
            require(select.select([fd], [], [], 0)[0])
        finally:
            os.close(fd)
    exists = [*PODMAN, "container", "exists", cid]
    status = subprocess.run(exists, check=False, stderr=subprocess.DEVNULL, timeout=5).returncode
    if reclaim and status == 0:
        found, _, name, state = container_info(cid)
        require(found == cid and name == launch["name"] and state in ("exited", "stopped"))
        subprocess.run([*PODMAN, "rm", cid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=5, check=True)
        status = subprocess.run(exists, check=False, stderr=subprocess.DEVNULL, timeout=5).returncode
    require(status == 1)


def transfer(link, peer, deadline, files, args, result):
    manifest = [[name, source.stat().st_size, digest] for name, (source, digest) in files.items()]
    link.sendall(json.dumps([deadline, manifest, args]).encode() + b"\n")
    for name, size, _ in manifest:
        source = files[name][0]
        regular(source)
        with source.open("rb") as stream:
            while size:
                connected(peer, deadline)
                chunk = stream.read(min(size, 1024 * 1024))
                require(chunk)
                link.sendall(chunk)
                size -= len(chunk)
            require(not stream.read(1))
    connected(peer, deadline)
    link.sendall(b"G")
    while not select.select([link], [], [], 0.05)[0]:
        connected(peer, deadline)
    with link.makefile("rb") as stream:
        size, = struct.unpack("!Q", stream.read(8))
        require(size > 0)
        while size:
            connected(peer, deadline)
            chunk = stream.read(min(size, 1024 * 1024))
            require(chunk)
            result.write(chunk)
            size -= len(chunk)


def train(root, spec, record, peer, deadline, result):
    files = sources(root, spec)
    name = "paw-" + secrets.token_hex(16)
    link, child = socket.socketpair()
    with link, child:
        fd = child.fileno()
        cmd = [*PODMAN, "run", "--rm", "--pull=never", "--network=none", "--http-proxy=false",
               "--log-driver=none", "--pid=private", "--ipc=private", "--cap-drop=all",
               "--security-opt=no-new-privileges", "--read-only", "--userns=keep-id",
               "--user", f"{os.getuid()}:{os.getgid()}", "--ulimit=core=0:0",
               "--pids-limit=256", "--stop-timeout=0", f"--timeout={max(1, int(deadline - now()))}",
               "--shm-size=256m", "--env=HOME=/tmp", "--env=OMP_NUM_THREADS=1",
               "--tmpfs=/input:rw,nodev,nosuid,noexec,mode=1777",
               "--tmpfs=/work:rw,nodev,nosuid,noexec,mode=1777",
               "--workdir=/work", "--name", name, f"--preserve-fd={fd}",
               "--entrypoint=python3", spec["image"], "-ISB", "-c",
               inspect.getsource(runner), str(fd)]
        connected(peer, deadline)
        write_json(record / "launch.json", {"name": name, "task": spec["task"]})
        null = subprocess.DEVNULL
        with subprocess.Popen(cmd, pass_fds=(fd,), stdin=null, stdout=null, stderr=null) as job:
            child.close()
            try:
                link.settimeout(min(10, max(0, deadline - now())))
                require(link.recv(1) == b"R")
                cid, pid, actual, state = container_info(name)
                require(actual == name and state == "running" and pid > 1)
                write_json(record / "runtime.json", {"id": cid, "pid": pid, "task": spec["task"]})
                connected(peer, deadline)
                transfer(link, peer, deadline, files, spec.get("args", []), result)
                require(job.wait(timeout=5) == 0)
                stopped(record)
            finally:
                link.close()
                try:
                    job.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    job.kill()
                    job.wait()


@contextmanager
def locked(record):
    private(record)
    fd = os.open(record, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


def gate_identity(gate):
    info = gate.lstat()
    require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid())
    return [info.st_dev, info.st_ino, info.st_ctime_ns]


def remove_gate(gate, identity):
    try:
        require(gate_identity(gate) == identity)
    except FileNotFoundError:
        return
    gate.unlink()


def recover(root, task):
    authority(root)
    record = root / "vault/tasks" / valid_id(task)
    with locked(record) as directory:
        require(read_json(record / "approval.json")["task"] == task)
        identity = read_json(record / "gate.json")
        require(isinstance(identity, list) and len(identity) == 3
                and all(type(n) is int for n in identity))
        files = set(os.listdir(directory))
        require("scratch" not in files)
        if "launch.json" in files:
            stopped(record, reclaim=True)
        else:
            require("runtime.json" not in files)
        remove_gate(root / "gates" / task, identity)


def interrupted(*_):
    raise InterruptedError


def grant(root):
    signal.signal(signal.SIGTERM, interrupted)
    spec, original = approval(root)
    record = root / "vault/tasks" / spec["task"]
    record.mkdir(mode=0o700)
    gate = root / "gates" / spec["task"]
    deadline = now() + spec["ttl"]
    with locked(record) as directory, socket.socket(socket.AF_UNIX) as listener:
        write_json(record / "approval.json", spec)
        listener.bind(str(gate))
        gate.chmod(0o666)
        identity = gate_identity(gate)
        try:
            write_json(record / "gate.json", identity)
            listener.listen(4)
            print("READY", flush=True)
            while now() < deadline:
                listener.settimeout(max(0, deadline - now()))
                peer, _ = listener.accept()
                with peer:
                    credentials = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                    _, uid, _ = struct.unpack("iII", credentials)
                    if uid != spec["worker"]:
                        continue
                    listener.close()
                    peer.settimeout(min(1, max(0, deadline - now())))
                    require(peer.recv(8) == b"RUN")
                    connected(peer, deadline)
                    fd = os.open(record, os.O_TMPFILE | os.O_RDWR, 0o600)
                    with os.fdopen(fd, "wb") as result:
                        if original is not None:
                            result.write(original.encode())
                            filename = "restored"
                        else:
                            train(root, spec, record, peer, deadline, result)
                            filename = "checkpoint.pt"
                        result.flush()
                        connected(peer, deadline)
                        os.link(f"/proc/self/fd/{fd}", filename, dst_dir_fd=directory)
                    connected(peer, deadline)
                    (record / "done").touch(exist_ok=False)
                    connected(peer, deadline)
                    peer.sendall(b"OK")
                    return
            raise TimeoutError
        finally:
            remove_gate(gate, identity)


def run(root, task):
    require(sys.platform == "linux")
    with socket.socket(socket.AF_UNIX) as peer:
        peer.settimeout(3601)
        peer.connect(str(root / "gates" / valid_id(task)))
        peer.sendall(b"RUN")
        require(peer.recv(8) == b"OK")

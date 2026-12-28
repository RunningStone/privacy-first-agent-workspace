"""PID 1 in a disposable container. Only the supervisor owns the control socket."""

import hashlib
import json
import os
import select
import socket
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path


def remaining(deadline):
    seconds = deadline - time.clock_gettime(time.CLOCK_BOOTTIME)
    if seconds <= 0:
        raise TimeoutError
    return seconds


def stage(stream, files, deadline):
    for name, size, digest in files:
        path = Path("/input") / name
        check = hashlib.sha256()
        with path.open("xb") as out:
            while size:
                remaining(deadline)
                chunk = stream.read(min(size, 1024 * 1024))
                if not chunk:
                    raise EOFError
                check.update(chunk)
                out.write(chunk)
                size -= len(chunk)
        if check.hexdigest() != digest:
            raise ValueError
        path.chmod(0o400)


def main():
    if os.getpid() != 1 or os.getuid() == 0:
        raise PermissionError
    os.umask(0o077)
    with socket.socket(fileno=int(sys.argv[1])) as link:
        link.sendall(b"R")
        with link.makefile("rb") as stream:
            deadline, files, args = json.loads(stream.readline(16384))
            stage(stream, files, deadline)
            if stream.read(1) != b"G":
                raise EOFError
        remaining(deadline)
        if select.select([link], [], [], 0)[0]:
            raise EOFError
        job = subprocess.Popen([sys.executable, "-I", "-B", "/input/program.py", *args],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while job.poll() is None:
            if select.select([link], [], [], min(0.05, remaining(deadline)))[0]:
                raise EOFError
        if job.returncode:
            raise RuntimeError
        fd = os.open("checkpoint.pt", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as result:
            info = os.fstat(fd)
            if not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size > 0):
                raise ValueError
            link.settimeout(remaining(deadline))
            link.sendall(struct.pack("!Q", info.st_size))
            link.sendfile(result, count=info.st_size)


if __name__ == "__main__":
    main()

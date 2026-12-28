import importlib.util
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SAMPLES = struct.pack("<128f", *(i / 128 for i in range(128)))


@unittest.skipUnless(importlib.util.find_spec("torch"), "PyTorch unavailable")
class Trainer(unittest.TestCase):
    def test_resume(self):
        with tempfile.TemporaryDirectory() as folder:
            files = Path(folder)
            data = files / "data"
            data.write_bytes(SAMPLES)
            first, resumed, direct = [files / name for name in ("first", "resumed", "direct")]
            for output, epochs, extra in ((first, 1, []), (resumed, 1, ["--resume", first]),
                                          (direct, 2, [])):
                subprocess.run([sys.executable, "-I", HERE / "fit.py", "--input", data,
                                "--save", output, "--epochs", str(epochs), *extra],
                               check=True, timeout=120)
            subprocess.run([sys.executable, "-I", HERE / "compare.py", first, resumed, direct],
                           check=True, timeout=60)

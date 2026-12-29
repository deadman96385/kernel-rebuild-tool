import gzip
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import initramfs_trial, linked
from krlib.config import ConfigError


class Archive(unittest.TestCase):
    @staticmethod
    def archive(times=(123, 123, 123, 0), names=("dev", "dev/console", "root", "TRAILER!!!")):
        data = bytearray()
        for name, mtime in zip(names, times):
            fields = [0]*13
            fields[5] = mtime
            fields[11] = len(name)+1
            data.extend(("070701"+"".join(f"{v:08x}" for v in fields)+name+"\0").encode())
            data.extend(bytes(-len(data) % 4))
        return gzip.compress(data.ljust(512, b"\0"), mtime=0)

    def test_default_only(self):
        self.assertEqual(initramfs_trial.timestamp(self.archive()), 123)
        for invalid in (self.archive((123, 125, 123, 0)), self.archive((123, 123, 123, 123)),
                        self.archive(names=("dev", "dev/random", "root", "TRAILER!!!")),
                        self.archive()+self.archive(), self.archive()[:-4], gzip.compress(bytes(8192))):
            with self.assertRaises(ConfigError):
                initramfs_trial.timestamp(invalid)

    def test_linked_header_delta(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tree = root/"source"
            tree.mkdir()
            (root/"trials").mkdir()
            device = SimpleNamespace(root=root)
            header = tree/"params.h"
            header.write_bytes(b"int a;\n")
            for command in (["init", "-q"], ["add", "params.h"],
                            ["-c", "user.name=Test", "-c", "user.email=test@example.org",
                             "-c", "commit.gpgsign=false", "commit", "-q", "-m", "source"]):
                subprocess.run(["git", *command], cwd=tree, check=True)
            patch = root/"trials"/"test.patch"
            patch.write_bytes(b"--- a/params.h\n+++ b/params.h\n@@ -1 +1 @@\n-int a;\n+long a;\n")
            spec = dict(patch="test", patch_sha256=sha256(patch.read_bytes()).hexdigest(),
                        files={"params.h": sha256(header.read_bytes()).hexdigest()})
            cfg = {"source_delta": {"run": spec}}
            edits = {}
            proof = linked.source_delta(device, cfg, "run", tree, edits)
            self.assertEqual(header.read_bytes(), b"long a;\n")
            self.assertEqual(linked.source_delta(device, cfg, "run", tree, edits, check=True), proof)
            with self.assertRaises(ConfigError):
                linked.source_delta(device, cfg, "run", tree, edits)
            with self.assertRaises(ConfigError):
                linked.source_delta(device, cfg, "run", tree, {"params.h": "different"}, check=True)
            patch.write_bytes(b"")
            with self.assertRaises(ConfigError):
                linked.source_delta(device, cfg, "run", tree, edits, check=True)

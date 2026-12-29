"""Same-stock checkpoint tests including stronger evidence and multiple proofs."""
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_delta as delta
from krlib.config import ConfigError


class Changes(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.dev = SimpleNamespace(name="device", work=root/"work", reports=root/"reports")
        self.folder = self.dev.reports/"corpus"/"run"
        self.folder.mkdir(parents=True)
        self.items = [dict(scope=scope, image=img, section=".text", offset=4, size=16, symbol="repeat",
                           aliases="", status=status, evidence=proof, source="source.c")
                      for scope, img, status, proof in (("builtin", "kernel", "isolated-verified", "isolated"),
                                                        ("module", "audio.ko", "ambiguous", ""))]
        self.write()
        delta.checkpoint(self.dev, "run", "first")
        self.items[0].update(status="linked-verified", evidence="isolated|linked")
        self.items[1].update(status="object-verified", evidence="audio|audio_lines")
        self.write()

    def write(self, module="modules"):
        text = delta.tsv(self.items)
        (self.folder/"functions.tsv").write_text(text)
        verified = [int(item["status"] in delta.LEVELS) for item in self.items]
        (self.folder/"summary.json").write_text(json.dumps(dict(
            device="device", run="run", stock_sha256="stock", inputs={"modules.tsv": module},
            overall=dict(total=2, verified=sum(verified)), builtin=dict(total=1, verified=verified[0]),
            module=dict(total=1, verified=verified[1]), reports={"functions.tsv": sha256(text.encode()).hexdigest()})))

    def test_checkpoints(self):
        path = delta.compare(self.dev, "run", "first")
        self.assertIn("1 newly verified locations. 1 upgraded locations.", path.read_text())
        self.assertIn("audio + audio_lines | 1", path.read_text())
        delta.compare(self.dev, "run", "first", check=True)
        with self.assertRaises(ConfigError):
            delta.checkpoint(self.dev, "run", "first")
        path.write_text("")
        with self.assertRaises(ConfigError):
            delta.compare(self.dev, "run", "first", check=True)

    def test_reject_drift(self):
        self.write("other")
        with self.assertRaises(ConfigError):
            delta.compare(self.dev, "run", "first")
        for key, bad in (("status", "open"), ("aliases", "extra"), ("size", 12), ("offset", 8)):
            prior, self.items[0][key] = self.items[0][key], bad
            self.write()
            with self.assertRaises(ConfigError):
                delta.compare(self.dev, "run", "first")
            self.items[0][key] = prior
        (self.folder/"functions.tsv").write_text("edited")
        with self.assertRaises(ConfigError):
            delta.compare(self.dev, "run", "first")

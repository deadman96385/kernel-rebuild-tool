from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from krlib import publish_queue as publish
from krlib.config import ConfigError, tomllib


class Publication(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.config = self.root/"device.toml"
        self.config.write_bytes(b'[corpus]\nmodule_trials = ["base"]\n'
                                b'[scout_queue.previous]\nmodules = ["next"]\n')
        self.dev = SimpleNamespace(file=self.config, raw=tomllib.loads(self.config.read_text()),
                                   reports=self.root, work=self.root)
        (self.root/"original.toml").write_bytes(self.config.read_bytes())
        self.draft = self.root/"draft.toml"
        self.draft.write_bytes(self.config.read_bytes().replace(b'["base"]', b'["base", "next"]'))

    def test_only_scheduled_changes(self):
        original, updated = publish.plan(self.dev, "main", "previous", self.root)
        self.assertEqual(updated, self.draft.read_bytes())
        self.assertEqual(original, self.config.read_bytes())
        self.draft.write_bytes(updated+b'[more]\nvalue = true\n')
        with self.assertRaises(ConfigError):
            publish.plan(self.dev, "main", "previous", self.root)

    def test_stale_config(self):
        self.config.write_bytes(b"[other]\n")
        with self.assertRaises(ConfigError):
            publish.plan(self.dev, "main", "previous", self.root)

    def test_failed_postcheck_restores_previous_and_removes_new_files(self):
        new = self.root/"report"
        original = self.config.read_bytes()
        edits = [(new, None, b"report"), (self.config, original, b"updated")]
        with self.assertRaisesRegex(ConfigError, "bad report"):
            with publish.install(edits):
                self.assertEqual(self.config.read_bytes(), b"updated")
                self.assertEqual(new.read_bytes(), b"report")
                raise ConfigError("bad report")
        self.assertFalse(new.exists())
        self.assertEqual(original, self.config.read_bytes())
        with publish.install(edits):
            pass
        self.assertEqual(self.config.read_bytes(), b"updated")
        self.assertEqual(new.read_bytes(), b"report")

    def test_changed_input_is_left_alone(self):
        new = self.root/"report"
        with self.assertRaises(ConfigError):
            with publish.install([(new, None, b"report"), (self.config, None, b"stale")]):
                self.fail()
        self.assertFalse(new.exists())
        self.assertEqual(self.config.read_bytes(), (self.root/"original.toml").read_bytes())

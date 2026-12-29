from pathlib import Path
import os
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import scan_cache as sc                            # noqa: E402


class Cache(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dev = SimpleNamespace(work=self.root)
        self.calls = 0

    def compute(self):
        self.calls += 1
        return self.calls

    def get(self, x=1, **options):
        return sc.reuse(self.dev, "kind", dict(name="a", x=x), self.compute, **options)

    def test_same_inputs_reuse_and_changed_inputs_recompute(self):
        self.assertEqual([self.get(), self.get(), self.get(x=2), self.get()], [1, 1, 2, 1])

    def test_check_never_reads_or_writes(self):
        self.get()
        self.assertEqual(self.get(enabled=False), 2)
        self.assertEqual(self.get(), 1)

    def test_damaged_entry_is_recomputed(self):
        self.get()
        path, = (self.root/"cache/inventory/kind").iterdir()
        path.write_bytes(path.read_bytes()[:-1]+b"x")
        self.assertEqual(self.get(), 2)
        self.assertEqual(self.get(), 2)

    def test_tree_notices_edits_that_keep_the_size(self):
        path = self.root/"t/a.c"
        path.parent.mkdir()
        path.write_text("one")
        before = sc.tree(path.parent)
        path.write_text("two")
        os.utime(path, ns=(1, 1))
        self.assertNotEqual(before, sc.tree(path.parent))


class Code(unittest.TestCase):
    def test_reaches_every_comparison_module(self):
        found = set(sc.modules("corpus_profile", "scan_body"))
        self.assertLessEqual({"corpus_profile", "corpus_locals", "corpus_repeated", "corpus_nested", "corpus_data",
                              "corpus_extents", "corpus_owners", "corpus_constants", "driver", "elfmod",
                              "builtins", "kernel_trial", "build"}, found)
        self.assertNotIn("publish_queue", found)

    def test_changed_code_changes_the_digest(self):
        before = sc.code("corpus_profile", "scan_body")
        with mock.patch.object(sc, "FORMAT", 2):
            self.assertNotEqual(before, sc.code("corpus_profile", "scan_body"))


if __name__ == "__main__":
    unittest.main()

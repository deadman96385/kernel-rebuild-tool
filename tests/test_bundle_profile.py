import unittest

from krlib import bundle_profile, corpus_delta
from krlib.config import ConfigError


class Profile(unittest.TestCase):
    def setUp(self):
        self.row = dict(scope="builtin", image="kernel", section="kallsyms", offset=0, size=4,
                        symbol="start", aliases="", source="start.c", object_status="agree/agree",
                        status="linked-verified")
        self.key = tuple(str(self.row[k]) for k in corpus_delta.IDENTITY[:4])
        self.old = {k: str(v) for k, v in self.row.items()}
        self.miss = dict(self.old, status="open", object_status="code-diff/agree")

    def compare(self, rows, prior, cumulative):
        return bundle_profile.reconcile(rows, {self.key: prior}, {self.key: cumulative})

    def test_gains_and_losses_are_relative_to_one_control(self):
        self.assertEqual(self.compare([self.row], self.old, self.miss), [])
        gain, = self.compare([self.row], self.miss, self.old)
        self.assertEqual((gain["change"], gain["previous"]), ("gain", "linked-verified"))
        loss, = self.compare([self.miss], self.old, self.old)
        self.assertEqual((loss["change"], loss["current_result"]), ("loss", "code-diff/agree"))

    def test_require_both_inventories_and_exact_identity(self):
        for rows in ([], [self.row, self.row], [dict(self.row, offset=1)],
                     [dict(self.row, aliases="other")], [dict(self.row, size=8)]):
            with self.subTest(rows=rows), self.assertRaises(ConfigError):
                self.compare(rows, self.miss, self.old)
        with self.assertRaises(ConfigError):
            self.compare([self.row], self.old, dict(self.old, symbol="other"))

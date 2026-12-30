import unittest
from krlib.kernel_drift import drift


class Drift(unittest.TestCase):
    def test_class_and_count(self):
        old = [(0, "T", "a.1"), (4, "T", "a.2"), (8, "d", "b")]
        new = [(0, "T", "a.3"), (4, "D", "b")]
        self.assertEqual([(r["kind"], r["delta"]) for r in drift(old, new)],
                         [("D", 1), ("T", -1), ("d", -1)])

    def test_unique_spans_and_aliases(self):
        old = [(0, "t", "work.94.cfi"), (0, "T", "entry"), (20, "d", "tail")]
        new = [(4, "t", "work.13.cfi"), (4, "T", "entry"), (16, "d", "tail")]
        rows = list(drift(old, new))
        self.assertEqual([r["delta"] for r in rows], [-8, -8])
        self.assertEqual(rows[1]["stock_name"], "work.94.cfi")
        self.assertEqual(rows[1]["symbol"], "work.cfi")

    def test_unbounded_or_ambiguous(self):
        old = [(0, "t", "x.12"), (8, "t", "x.23"), (12, "t", "z")]
        new = [(0, "t", "x.3"), (4, "t", "x.7"), (12, "t", "z")]
        self.assertEqual(list(drift(old, new)), [])

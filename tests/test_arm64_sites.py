import struct
import unittest
from collections import Counter
from krlib.arm64_sites import classify, compare


def words(*values):
    return struct.pack("<%dI" % len(values), *values)


class Sites(unittest.TestCase):
    def test_fields(self):
        a = words(0x94000001, 0x90000001, 0x91000022, 0xf9400023, 0x58000000)
        b = words(0x97ffffff, 0xb0000001, 0x91000822, 0xf9400423, 0x58000020)
        counts, first = classify(a, b)
        self.assertEqual(counts, dict(branch=1, address=2, possible_offset=2))
        self.assertEqual(first["possible_offset"], 8)

    def test_other(self):
        a = words(0x94000000, 0x90000001, 0x91000022, 0xd2800020)
        b = words(0x14000000, 0x90000002, 0x91000422, 0xd2800040)
        self.assertEqual(classify(a, b), ({"other": 4}, {"other": 0}))
        with self.assertRaises(ValueError):
            classify(a, b[2:])

    def test_ambiguous_and_truncated(self):
        t = [(0, "t", "a.2"), (4, "t", "a.3"), (8, "t", "b"), (12, "T", "c"),
             (16, "t", "d"), (20, "d", "end")]
        stats = Counter()
        rows = list(compare(words(1, 2, 3, 4), words(8, 9, 3, 7), t, t, stats))
        self.assertEqual([r["symbol"] for r in rows], ["c"])
        self.assertEqual(stats, dict(ambiguous=1, raw_equal=1, different=1, with_other=1, outside=1))

    def test_branches_retained(self):
        t = [(0, "t", "work"), (4, "d", "end")]
        rows = list(compare(words(0x14000000), words(0x14000002), t, t, Counter()))
        self.assertEqual(rows[0]["changed_words"], 1)
        self.assertEqual(rows[0]["other"], 0)

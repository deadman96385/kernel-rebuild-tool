"""A duplicate table spelling needs both a unique anchor and exact pointers."""
from collections import defaultdict
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import unit_rodata


class AdjacentStrings(unittest.TestCase):
    def setUp(self):
        self.table = [(0, "t", "caller"), (8, "r", "choices"), (16, "r", "anchor"),
                      (20, "r", "choices"), (28, "r", "end")]
        self.addresses = defaultdict(set)
        for pos, kind, name in self.table:
            self.addresses[name].add(100+pos)
        self.raw = struct.pack("<IIIIIII", 0xe3000078, 0xe3400000, 128, 130, 42, 128, 130)+b"a\0b\0"
        self.pointers = {(4, 2): (("string", b"a"),), (8, 2): (("string", b"b"),)}
        self.module = SimpleNamespace(sections={".rodata": (struct.pack("<III", 42, 0, 0), self.pointers)})
        self.local = (".rodata", 0, 4)
        self.module.bodies = lambda: {(".text", "caller"): (
            struct.pack("<II", 0xe3000000, 0xe3400000), {(0, 43): (self.local,), (4, 44): (self.local,)})}
        self.entries = {(".rodata", 0, 0): ("anchor", 4), (".rodata", 0, 4): ("choices", 8)}
        self.tables = dict(anchor=dict(status="agree"), choices=dict(status="ambiguous"))

    def check(self):
        return unit_rodata.compare(self.module, self.entries, self.tables, {}, self.raw, 100,
                                   self.table, self.addresses, {"caller": dict(offset=0, size=8)})

    def test_local_only_and_reject_same_contents_at_other_address(self):
        proof, comparisons = self.check()
        self.assertEqual(proof["choices"]["address"], 120)
        self.assertEqual(comparisons["caller"]["status"], "agree")
        self.assertEqual(self.addresses["choices"], {108, 120})
        self.raw = struct.pack("<I", 0xe300006c)+self.raw[4:]
        self.assertEqual(self.check()[1]["caller"]["status"], "target-diff")
        self.local = ("external", "choices", 0)
        self.assertEqual(self.check()[1]["caller"]["status"], "unresolved")

    def test_wrong_anchor_pointer_or_string(self):
        raw = self.raw
        for offset in (16, 20, 24, 28, 30):
            self.raw = raw[:offset]+bytes([raw[offset]^1])+raw[offset+1:]
            self.assertFalse(self.check()[0])
        self.raw = raw
        self.tables["anchor"]["status"] = "code-diff"
        self.assertFalse(self.check()[0])

    def test_alias_extent_and_unsupported_pointer(self):
        table = self.table
        for pos in (16, 19, 20, 27):
            self.table = sorted(table+[(pos, "r", "extra")])
            self.assertFalse(self.check()[0])
        self.table = table
        self.pointers[4, 2] = (("external", "unrelated", 0),)
        self.assertFalse(self.check()[0])


if __name__ == "__main__":
    unittest.main()

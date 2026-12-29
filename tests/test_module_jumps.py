"""Private jump tables need an exact bounded dispatch, original operands and code targets."""
from collections import defaultdict
import struct
from types import SimpleNamespace
import unittest

from krlib import corpus_modules as cm, module_bodies as mb
from krlib.config import ConfigError


class PrivateJumpTests(unittest.TestCase):
    key = ".text", "dispatch@driver.c"

    def index(self, *, words=None, targets=(24, 28), start=64):
        idx = mb.Index.__new__(mb.Index)
        insns = [0xe3500001, 0x8a000004, 0xe28f1000, 0xe791f100, 0, 0, 0xe3a00003, 0xe3a00002]
        for n, value in (words or {}).items():
            insns[n] = value
        code = struct.pack("<8I", *insns)
        refs = {(16+4*i, 2): ((".text", 0, start+pos),) for i, pos in enumerate(targets)}
        names = {(16+4*i, 2): (("in-function", pos),) for i, pos in enumerate(targets)}
        idx.bodies, idx.named = {self.key: (code, refs)}, {self.key: (code, names)}
        idx.exec = {".text"}
        idx.module = SimpleNamespace(functions={self.key: [(start, len(code))]})
        idx.entries = {(".text", 0, start): (self.key[1], len(code))}
        idx.objects = defaultdict(list)
        idx.marks = {".text": {start: {"$a"}, start+16: {"$d"}, start+24: {"$a"}}}
        idx.positions = {".text": sorted(idx.marks[".text"])}
        return idx

    def verify(self, a, b, **kwargs):
        return mb.verify(a, b, self.key, object(), **kwargs)

    def test_opt_in_only(self):
        trial = dict(isolated_from="sdk", units="all", private_jumps=True)
        self.assertEqual(cm.probe_parent(trial), "sdk")
        for value in (False, 1, "yes"):
            self.assertRaises(ConfigError, cm.probe_parent, dict(trial, private_jumps=value))
        self.assertRaises(ConfigError, cm.probe_parent, dict(trial, units=["driver.c"]))
        a, b = self.index(), self.index()
        before = self.verify(a, b)
        self.assertEqual(before, {"status": "unresolved", "offset": 16, "relocation": 2})
        after = self.verify(a, b, private_jumps=True)
        self.assertEqual(after["status"], "agree")
        self.assertEqual(after["relocations"], [(16, 2, "+24"), (20, 2, "+28")])
        self.assertEqual(after["private_jump_table"], dict(offset=16, targets=[24, 28], default=28,
                                                            base_register=1, index_register=0))
        self.assertEqual(before, self.verify(a, b))

    def test_changing_either_binary_fails(self):
        for other in (self.index(words={7: 0xe3a00004}), self.index(targets=(28, 24))):
            self.assertNotEqual(self.verify(self.index(), other, private_jumps=True)["status"], "agree")
        a, b = self.index(), self.index()
        b.named[self.key][1][16, 2] = (("in-function", 28),)
        self.assertIsNone(mb.private_jump_table(a, b, self.key))
        self.assertIsNone(mb.private_jump_table(self.index(), self.index(start=128), self.key))

    def test_reject_unbounded_or_malformed_dispatch_even_if_identical(self):
        for change in ({0: 0xe3500002}, {0: 0xe3510001}, {1: 0x9a000004}, {1: 0x8a000005},
                       {1: 0x8a000001}, {2: 0xe28f1004}, {2: 0xe28f0000}, {3: 0xe791f080},
                       {3: 0xe791f102}, {3: 0x1791f100}, {4: 1}):
            with self.subTest(change=change):
                self.assertIsNone(mb.private_jump_table(self.index(words=change), self.index(words=change), self.key))

    def test_reject_wrong_slot_operand_landing_extent_or_mapping(self):
        for targets in ((24,), (16, 28), (26, 28), (24, 32), (24, 0)):
            idx = self.index(targets=targets)
            self.assertIsNone(mb.private_jump_table(idx, idx, self.key))
        for pos, tags in ((64, {"$d"}), (80, {"$a"}), (88, {"$t"}), (88, {"$a", "$d"})):
            a, b = self.index(), self.index()
            b.marks[".text"][pos] = tags
            self.assertIsNone(mb.private_jump_table(a, b, self.key))
        idx = self.index()
        idx.module.functions[self.key] = [(64, 36)]
        self.assertIsNone(mb.private_jump_table(idx, idx, self.key))
        idx = self.index()
        idx.bodies[self.key][1][16, 2] = ((".text", 0, 92),)
        self.assertIsNone(mb.private_jump_table(idx, idx, self.key))
        idx = self.index()
        for table in (idx.bodies, idx.named):
            table[self.key][1][24, 43] = (("external", "other", 0),)
        self.assertIsNone(mb.private_jump_table(idx, idx, self.key))

    def test_unqualified_symbol_not_eligible(self):
        self.key = ".text", "ordinary"
        idx = self.index()
        self.assertIsNone(mb.private_jump_table(idx, idx, self.key))

"""A private literal requires input ownership and two independent named anchors."""
from types import SimpleNamespace
import unittest

from krlib import corpus_constants, corpus_owners
from krlib.corpus_profile import Image


class HiddenConstant(unittest.TestCase):
    def setUp(self):
        self.images = []
        rule = dict(output=".rodata", linked_type="d")
        self.regions = {".rodata": rule}
        self.raw = b"AAAAirq\0BBBB"
        for origin, tag, letter in ((0x1000, "stock", "r"), (0x3000, "linked", "d")):
            self.images.append(Image(self.raw+b"irq\0", (origin, [(0, letter, "first"),
                                                                 (8, letter, "last"),
                                                                 (12, letter, "next")])))
            rule[tag] = origin, origin+16
        self.layout = corpus_owners.Layout()
        self.claims = corpus_owners.Claims()
        self.layout.files["unit.c"] = self.claims.files["unit.c"] = 1
        self.target = ".rodata", 0, 4
        self.entries = {(".rodata", 0, 0): ("first", 4), self.target: (".L.str.3", 4),
                        (".rodata", 0, 8): ("last", 4)}
        for loc, (label, size) in self.entries.items():
            self.claims[loc] = "unit.c", label, size
            if loc != self.target:
                self.layout.add("unit.c", label, ".rodata", 0x3000+loc[2], size, 1)
        self.layout[".rodata", 0x3000] = "first", 4, 0x3008, "last", 4
        self.layout[".rodata", 0x3008] = "last", 4, 0x300c, "next", 4
        self.module = SimpleNamespace(sections={".rodata": (self.raw, {})})

    def resolve(self):
        return corpus_constants.anchored(self.module, self.entries, self.target, self.images,
                                          self.regions, self.layout, self.claims)

    def test_second_copy_cannot_select_a_different_address(self):
        proof = self.resolve()
        self.assertEqual((proof["stock"], proof["linked"]), (0x1004, 0x3004))
        self.assertEqual(proof["interval"], [4, 8])
        self.images[0].data = self.raw.replace(b"irq", b"bad")+b"irq\0"
        self.assertIsNone(self.resolve())

    def test_wrong_second_anchor_or_only_one_anchor(self):
        self.images[0].addresses["last"] = {0x100c}
        self.assertIsNone(self.resolve())
        self.entries.pop((".rodata", 0, 8))
        self.assertIsNone(self.resolve())

    def test_conflicting_ownership_or_unsupported_relocation(self):
        self.claims[self.target] = "another.c", ".L.str.3", 4
        self.assertIsNone(self.resolve())
        self.claims[self.target] = "unit.c", ".L.str.3", 4
        self.module.sections[".rodata"][1][4, 2] = [("external", "first", 0)]
        self.assertIsNone(self.resolve())

    def test_overlap_alias_and_mismatched_input_size(self):
        self.entries[".rodata", 0, 5] = "overlap", 2
        self.assertIsNone(self.resolve())
        self.entries.pop((".rodata", 0, 5))
        self.images[0].bases.pop("first")
        self.assertIsNone(self.resolve())
        self.images[0].bases["first"] = ("r", 8)
        self.claims[self.target] = "unit.c", ".L.str.3", 3
        self.assertIsNone(self.resolve())

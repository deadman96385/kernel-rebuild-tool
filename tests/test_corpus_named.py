"""Named rodata may be followed by unlabelled input from another object."""
import struct
from types import SimpleNamespace
import unittest

from krlib import corpus_constants, corpus_owners
from krlib.corpus_profile import Image


class NamedConstant(unittest.TestCase):
    def setUp(self):
        self.images = []
        self.region = dict(output=".rodata", linked_type="d")
        for origin, tag, letter in ((0x1000, "stock", "r"), (0x3000, "linked", "d")):
            data = b"text"+struct.pack("<I", origin)+b"data"+b"tailmore"+b"next"+bytes(16)
            self.images.append(Image(data, (origin, [(0, "t", "handler"), (4, letter, "ops"),
                                                      (20, letter, "peer"), (24, letter, "other")])))
            self.region[tag] = origin+4, origin+len(data)
        self.layout = corpus_owners.Layout()
        self.layout.add("unit.c", "ops", ".rodata", 0x3004, 8, 1)
        self.layout[".rodata", 0x3004] = "ops", 8, 0x3014, "peer", 4
        self.claims = corpus_owners.Claims()
        self.target = ".rodata", 0, 0
        self.claims[self.target] = "unit.c", "ops", 8
        self.layout.files["unit.c"] = self.claims.files["unit.c"] = 1
        self.entries = {self.target: ("ops", 8)}
        self.module = SimpleNamespace(
            imports={"handler"}, functions={},
            sections={".rodata": (bytes(4)+b"data", {(0, 2): [("external", "handler", 0)]})})

    def resolve(self):
        return corpus_constants.named(self.module, self.entries, self.target, self.images,
                                      {".rodata": self.region}, self.layout, self.claims)

    def test_exact_relocated_match_excludes_the_following_bytes(self):
        self.images[0].data = self.images[0].data.replace(b"tailmore", b"untested")
        proof = self.resolve()
        self.assertEqual((proof["stock"], proof["linked"]), (0x1004, 0x3004))
        self.assertEqual(proof["pointers"], [(0, "function", "handler")])
        self.assertEqual((proof["next_object"], proof["next_distance"]), ("peer", 16))

    def test_ambiguous_copy_even_at_another_unlabelled_start(self):
        data = self.images[0].data
        self.images[0].data = data[:24]+data[4:12]+data[32:]
        self.assertIsNone(self.resolve())

    def test_unknown_target_wrong_pointer_or_scalar(self):
        for pos in (4, 8):
            image = self.images[1]
            old = image.data
            image.data = old[:pos]+bytes([old[pos] ^ 1])+old[pos+1:]
            self.assertIsNone(self.resolve())
            image.data = old
        self.module.imports.clear()
        self.assertIsNone(self.resolve())

    def test_mismatched_owner_or_next_boundary(self):
        self.claims.files["unit.c"] += 1
        self.assertIsNone(self.resolve())
        self.claims.files["unit.c"] -= 1
        self.layout.files["unit.c"] += 1
        self.assertIsNone(self.resolve())
        self.layout.files["unit.c"] -= 1
        self.images[0].addresses["peer"] = {0x1018}
        self.assertIsNone(self.resolve())

    def test_aliased_site_or_bad_elf_extent(self):
        self.images[0].bases.pop("ops")
        self.assertIsNone(self.resolve())
        self.images[0].bases["ops"] = ("r", 16)
        self.layout.owners["unit.c", "ops"] = [(".rodata", 0x3004, 16)]
        self.assertIsNone(self.resolve())

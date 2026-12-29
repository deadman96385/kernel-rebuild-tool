"""Nested private labels must never be guessed from their consumer."""
from collections import defaultdict
from types import SimpleNamespace
import struct
import unittest
from unittest.mock import patch

from krlib import corpus_nested as nested, corpus_owners


class Nested(unittest.TestCase):
    def setUp(self):
        self.child, self.parent = (".rodata", 0, 0), (".data", 0, 0)
        self.entries = {self.child: ("products", 8), self.parent: ("driver", 4)}
        self.owner = "unit.c"
        self.layout = corpus_owners.Layout()
        self.claims = corpus_owners.Claims()
        self.layout.files[self.owner] = self.claims.files[self.owner] = 1
        self.claims[self.child] = self.owner, "products", 8
        self.layout.add(self.owner, "products", ".rodata", 8, 8, 1)
        self.layout[".rodata", 8] = ("products", 8, 16)
        self.regions = {".rodata": dict(stock=(0, 16), linked=(0, 16), linked_type="d")}
        self.module = SimpleNamespace(imports={"target"}, sections={
            ".rodata": (b"real"+bytes(4), {(4, 2): [("external", "target", 0)]}),
            ".data": (bytes(4), {(0, 2): [self.child]})})
        self.images = []
        for site, kind in ((0, "r"), (8, "d")):
            data = bytearray(20)
            data[site:site+8] = b"real"+struct.pack("<I", 24)
            struct.pack_into("<I", data, 16, site)
            self.images.append(SimpleNamespace(
                origin=0, data=data, bases={"driver": ("d", 4)},
                repeated_sites={("products", n): (kind, 8) for n in (0, 8)},
                addresses={"products": {0, 8}, "driver": {16}, "target": {24}}))

    def resolve(self):
        with patch.object(nested, "Module", return_value=self.module), \
                patch.object(corpus_owners, "inputs", return_value=self.claims):
            return nested.nested(None, self.owner, self.entries, {self.parent}, self.images,
                                 self.regions, self.layout, defaultdict(list))

    def test_relocated_object_and_parent(self):
        valid, details = self.resolve()
        self.assertEqual(valid, {self.parent: ("driver", 4)})
        child, = details[self.parent]["children"]
        self.assertEqual((child["stock"], child["linked"], child["checked_targets"]), (0, 8, ["target"]))
        self.assertEqual(self.images[0].addresses["products"], {0, 8})
        self.assertEqual(self.entries[self.child][0], "products")
        self.images[0].data[16] = 8
        self.assertFalse(self.resolve()[0])

    def test_reject_duplicate_even_if_pointer_selects_one(self):
        stock = self.images[0]
        stock.data[8:16] = stock.data[:8]
        self.assertFalse(self.resolve()[0])

    def test_reject_wrong_child_pointer_or_content(self):
        linked = self.images[1]
        for pos in (8, 12):
            linked.data[pos] ^= 1
            self.assertFalse(self.resolve()[0])
            linked.data[pos] ^= 1

    def test_reject_wrong_linked_owner_or_alias(self):
        self.layout.files[self.owner] += 1
        self.assertFalse(self.resolve()[0])
        self.layout.files[self.owner] -= 1
        self.images[1].repeated_sites.clear()
        self.assertFalse(self.resolve()[0])

    def test_callback_requires_same_input_and_verified_extent(self):
        target = (".text", 0, 24)
        entries = {target: ("start", 8)}
        item = dict(owner=self.owner, input_offset=24, stock=dict(offset=8, size=8),
                    linked=dict(offset=0, size=8))
        key = self.owner, "start"
        matches = {key: [item]}
        def resolve():
            return nested.callback(matches, self.owner, target, entries, self.images)
        self.assertEqual(resolve()["stock"], 8)
        item["input_offset"] += 4
        self.assertIsNone(resolve())
        item["input_offset"] -= 4
        item["linked"]["size"] += 4
        self.assertIsNone(resolve())
        item["linked"]["size"] -= 4
        matches[key].append(item)
        self.assertIsNone(resolve())

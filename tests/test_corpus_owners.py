"""Private object identities and callback pointers are independent of caller code."""
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_owners as owners, corpus_profile as profile
from krlib.config import ConfigError


class Owners(unittest.TestCase):
    def setUp(self):
        self.table = [(0, "d", "state"), (4, "d", "before"), (8, "d", "state"),
                      (12, "d", "after"), (16, "d", "end")]
        self.images = [profile.Image(b"dataaaaaaaaaaaaa", (base, self.table)) for base in (100, 200)]
        self.regions = {".data": dict(stock=(100, 116), linked=(200, 216), output=".data", linked_type="d")}
        self.target = (".data", 0, 0)
        self.claims = {self.target: ("unit.c", "state", 4)}
        self.module = SimpleNamespace(sections={".data": (b"aaaa", {})}, imports=set())
        layout = self.layout = owners.Layout()
        layout.files["unit.c"] = 1
        layout.add("unit.c", "state", ".data", 208, 4, 1)
        for (pos, _, name), (end, _, other) in zip(self.table, self.table[1:]):
            layout[".data", 200+pos] = name, end-pos, 200+end, other, 4
            layout.previous[".data", 200+end] = 200+pos

    def check(self):
        return owners.verify(self.module, {self.target: ("state", 4)}, self.target,
                             self.images, self.regions, self.layout, self.claims)

    def test_two_independent_addresses_without_changing_global_names(self):
        proof = self.check()
        self.assertEqual(proof["sequence"], ["before", "state", "after"])
        self.assertEqual((proof["stock"], proof["linked"]), (108, 208))
        self.assertEqual(self.images[0].addresses["state"], {100, 108})
        self.assertNotIn("state", self.images[0].bases)

    def test_wrong_owner_duplicate_or_unrelated_section(self):
        for owner in (None, "wrong.c"):
            self.claims[self.target] = owner, "state", 4
            self.assertFalse(self.check())
        self.claims[self.target] = "unit.c", "state", 4
        self.layout.files["unit.c"] += 1
        self.assertFalse(self.check())
        self.layout.files["unit.c"] = 1
        self.layout.add("unit.c", "state", ".data", 200, 4, 1)
        self.assertFalse(self.check())
        self.layout.owners["unit.c", "state"] = [(".bss", 208, 4)]
        self.assertFalse(self.check())

    def test_changed_contents_wrong_neighbor_and_alias(self):
        self.images[0].data = b"dataaaaaxaaaaaaa"
        self.assertFalse(self.check())
        for extra in ([(8, "d", "also")], [(10, "d", "extra")], [(14, "d", "after")]):
            self.images[0] = profile.Image(b"dataaaaaaaaaaaaa", (100, sorted(self.table+extra)))
            self.assertFalse(self.check())
        self.images[0] = profile.Image(b"dataaaaaaaaaaaaa", (100, self.table))
        del self.layout.previous[".data", 208]
        self.assertFalse(self.check())

    def test_full_pointer_verification(self):
        self.module.sections[".data"] = bytes(4), {(0, 2): (("external", "before", 0),)}
        self.module.imports.add("before")
        for im in self.images:
            im.data = b"dataaaaa"+struct.pack("<I", im.origin+4)+b"aaaa"
        self.assertTrue(self.check())
        self.images[1].data = b"dataaaaa"+struct.pack("<I", 104)+b"aaaa"
        self.assertFalse(self.check())

    def test_no_order_based_assignment_within_identical_run(self):
        self.layout[".data", 212] = "state", 4, 216, "end", 4
        self.assertFalse(self.check())


class Callback(unittest.TestCase):
    def setUp(self):
        self.layout = owners.Layout()
        self.layout.files["unit.c"] = 1
        self.layout.functions["unit.c", "show"] = [(".text", 208, 8)]
        self.layout.starts[".text", 208] = 1
        self.target = (".text", 0, 0)
        self.claims = {self.target: ("unit.c", "show", 8)}
        self.obj = SimpleNamespace(sections={".text": (b"bodytest", {})},
                                   functions={(".text", "show"): [(0, 8)]})
        def image(base, size):
            table = [(0, "T", "_stext"), (4, "t", "open"), (8, "t", "show"),
                     (8+size, "t", "close"), (12+size, "T", "_etext")]
            return profile.Image(b"12345678body"+bytes(size), (base, table))
        self.stock, self.linked = image(100, 12), image(200, 8)

    def check(self):
        return owners.entry(self.obj, {self.target: ("show", 8)}, self.target,
                            (self.stock, self.linked), self.layout, self.claims)

    def test_pointer_and_body_are_distinct(self):
        pair = self.check()
        self.assertEqual((pair["stock_extent"], pair["linked_extent"]), (12, 8))
        ref = dict(source="unit.c", symbol="open", section=".text", target="show",
                   proof="callback entry only", callback_entry=json.dumps(pair))
        with self.assertRaises(ConfigError):
            profile.callback_rows(self.stock, {"x": [ref]})
        self.stock.rows[4]["status"] = "linked-verified"
        rows, count, remaining = profile.callback_rows(self.stock, {"x": [ref], "y": [ref]})
        self.assertEqual((len(rows), count, remaining), (2, 1, 1))
        self.assertEqual(self.stock.rows[8]["status"], "open")
        self.assertEqual(self.stock.rows[8]["referenced_by"], "open")
        self.assertEqual(rows[0]["target_size"], 12)
        ref["callback_entry"] = json.dumps(dict(pair, stock=112))
        with self.assertRaises(ConfigError):
            profile.callback_rows(self.stock, {"x": [ref]})

    def test_entry_requires_full_linked_identity(self):
        self.layout.starts[".text", 208] += 1
        self.assertFalse(self.check())
        self.layout.starts[".text", 208] = 1
        self.obj.sections[".text"] = b"bodytest", {(0, 28): (("external", "fn", -8),)}
        self.assertFalse(self.check())
        self.obj.sections[".text"] = b"bodytest", {}
        self.stock.text_before[108] = "another"
        self.assertFalse(self.check())
        self.stock.text_before[108] = "open"
        self.stock.data = bytes(len(self.stock.data))
        self.assertFalse(self.check())

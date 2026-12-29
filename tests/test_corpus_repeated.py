"""Distinct STT_FILE occurrences and repeated data neighbors in offline ARM images."""
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_locals, corpus_owners
from krlib.corpus_profile import Image


class CallbackOwner(unittest.TestCase):
    def setUp(self):
        self.target = (".text", 0, 4)
        self.claims = corpus_owners.Claims()
        self.claims.files["core.c"] = 1
        self.layout = corpus_owners.Layout()
        self.layout.files["core.c"] = 3
        self.entries = {}
        self.module = SimpleNamespace(sections={".text": (b"leftbodytail", {})}, functions={})
        for pos, name in ((0, "open"), (4, "show"), (8, "release")):
            loc = ".text", 0, pos
            self.entries[loc] = name, 4
            self.claims[loc] = "core.c", name, 4
            self.module.functions[".text", name] = [(pos, 4)]
            self.layout.functions["core.c", name] = [(".text", 204+pos, 4)]
            self.layout.starts[".text", 204+pos] = 1
            self.layout.file_blocks[".text", 204+pos] = 2
        self.images = []
        for base in (100, 200):
            extra = 4 if base == 100 else 0
            blob = b"headleftbody"+bytes(extra)+b"tail"
            table = [(0, "T", "_stext"), (4, "t", "open"), (8, "t", "show"),
                     (12+extra, "t", "release"), (16+extra, "T", "_etext")]
            self.images.append(Image(blob, (base, table)))

    def check(self):
        return corpus_owners.entry(self.module, self.entries, self.target, self.images,
                                   self.layout, self.claims)

    def test_siblings_prove_owner_only(self):
        proof = self.check()
        self.assertEqual(proof["owner_peers"], [("open", -4, 4), ("release", 4, 4)])
        self.assertEqual((proof["stock_extent"], proof["linked_extent"]), (8, 4))
        self.assertEqual(self.images[0].rows[8]["status"], "open")
        self.images[0].data = bytes(20)
        self.assertFalse(self.check())

    def test_split_block_alias_duplicate_file_or_duplicate_function(self):
        key = ".text", 212
        self.layout.file_blocks[key] = 3
        self.assertFalse(self.check())
        self.layout.file_blocks[key] = 2
        self.layout.starts[key] += 1
        self.assertFalse(self.check())
        self.layout.starts[key] -= 1
        self.claims.files["core.c"] += 1
        self.assertFalse(self.check())
        self.claims.files["core.c"] -= 1
        self.layout.functions["core.c", "release"].append((".text", 240, 4))
        self.assertFalse(self.check())

    def test_missing_peer_wrong_section_distance_or_size(self):
        key = "core.c", "release"
        for site in [(".init.text", 212, 4), (".text", 216, 4), (".text", 212, 8)]:
            self.layout.functions[key] = [site]
            self.assertFalse(self.check())
        self.layout.functions[key] = [(".text", 212, 4)]
        del self.entries[".text", 0, 8]
        self.assertFalse(self.check())


class Successor(unittest.TestCase):
    def setUp(self):
        self.table = [(0, "D", "next"), (4, "D", "state"), (12, "D", "next"),
                      (16, "D", "tail"), (20, "D", "end")]
        self.blob = b"xxxxabcd"+bytes(4)+b"efghtail"
        self.images = tuple(Image(self.blob, (base, self.table)) for base in (100, 200))
        self.regions = {".data": dict(stock=(100, 120), linked=(200, 220), output=".data", linked_type="d")}
        self.layout = {(".data", 204): ("state", 4, 212, "next", 4),
                       (".data", 212): ("next", 4, 216, "tail", 4)}

    def check(self, terminal, refs=None):
        target = ".data", 0, 0
        entries = {target: ("state", 4)}
        if not terminal:
            entries[".data", 0, 8] = "next", 4
        module = SimpleNamespace(sections={".data": (self.blob[4:8 if terminal else 16], refs or {})},
                                 imports=set())
        return corpus_locals.bindings(module, entries, [target], self.images,
                                      [im.bases for im in self.images], self.regions, {}, self.layout)

    def test_repeated_neighbor_is_scoped_and_still_needs_full_table(self):
        for terminal in (True, False):
            self.assertTrue(self.check(terminal))
            self.assertEqual(self.images[0].addresses["next"], {100, 112})
            self.assertFalse(self.check(terminal, {(0, 2): (("external", "unknown", 0),)}))
            for p in range(4, 12):
                self.images[0].data = self.blob[:p]+b"Z"+self.blob[p+1:]
                self.assertFalse(self.check(terminal))
            self.images[0].data = self.blob
        self.assertFalse(self.check(False, {(4, 2): (("external", "unknown", 0),)}))

    def test_no_alias_interior_or_wrong_output_extent(self):
        for record in ((12, "D", "alias"), (13, "D", "inside"), (11, "D", "moved")):
            left = Image(self.blob, (100, sorted(self.table+[record])))
            self.images = left, self.images[1]
            for terminal in (True, False):
                self.assertFalse(self.check(terminal))
        self.images = Image(self.blob, (100, self.table)), self.images[1]
        for item in [("next", 4, 220, "later", 4), ("next", 3, 216, "tail", 4), None]:
            self.layout[".data", 212] = item
            for terminal in (True, False):
                self.assertFalse(self.check(terminal))


if __name__ == "__main__":
    unittest.main()

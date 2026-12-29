"""Check ARM data attribution independently of the calling instructions."""
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_constants, corpus_extents, corpus_locals
from krlib.corpus_profile import Image


class Spacing(unittest.TestCase):
    def setUp(self):
        table = [(0, "D", "begin"), (4, "D", "state"), (8, "D", "next"), (12, "D", "end")]
        self.images = [Image(b"1234abcd5678", (base, table)) for base in (100, 200)]
        self.module = SimpleNamespace(sections={".data": (b"abcd5678", {})}, imports=set())
        self.target = (".data", 0, 0)
        self.entries = {self.target: ("state", 1), (".data", 0, 4): ("next", 4)}
        self.regions = {".data": dict(stock=(100, 112), linked=(200, 212), output=".data", linked_type="d")}
        self.layout = {(".data", 204): ("state", 1, 208, "next", 4)}

    def check(self):
        details = {}
        result = corpus_locals.bindings(self.module, self.entries, [self.target], self.images,
                                        [im.bases for im in self.images], self.regions, details, self.layout)
        if result:
            self.assertEqual(details[self.target]["next_offset"], 4)
            self.assertEqual(result[self.target], ("state", 1))
        return result

    def test_two_named_neighbors_and_both_sizes_required(self):
        self.assertTrue(self.check())
        for layout in [("state", 2, 208, "next", 4), ("state", 1, 208, "next", 1),
                       ("state", 1, 208, "wrong", 4), ("state", 1, 207, "next", 4)]:
            self.layout[".data", 204] = layout
            self.assertFalse(self.check())

    def test_object_and_intervening_bytes_must_match(self):
        for blob in (b"Xbcd5678", b"aXcd5678"):
            self.module.sections[".data"] = (blob, {})
            self.assertFalse(self.check())
        self.module.sections[".data"] = (b"abcd5678", {(0, 2): (("external", "x", 0),)})
        self.assertFalse(self.check())

    def test_duplicate_and_missing_neighbors(self):
        self.images[0].addresses["next"].add(2000)
        self.assertFalse(self.check())
        self.images[0].addresses["next"].remove(2000)
        del self.entries[".data", 0, 4]
        self.assertFalse(self.check())


class Terminal(unittest.TestCase):
    def setUp(self):
        table = [(0, "D", "_sdata"), (4, "D", "limit"), (12, "D", "other"), (16, "D", "_edata")]
        self.data = b"testabcd"+bytes(4)+b"next"
        self.images = [Image(self.data, (base, table)) for base in (100, 200)]
        self.region = {".data": dict(stock=(100, 116), linked=(200, 216), output=".data", linked_type="d")}
        self.layout = {(".data", 204): ("limit", 4, 212, "other", 4)}
        self.target = (".data", 0, 0)
        self.entries = {self.target: ("limit", 4)}
        self.module = SimpleNamespace(sections={".data": (b"abcd", {})}, imports=set())

    def check(self):
        details = {}
        result = corpus_locals.bindings(self.module, self.entries, [self.target], self.images,
                                        [im.bases for im in self.images], self.region, details, self.layout)
        if result:
            self.assertEqual(result[self.target], ("limit", 4))
            self.assertEqual(details[self.target], dict(region=".data", next_object="other", self_pointers="",
                                                        next_size=4, next_distance=8))
        return result

    def test_terminal_is_not_an_extension_of_the_input(self):
        self.assertTrue(self.check())
        self.module.sections[".data"] = b"abcd\0", {}
        self.assertFalse(self.check())
        self.module.sections[".data"] = b"abcd", {}
        for field, changed in enumerate(("different", 3, 211, "unknown", 5)):
            pair = list(("limit", 4, 212, "other", 4))
            pair[field] = changed
            self.layout[".data", 204] = tuple(pair)
            self.assertFalse(self.check())

    def test_changed_object_gap_or_region_rejected(self):
        for im in self.images:
            for offset in range(4, 12):
                im.data = self.data[:offset]+b"X"+self.data[offset+1:]
                self.assertFalse(self.check())
            im.data = self.data
        self.region[".data"]["linked"] = (200, 215)
        self.assertFalse(self.check())

    def test_nobits_intersection_requires_common_elf_anchors(self):
        names = [(4, "b", "first"), (8, "B", "limit"), (16, "b", "other"), (20, "b", "last"),
                 (24, "b", "boundary"), (200, "T", "vector")]
        left = Image(b"code", (100, names))
        right = Image(b"code", (200, [(4, "B", "__bss_start")]+[(n+4, k, v) for n, k, v in names[:-1]]
                                    +[(32, "B", "__bss_stop")]))
        layout = {(".bss", 208): ("first", 4, 212, "limit", 4),
                  (".bss", 212): ("limit", 4, 220, "other", 4),
                  (".bss", 224): ("last", 4, 228, "boundary", 4)}
        images = left, right
        window = corpus_extents.bss_window(images, layout)
        self.assertEqual(window["stock"], (104, 120))
        self.assertEqual(window["linked"], (208, 224))
        obj = SimpleNamespace(sections={".bss": (b"", {("size", 0): 4})})
        t = (".bss", 0, 0)
        def attempt():
            return corpus_extents.terminal(obj, {t: ("limit", 4)}, t, images, {".bss": window}, layout)
        self.assertTrue(attempt())
        obj.sections[".bss"] = b"", {("size", 0): 3}
        self.assertFalse(attempt())
        del layout[".bss", 224]
        self.assertIsNone(corpus_extents.bss_window(images, layout))
        self.assertEqual(corpus_extents.bss_labels([(4, "B", "a"), (5, "T", "b"), (6, "b", "c")], 4), ["a"])


class Repeated(unittest.TestCase):
    def setUp(self):
        self.table = [(0, "D", "begin"), (4, "d", "local"), (8, "d", "before"),
                      (12, "d", "local"), (16, "d", "after"), (20, "d", "end")]
        self.data = b"xxxxsameABCDsameEFGH"
        self.images = [Image(self.data, (o, self.table)) for o in (100, 200)]
        self.regions = {".data": dict(stock=(100, 120), linked=(200, 220), output=".data", linked_type="d")}
        self.layout = {(".data", 208): ("before", 4, 212, "local", 4),
                       (".data", 212): ("local", 4, 216, "after", 4),
                       (".data", 216): ("after", 4, 220, "end", 1)}
        self.module = SimpleNamespace(sections={".data": (self.data[8:], {})})
        self.target = (".data", 0, 4)
        self.entries = {(".data", 0, 0): ("before", 4), self.target: ("local", 4),
                        (".data", 0, 8): ("after", 4)}

    def match(self):
        return corpus_extents.repeated(self.module, self.entries, self.target, self.images,
                                       self.regions, self.layout)

    def test_scope_and_anchors(self):
        pair = self.match()
        self.assertEqual((pair["stock"], pair["linked"]), (112, 212))
        self.assertEqual([a["delta"] for a in pair["anchors"]], [-4, 4])
        self.assertEqual(self.images[0].addresses["local"], {104, 112})
        self.assertNotIn("local", self.images[0].bases)
        self.entries = {self.target: ("local", 4)}
        self.assertFalse(self.match())

    def test_no_ambiguous_or_unverified_extent(self):
        for site in list(self.layout):
            record = self.layout.pop(site)
            self.assertFalse(self.match())
            self.layout[site] = record
        self.images[0] = Image(self.data, (100, sorted(self.table+[(12, "d", "alias")])))
        self.assertFalse(self.match())
        self.images[0] = Image(self.data, (100, sorted(self.table+[(14, "d", "interior")])))
        self.assertFalse(self.match())

    def test_no_conflicting_anchors_or_changed_data(self):
        self.images[0].addresses["after"] = {108}
        self.assertFalse(self.match())
        self.images[0].addresses["after"] = {116}
        self.images[1].data = self.data[:12]+b"X"+self.data[13:]
        self.assertFalse(self.match())
        self.images[1].data = self.data
        self.module.sections[".data"] = self.data[8:], {(4, 2): (("external", "fn", 0),)}
        self.assertFalse(self.match())


class Constants(unittest.TestCase):
    def locate(self, data, obj, pointers):
        im = Image(data, (100, [(0, "T", "handler"), (4, "R", "entries"), (len(data), "R", "end")]))
        return corpus_constants.locate(im, (104, 100+len(data)), obj, pointers)

    def test_exact_unique_copy(self):
        self.assertEqual(self.locate(b"codeabcd", b"abcd", {}), (104, []))
        self.assertIsNone(self.locate(b"codeabcdabcd", b"abcd", {}))
        self.assertIsNone(self.locate(b"codeabcd", b"abce", {}))

    def test_every_string_and_function_pointer(self):
        targets = {0: ("string", b"A"), 4: ("string", b"B"), 8: ("function", "handler")}
        def check(first=104, second=106, callback=100, marker=7, copies=1):
            data = b"codeA\0B\0" + struct.pack("<IIII", first, second, callback, marker)*copies
            return self.locate(data, struct.pack("<IIII", 0, 0, 0, 7), targets)
        self.assertEqual(check()[0], 108)
        self.assertIsNone(check(first=106))
        self.assertIsNone(check(second=104))
        self.assertIsNone(check(callback=104))
        self.assertIsNone(check(marker=8))
        self.assertIsNone(check(copies=2))

    def test_only_compiler_constants_with_independent_contents(self):
        images = [Image(bytes(4)+b"data", (base, [])) for base in (100, 200)]
        rule = {".rodata": dict(stock=(104, 108), linked=(204, 208))}
        t = (".rodata", 0, 0)
        obj = SimpleNamespace(sections={".rodata": (b"data", {})})
        def attempt(label):
            return corpus_constants.resolve(obj, {t: (label, 4)}, t, images, rule)
        self.assertEqual(attempt(".Lswitch.table.example")["linked"], 204)
        self.assertFalse(attempt("unknown"))
        images[0].data = bytes(8)
        self.assertFalse(attempt(".Lswitch.table.example"))

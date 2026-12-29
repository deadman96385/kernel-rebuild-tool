"""A caller cannot provide evidence for the base it references."""
from collections import defaultdict
from types import SimpleNamespace
import unittest

from krlib import corpus_locals as local
from krlib.corpus_profile import Image


class LocalBases(unittest.TestCase):
    def setUp(self):
        self.left = Image(b"tempdata" + bytes(8), (0x1000, [
            (0, "T", "callback"), (4, "d", "cfg"), (8, "B", "state"), (16, "B", "end")]))
        self.right = Image(b"tempdata" + bytes(8), (0x3000, [
            (0, "T", "callback"), (4, "d", "cfg"), (8, "B", "state"), (16, "B", "end")]))
        self.obj = SimpleNamespace(sections={".text": (b"temp", {}), ".bss": (b"", {("size", 0): 8}),
                                             ".data": (b"data", {})}, imports=set(),
                                   functions={(".text", "callback"): [(0, 4)]})
        self.entries = {(".bss", 0, 0): ("state", 8), (".data", 0, 0): ("cfg", 4),
                        (".text", 0, 0): ("callback", 4)}
        self.symbols = dict(callback=("t", 4), cfg=("d", 4), state=("b", 8))

    def bases(self, **other):
        return local.bindings(self.obj, self.entries, self.entries,
                              [self.left, self.right], [self.symbols, dict(self.symbols, **other)])

    def test_independent_extents_and_targets(self):
        self.assertEqual(self.bases(), self.entries)
        for key, (sym, length) in self.entries.items():
            self.assertNotIn(key, self.bases(**{sym: (self.symbols[sym][0], length + 4)}))
            self.assertNotIn(key, self.bases(**{sym: ("x", length)}))
        self.right.data = b"tempData" + bytes(8)
        self.assertNotIn((".data", 0, 0), self.bases())
        self.obj.functions.clear()
        self.obj.sections[".bss"] = (b"", {("size", 0): 4})
        self.assertFalse(self.bases())

    def test_aliased_and_repeated_symbols(self):
        table = [(0, "B", "state"), (0, "B", "alias"), (4, "B", "many"), (8, "B", "many"),
                 (12, "B", "ok"), (16, "B", "end")]
        info = SimpleNamespace(addresses=defaultdict(set))
        for off, _, name in table:
            info.addresses[name].add(off)
        self.assertEqual(local.index(info, table), {"ok": ("b", 4)})

    def test_only_exact_mov_targets(self):
        t = (".bss", 0, 0)
        refs = {(0, 43): (t,), (4, 44): (t,), (8, 43): ((".bss", 0, 4),),
                (12, 2): (t,), (16, 44): (t, t)}
        (_, fixed), used = local.rewrite((b"", refs), self.entries)
        self.assertEqual(used, {t})
        self.assertEqual(fixed[0, 43], (("external", "state", 0),))
        self.assertEqual(fixed[4, 44], fixed[0, 43])
        for key in [(8, 43), (12, 2), (16, 44)]:
            self.assertEqual(fixed[key], refs[key])
        self.assertEqual(refs[0, 43], (t,))

"""Section evidence cannot be substituted for the actual bytes or pointers."""
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_data, corpus_locals
from krlib.corpus_profile import Image


class Data(unittest.TestCase):
    def test_writable_output_requires_both_anchors_and_full_table(self):
        def sample(origin, kind):
            return Image(bytes(4)+b"cfg\0"+bytes(12), (origin, [
                (0, kind, "__start_rodata"), (4, kind, "item"),
                (8, kind, "__start_data_ro_after_init"), (12, kind, "__end_data_ro_after_init"),
                (16, kind, "__end_rodata")]))
        a, b = sample(100, "r"), sample(200, "d")
        obj = SimpleNamespace(sections={".rodata": (b"cfg\0", {})}, imports=set())
        entries = {(".rodata", 0, 0): ("item", 4)}

        def check(start=200, flags=3):
            output = {".rodata": dict(start=start, end=216, flags=flags)}
            regions = corpus_data.regions(a, b, output)
            return corpus_locals.bindings(obj, entries, entries, (a, b), (a.bases, b.bases), regions)
        self.assertEqual(check(), entries)
        self.assertFalse(check(205))
        self.assertFalse(check(flags=2))
        obj.sections[".rodata"] = b"cfG\0", {}
        self.assertFalse(check())
        obj.sections[".rodata"] = b"cfg\0", {}
        a.addresses["__end_rodata"].add(120)
        self.assertFalse(check())

    def test_self_pointer_must_relocate_exactly(self):
        def sample(origin, delta):
            return Image(bytes(4)+struct.pack("<II", origin+4+delta, 7)+bytes(4),
                         (origin, [(0, "D", "_sdata"), (4, "D", "state"), (12, "D", "_edata")]))
        a, b = sample(100, 4), sample(200, 4)
        refs = {(0, 2): ((".data", 0, 4),)}
        data = struct.pack("<II", 0, 7)
        obj = SimpleNamespace(sections={".data": (data, refs)}, imports=set())
        entries = {(".data", 0, 0): ("state", 8)}

        def check(second):
            output = {".data": dict(start=200, end=212, flags=3)}
            regions = corpus_data.regions(a, second, output)
            return corpus_locals.bindings(obj, entries, entries, (a, second), (a.bases, second.bases), regions)
        self.assertEqual(check(b), entries)
        self.assertEqual(obj.sections[".data"], (data, refs))
        self.assertFalse(check(sample(200, 1)))
        for delta in (8, 12, -1):
            refs[0, 2] = ((".data", 0, delta),)
            self.assertFalse(check(b))
        refs[0, 2] = ((".data", 0, 4),)
        obj.sections[".data"] = struct.pack("<II", 0, 8), refs
        self.assertFalse(check(b))
        refs[0, 43] = ((".data", 0, 4),)
        self.assertIs(corpus_data.relocate_self(obj, entries, {"state"}, a)[0], obj)

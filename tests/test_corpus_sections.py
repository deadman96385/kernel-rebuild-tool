"""A different call distance is only a lead until a real relocated object passes."""
from pathlib import Path
from types import SimpleNamespace
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib.corpus_sections import branches, callback_entries
from krlib.corpus_profile import Image


def word(n):
    return struct.pack("<I", n)


class Branches(unittest.TestCase):
    def test_callback_entry_with_different_body_extent(self):
        caller = word(0xe3000000)+word(0xe3400000)+word(0xe5810000)+word(0xe12fff1e)
        entry = word(0xe92d4010)
        table = [(0, "T", "init"), (16, "t", "cb"), (24, "D", "end")]
        stock = word(0xe3010010)+caller[4:]+entry+word(0xe8bd8010)

        def check(image=stock, names=table, start=16, delta=0, alias=False, head=entry,
                  change=False, rels=None, split_name="cb"):
            im = Image(image, (0x1000, names))

            def module(split):
                sec = ".text.init" if split else ".text"
                dest = ".text.cb" if split else ".text"
                target = (".text."+split_name, 0, delta) if split else (".text", 0, start)
                refs = {(0, 43): (target,), (4, 44): (target,)}
                code = caller if not change or not split else caller[:-4]+word(0)
                bodies = {(sec, "init"): (code, refs), (dest, "cb"): (head, rels or {})}
                functions = {(sec, "init"): [(0, 16)], (dest, "cb"): [(0 if split else 16, 4)]}
                if alias:
                    functions[(dest, "alias")] = functions[dest, "cb"]
                sections = {sec: (code, refs), dest: (head, {})} if split else {sec: (code+head, refs)}
                return SimpleNamespace(functions=functions, sections=sections, bodies=lambda: bodies)

            result = callback_entries("init", module(False), module(True), im)
            self.assertIn(im.rows[16]["status"], ("open", "ambiguous"))
            return result

        self.assertEqual(check(), [dict(target="cb", low=0, high=4, object_target=16,
                                        split_section=".text.cb", stock_target=16, stock_size=8, object_size=4)])
        for bad in (dict(delta=4), dict(start=20), dict(split_name="other"), dict(alias=True),
                    dict(names=table[:2]+[(16, "t", "ambiguous")]+table[2:]),
                    dict(head=word(0)), dict(change=True), dict(rels={(0, 43): ()}),
                    dict(image=word(0xe3010014)+stock[4:]), dict(image=stock[:8]+word(0xe5810004)+stock[12:])):
            with self.subTest(bad=bad):
                self.assertFalse(check(**bad))

    def test_two_independent_targets(self):
        entries = dict(caller=(0, 4), target=(12, 4))
        spans = dict(caller=dict(offset=0, size=4), target=dict(offset=16, size=4))
        control = dict(word_offsets=[0], different_words=1)
        before = word(0xeb000001), {}
        split = word(0xeb000000), {(0, 28): (("function", "target", -8),)}
        stock = word(0xeb000002) + bytes(16)
        def check(old=before, new=split, actual=stock, layout=entries, verdict=control):
            return branches("caller", old, new, layout, spans, actual, verdict)
        self.assertEqual(check()[0]["stock_target"], 16)
        self.assertFalse(check(old=(word(0xeb000003), {})))
        self.assertFalse(check(actual=word(0xeb000004)))
        self.assertFalse(check(actual=word(0xea000002)))
        self.assertFalse(check(new=(split[0], {})))
        self.assertFalse(check(new=(split[0], {(0, 28): (("function", "other", -8),)})))
        self.assertFalse(check(new=(split[0], {(0, 28): (("external", "target", -8),)})))
        self.assertFalse(check(layout=dict(entries, target=(8, 4))))
        self.assertFalse(check(verdict=dict(control, different_words=2)))
        im = Image(stock, (0x1000, [(0,"T","caller"),(4,"t","other"),(16,"T","target"),(20,"D","data")]))
        self.assertEqual(im.compare("caller", split), "agree")
        self.assertEqual(im.compare("caller", (word(0xea000000), split[1])), "code-diff")
        self.assertEqual(im.compare("caller", (split[0], {(0, 28): (("function", "other", -8),)})),
                         "target-diff")

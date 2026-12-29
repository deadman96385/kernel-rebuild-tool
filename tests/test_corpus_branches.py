"""Only unambiguous direct calls and independently proven internal slots qualify."""
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_branches as cb
from krlib.corpus_profile import Image
from krlib.config import ConfigError


def word(op):
    return struct.pack("<I", op)


class BranchProbes(unittest.TestCase):
    def test_review_only_reports_count_changes(self):
        columns = "source object command_sha256 object_sha256 source_sha256 functions verified remaining review"
        def report(row):
            return columns.replace(" ", "\t")+"\n"+row.replace(" ", "\t")+"\n"
        old = report("a.c a.o flags bin src 2 1 1 inspect")
        new = report("a.c a.o flags bin src 2 2 0 complete")
        self.assertEqual(cb.inventory_changes(old, new), ["a.c"])
        for bad in [new.replace("flags", "flags2"), new.replace("bin", "other"), new.replace("src", "s2"),
                    new.replace("2\t0", "2\t1"), new+new, new.replace("2\t0", "0\t2")]:
            with self.assertRaises(ConfigError):
                cb.inventory_changes(old, bad)

    def test_reject_inventory_before_using_commands(self):
        with self.assertRaises(ConfigError):
            cb.probe(None, "test", "untrusted", None, "", [])

    def test_direct_branch_identity_in_three_layouts(self):
        def image(dest, delta=0, aliases=()):
            data = word(0xeb000000 | ((dest-8)//4+delta))+bytes(dest)
            return Image(data, (0x8000, [(0, "t", "caller"), (4, "t", "other"),
                                         (dest, "t", "callee"), *aliases, (dest+4, "D", "end")]))
        def check(stock=image(20), control=image(12), code=word(0xeb000001), refs=None,
                  target=12, tag="$a", count=1):
            body = code, refs or {}
            entries = {"caller": (0, 4), "callee": (target, 4)}
            verdict = dict(status="code-diff", word_offsets=[0], different_words=count)
            return cb.local_calls("caller", body, verdict, entries, ([0, 8], {0: {"$a"}, 8: {tag}}),
                                  stock, control)

        self.assertEqual(check(), [(0, "callee")])
        for bad in (dict(stock=image(20, -1)), dict(control=image(12, 1)), dict(tag="$d"),
                    dict(stock=image(20, aliases=[(20, "t", "alias")])), dict(count=2),
                    dict(target=16), dict(code=word(0xea000001)), dict(refs={(0, 28): ()})):
            with self.subTest(bad=bad):
                self.assertFalse(check(**bad))

    def test_absolute_slot_requires_same_internal_destination(self):
        section = ".text.init_fn"
        key = (section, "init_fn")
        code = bytes(12)

        def check(delta=8, sec=section, alias=False, original=8, extra=0):
            refs = {(0, 2): ((sec, 0, delta),)}
            functions = {key: [(0, 12)]}
            if alias:
                functions[section, "alias"] = [(0, 12)]
            module = SimpleNamespace(sections={section: (code+bytes(extra), refs)}, functions=functions)
            before = (code, {(0, 2): (("in-function", original),)})
            return cb.split_body("init_fn", module, {key: (code, refs)}, before)

        self.assertEqual(check(), (code, {(0, 2): (("in-function", 8),)}))
        for bad in (dict(delta=4), dict(original=4), dict(sec=".text.other"), dict(alias=True),
                    dict(delta=12, original=12), dict(delta=6, original=6), dict(extra=4)):
            with self.subTest(bad=bad):
                self.assertFalse(check(**bad))

    def test_predicate_and_link_bit_must_match_in_all_layouts(self):
        def check(op=0x1a, stock=None, linked=None, split=None, literal=False):
            def image(opcode, dest):
                data = word(opcode << 24 | ((dest-8)//4))+bytes(dest)
                return Image(data, (0x2000, [(0, "t", "f"), (4, "t", "gap"),
                                             (dest, "t", "callee"), (dest+4, "D", "end")]))
            left = image(op if stock is None else stock, 16)
            right = image(op if linked is None else linked, 12)
            before = word(op << 24 | 1), {}
            after = word((op if split is None else split) << 24), {(0, 29): (("function", "callee", -8),)}
            verdict = dict(status="code-diff", word_offsets=[0], different_words=1)
            entries = dict(f=(0, 4), callee=(12, 4))
            mapping = [0, 8], {0: {"$d" if literal else "$a"}, 8: {"$a"}}
            return (cb.local_calls("f", before, verdict, entries, mapping, left, right)
                    and cb.corpus_sections.branches("f", before, after, entries, left.spans, left.data, verdict))

        for condition in range(15):
            for link in (0, 1):
                self.assertTrue(check(op=(condition << 4) | 10 | link))
        for mutation in (dict(op=0xfa), dict(op=0xfb), dict(op=0x18), dict(stock=0x0a),
                         dict(stock=0x1b), dict(linked=0xea), dict(split=0x3a), dict(literal=True)):
            with self.subTest(mutation=mutation):
                self.assertFalse(check(**mutation))

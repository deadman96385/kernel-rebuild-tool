"""A constant lead must account for all differing words in code, never a relocation."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import scout_constants as scout
from krlib.config import ConfigError


class TestConstants(unittest.TestCase):
    def test_permutations_keep_direction_and_exclude_relocations(self):
        import struct
        def observe(ops=(0xe5841008, 0xe5842004, 0xe584300c), refs=None, mapping=None, count=3):
            code = struct.pack("<III", *ops)
            raw = struct.pack("<III", ops[1], ops[2], ops[0])
            detail = dict(status="code-diff", word_offsets=[0, 4, 8], different_words=count)
            mapping = mapping or {16: {"$a"}}
            return scout.store_order((code, refs or {}), raw, detail, 16, (sorted(mapping), mapping))
        row = observe()
        self.assertEqual((row["stock_order"], row["compiled_order"]), ("mixed", "mixed"))
        self.assertTrue(row["contiguous"] and row["aligned"] and row["distinct"])
        self.assertEqual(observe((0xe584100c, 0xe5842004, 0xe5843008))["stock_order"], "ascending")
        self.assertEqual(observe((0xe5841004, 0xe584200c, 0xe5843008))["stock_order"], "descending")
        self.assertFalse(observe((0xe5841004, 0xe5842004, 0xe5843008))["distinct"])
        self.assertIsNone(observe((0xe5841004, 0xe5852004, 0xe5843008)))
        self.assertIsNone(observe((0xe5841004, 0xe5942004, 0xe5843008)))
        self.assertIsNone(observe(refs={(4, 43): ()}))
        self.assertIsNone(observe(count=4))
        self.assertIsNone(observe(mapping={16: {"$a"}, 20: {"$d"}}))

    def test_fields(self):
        self.assertEqual(scout.decode(0xe5941070)[1:], ("ldr", 112))
        self.assertEqual(scout.decode(0xe5441070)[1:], ("strb", -112))
        self.assertEqual(scout.decode(0xe3540c01)[1:], ("cmp", 256))
        self.assertEqual(scout.decode(0xe30a1bcd)[1:], ("movw", 0xabcd))
        for word in (0xe5b41070, 0xe594f070, 0xe59f1070, 0xe59d1070, 0xf5941070, 0xea001070):
            self.assertIsNone(scout.decode(word))

    def test_exhaustive(self):
        def compare(second=0xe5842090, refs=None, regions=None, count=2):
            code = bytes.fromhex("741094e5782084e5")
            raw = bytes.fromhex("8c1094e5")+second.to_bytes(4, "little")
            regions = regions or {8: {"$a"}}
            diff = dict(status="code-diff", word_offsets=[0, 4], different_words=count)
            return scout.operands((code, refs or {}), raw, diff, 8, (sorted(regions), regions))
        self.assertEqual(compare(), [(0, "ldr", 116, 140), (4, "str", 120, 144)])
        self.assertIsNone(compare(second=0xe5843090))
        self.assertIsNone(compare(second=0x05842090))
        self.assertIsNone(compare(refs={(4, 2): ()}))
        self.assertIsNone(compare(regions={8: {"$a"}, 12: {"$d"}}))
        self.assertIsNone(compare(count=3))

    def test_frequency_by_location(self):
        rows = [dict(offset=i, source="a.c", at=j, family=f, delta=24)
                for i, j, f in [(0, 0, "memory"), (0, 4, "memory"),
                                (8, 0, "constant"), (16, 0, "memory")]]
        self.assertEqual([r["locations"] for r in scout.rank(rows)], [2, 2, 2, 1])

    def test_exclude_permutations(self):
        rows = [dict(offset=i, source="d/a.c", symbol=str(i), family="memory", delta=k)
                for i, k in [(0, 4), (0, -4), (4, 4), (8, 4)]]
        group, = scout.clusters(rows)
        self.assertEqual((group["locations"], group["examples"]), (2, ["4", "8"]))

    def test_diagnostic_boundaries(self):
        text = "void f() {\n LOG(1);\n LOG(2);\n}\n"
        macro = "#define LOG(x) log(__LINE__, x)"
        rows = [dict(source="a.c", operation="mov", compiled=i, stock=i+4) for i in (2, 3)]
        patch = scout.diagnostic_patch("a.c", text, "LOG", macro, rows)
        self.assertIn("+#line 6\n  LOG(1);\n+#line 3", patch)
        for wrong in (rows[:1], rows+[dict(rows[0], stock=7)]):
            with self.assertRaises(ConfigError):
                scout.diagnostic_patch("a.c", text, "LOG", macro, wrong)
        with self.assertRaises(ConfigError):
            scout.diagnostic_patch("a.c", text, "LOG", "#define LOG(x) log(x)", rows)

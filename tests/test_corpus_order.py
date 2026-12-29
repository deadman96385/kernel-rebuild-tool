"""Diagnostic grouping must exclude partial matches, literals and relocated pairs."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_order, corpus_registers, driver, module_order
from krlib.config import ConfigError


class Registers(unittest.TestCase):
    def test_only_one_pinned_preference_changes(self):
        original = ["-O2", "-mllvm", "-arm-csr-order=7,8,10", "-c"]
        result = corpus_registers.substitute(original, "10", "9")
        self.assertEqual(result, ["-O2", "-mllvm", "-arm-csr-order=7,8,9", "-c"])
        self.assertEqual(original[2], "-arm-csr-order=7,8,10")
        for bad in (original*2, original[2:], original[:2]):
            self.assertIsNone(corpus_registers.substitute(bad, "10", "9"))
        self.assertIsNone(corpus_registers.substitute(original, "9", "10"))
        self.assertIsNone(corpus_registers.substitute(original, "10", "8"))
        with self.assertRaises(ConfigError):
            corpus_registers.substitute(original, "10", "15")


class ModuleOrders(unittest.TestCase):
    def test_nonadjacent_byte_loads(self):
        loads = [0xe5d61001, 0xe5d62002, 0xe5d63003]
        def pack(ops):
            return struct.pack("<4I", ops[0], 0xe1a00000, *ops[1:])
        stock = pack(loads)
        trial = pack(loads[-1:]+loads[:-1])
        result = module_order.pattern(stock, trial, set())
        self.assertEqual(result["instruction"], "ldrb")
        self.assertEqual(result["bases"], 1)
        self.assertEqual(result["offsets"], "0,8,12")
        self.assertEqual(result["stock"], "r1,[r6+1] r2,[r6+2] r3,[r6+3]")
        self.assertIsNone(module_order.pattern(stock, stock, set()))
        self.assertIsNone(module_order.pattern(stock, trial, {8}))
        self.assertIsNone(module_order.pattern(stock, trial[:-4], set()))
        self.assertIsNone(module_order.pattern(stock, pack([loads[2], loads[1], loads[1]]), set()))
        for op in (0xe5c63003, 0xe5df3003, 0xe5d6f003, 0xe5f63003, 0x15d63003, 0xe4963003):
            self.assertIsNone(module_order.pattern(pack([op, *loads[:2]]), pack([*loads[:2], op]), set()))


class Orders(unittest.TestCase):
    def setUp(self):
        try:
            import capstone
        except ImportError:
            self.skipTest("requires capstone")
        self.cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        self.cs.detail = True

    def test_bit_test_barrier_repeat(self):
        left, right = 0xe3100001, 0xf57ff04f
        code = struct.pack("<5I", left, right, 0xe1a00000, left, right)
        raw = struct.pack("<5I", right, left, 0xe1a00000, right, left)
        body = (code, {})
        def verdict(actual):
            return driver.compare_body(actual, 0, dict(offset=0, size=len(actual)), body, {})
        result = verdict(raw)
        mapping = ([0], {0: {"$a"}})

        def check(original=body, actual=raw, row=result, regions=mapping):
            return corpus_order.swaps(self.cs, original, actual, row, 0, regions)

        self.assertEqual(check(), (("tst", "dsb"), [0, 12]))
        self.assertEqual(verdict(raw), result)
        self.assertEqual(result["status"], "code-diff")
        self.assertIsNone(check(row=dict(result, different_words=68)))
        self.assertIsNone(check(row=dict(result, word_offsets=[0, 8, 12, 16])))
        self.assertIsNone(check(row=dict(result, status="agree")))
        self.assertIsNone(check(original=(code, {(0, 43): ()})))
        self.assertIsNone(check(actual=raw[:-4]+bytes(4)))
        self.assertIsNone(check(regions=([0, 8], {0: {"$a"}, 8: {"$d"}})))
        self.assertIsNone(check(regions=([0], {0: {"$t"}})))
        for word in (0xeb000002, 0xe12fff1e, 0xe59f0008):
            original = struct.pack("<2I", word, right)
            actual = struct.pack("<2I", right, word)
            row = dict(result, different_words=2, word_offsets=[0, 4])
            self.assertIsNone(check((original, {}), actual, row))

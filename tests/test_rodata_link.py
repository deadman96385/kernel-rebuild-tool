"""Negative controls for adjacent input data, including anonymous bytes."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib.config import ConfigError
from krlib.rodata_link import check_tail
from krlib.source_trial import preserve


class ReadOnlyInterval(unittest.TestCase):
    def test_alignment_and_literals(self):
        tail = bytes(4)+b"abc"+bytes(1)+b"xyz!"
        stock = b"before"+tail+b"after"
        obj = b"left"+tail+b"right"
        proof = check_tail(stock, 6, 18, obj, 4, 16, {(0, 2): (), (16, 2): ()})
        self.assertEqual(proof["size"], 12)
        for i in range(len(tail)):
            changed = bytearray(stock)
            changed[6+i] ^= 1
            with self.subTest(byte=i), self.assertRaises(ConfigError):
                check_tail(changed, 6, 18, obj, 4, 16, {})

    def test_bounds_and_relocations(self):
        for start, end, low, high, refs in [
                (1, 5, 4, 8, {(3, 2): ()}), (1, 5, 4, 8, {(4, 2): ()}),
                (1, 5, 4, 8, {(7, 43): ()}), (1, 5, 4, 9, {}), (2, 2, 1, 1, {}),
                (1, 9, 0, 8, {}), (-1, 3, 0, 4, {})]:
            with self.subTest(case=(start, end, low, high, refs)), self.assertRaises(ConfigError):
                check_tail(bytes(8), start, end, bytes(8), low, high, refs)

    def test_keep_previous_proof(self):
        proof = dict(tail={"size": 4}, tables={"ops": ["read"]}, functions={"init": {}})
        for change in (dict(tail={}), dict(tables={"ops": ["write"]}), dict(functions={})):
            with self.assertRaisesRegex(ConfigError, "cross-driver"):
                preserve(dict(rodata_link=proof), dict(rodata_link=dict(proof, **change)))

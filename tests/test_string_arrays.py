"""Ordered 32-bit string arrays in a stock image and C donor."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import string_arrays as sa
from krlib.config import ConfigError


class Arrays(unittest.TestCase):
    def setUp(self):
        self.spec = dict(anchors=["before", "labels", "after"], limit="COUNT", field="group")
        self.symbols = [(0, "r", "before"), (4, "r", "labels"), (12, "r", "after"), (16, "d", "labels")]
        self.data = bytes(4)+struct.pack("<II", 0x1010, 0x1012)+bytes(4)+b"a\0b\0"
        self.src = 'static const char * const labels[] = {\n\t"a"\n};\n'
        self.hdr = "#define COUNT 1\nstruct C { int group[COUNT]; };\n"

    def test_one_bounded_array(self):
        result = sa.extract(self.data, 0x1000, self.symbols, self.spec)
        self.assertEqual(result["names"], ["a", "b"])
        src, hdr = sa.extend(self.src, self.hdr, self.spec, result["names"])
        self.assertIn('"a",\n\t"b"', src)
        self.assertIn("#define COUNT 2", hdr)

    def test_wrong_targets(self):
        for raw in (self.data[:-1], self.data[:4]+bytes(4)+self.data[8:], self.data[:-2]+b"a\0"):
            with self.assertRaises(ConfigError):
                sa.extract(raw, 0x1000, self.symbols, self.spec)
        for table in (self.symbols[1:], self.symbols+[(20, "r", "after")], self.symbols[::-1]):
            with self.assertRaises(ConfigError):
                sa.extract(self.data, 0x1000, table, self.spec)

    def test_no_reordering_or_generated_code(self):
        for names in (["b", "a"], ["a"], ["a", '"'], ["a", "b\nc"]):
            with self.assertRaises(ConfigError):
                sa.extend(self.src, self.hdr, self.spec, names)
        for hdr in (self.hdr.replace("1", "3"), self.hdr*2, self.hdr.replace("group", "wrong")):
            with self.assertRaises(ConfigError):
                sa.extend(self.src, hdr, self.spec, ["a", "b"])

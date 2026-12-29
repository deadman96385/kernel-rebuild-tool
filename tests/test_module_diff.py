import struct
import unittest

from krlib import image_diff, module_diff as diff
from krlib.config import ConfigError


def module(ident=b"i"*20, tail=b"code"):
    return b"ELF!"+image_diff.NOTE+ident+tail


def sign(data, size=9):
    return data+b"s"*size+bytes(8)+struct.pack(">I", size)+diff.MAGIC


class ModuleDiff(unittest.TestCase):
    def test_signature_and_build_id_are_the_only_exceptions(self):
        r = diff.compare(sign(module()), module(b"j"*20))
        self.assertTrue(r["identical_except_build_id"])
        self.assertEqual((r["different_bytes"], r["stock_signature_bytes"]), (20, 9))
        good = module()
        ident = image_diff.build_id(good)
        for at in range(len(good)):
            bad = bytearray(good)
            bad[at] ^= 1
            self.assertEqual(diff.compare(sign(good), bytes(bad))["identical_except_build_id"],
                             ident[0] <= at < ident[1], at)
        self.assertFalse(diff.compare(sign(good), good+b"x")["identical_except_build_id"])

    def test_invalid_signature(self):
        self.assertEqual(diff.unsigned(module()), (module(), 0))
        for data in (sign(module(), 0), diff.MAGIC, sign(b"", 5)):
            with self.assertRaises(ConfigError):
                diff.unsigned(data)


if __name__ == "__main__":
    unittest.main()

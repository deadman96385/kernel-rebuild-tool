from types import SimpleNamespace
import unittest

from krlib import corpus_data, driver_switch as sw
from krlib.config import ConfigError


class SwitchTest(unittest.TestCase):
    def setUp(self):
        a, b = corpus_data.REGIONS[".rodata"][1:3]
        self.image = SimpleNamespace(data=b"xxxxABCDxxxx", origin=16, addresses={a: {16}, b: {28}})

    def test_exact_spelling_and_numeric_suffix(self):
        for label in (".Lswitch.table.sample", ".Lswitch.table.sample.128"):
            address, digest = sw.literal(self.image, (b"ABCD", {}), 0, 4, label, "sample")
            self.assertEqual(address, 20)
            self.assertEqual(len(digest), 64)

    def test_reject_nonunique_relocated_or_wrong_owner(self):
        name = ".Lswitch.table.sample.128"
        for data, refs, label in ((b"xxxx", {}, name), (b"abc", {}, name), (b"ABCD", {(0, 2): ()}, name),
                                  (b"ABCD", {}, name+"x"), (b"ABCD", {}, ".Lswitch.table.other.128")):
            with self.assertRaises(ConfigError):
                sw.literal(self.image, (data, refs), 0, 4, label, "sample")
        self.image.addresses[name] = {20}
        with self.assertRaises(ConfigError):
            sw.literal(self.image, (b"ABCD", {}), 0, 4, name, "sample")

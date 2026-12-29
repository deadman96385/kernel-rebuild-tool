from types import SimpleNamespace
import unittest

from krlib import driver_factory as f
from krlib.config import ConfigError


class FactoryProof(unittest.TestCase):
    def test_empty_table_does_not_contribute_storage(self):
        rows = [(0, "fts_ftest", 4), (4, "fwupgrade", 4), (4, "ic_types", 0)]
        f.placement(8, 4, rows, "ic_types")
        for changed in (rows[:-1], rows*2, rows[:2]+[(4, "ic_types", 4)],
                        rows[:2]+[(8, "ic_types", 0)], rows+[(4, "unknown", 0)]):
            with self.assertRaises(ConfigError):
                f.placement(8, 4, changed, "ic_types")
        with self.assertRaises(ConfigError):
            f.placement(12, 4, rows, "ic_types")

    def test_local_call_requires_same_entry_mapping_and_extent(self):
        def probe(op=0xeb000000, tag="$a", addr=0x1018, size=4, kind=28):
            im = SimpleNamespace(origin=0x1000, spans={"caller": dict(offset=16)},
                                 bases={"dest": ("t", size)}, addresses={"dest": {addr}})
            mono = (op.to_bytes(4, "little"), {})
            split = (bytes.fromhex("feffffeb"), {(0, kind): (("function", "dest", -8),)})
            return f.verify_calls(im, "caller", mono, split, {"caller": (0, 4), "dest": (8, 4)},
                                  ([0], {0: {tag}}))
        self.assertEqual(probe(), [(0, "dest")])
        for changed in (dict(op=0xeb000001), dict(op=0x1b000000), dict(tag="$d"),
                        dict(addr=0x101c), dict(size=8), dict(kind=29)):
            with self.assertRaises(ConfigError):
                probe(**changed)

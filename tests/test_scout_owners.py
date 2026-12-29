from pathlib import Path
from types import SimpleNamespace
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_owners as owners, scout_owners


class OwnerBlocks(unittest.TestCase):
    def setUp(self):
        self.claims = owners.Claims()
        self.layout = owners.Layout()
        self.module = SimpleNamespace(functions={}, sections={".text": (bytes(48), {})})
        self.entries = {}
        self.claims.files["core.c"] = 1
        self.layout.files["core.c"] = 2
        for i, name in enumerate(["first", "caller", "second", "other"]):
            offset = i*12
            self.module.functions[".text", name] = [(offset, 12)]
            self.claims[".text", 0, offset] = "core.c", name, 12
            self.entries[".text", 0, offset] = name, 12
            self.layout.functions["core.c", name].append((".text", offset+256, 12))
            self.layout.file_blocks[".text", offset+256] = 2
            self.layout.starts[".text", offset+256] = 1

    def match(self):
        return scout_owners.peers(self.module, self.entries, self.layout, self.claims, "core.c", "caller")

    def test_distinct_peers(self):
        self.layout.functions["core.c", "caller"].clear()
        self.assertEqual(self.match()["witnesses"], ["first", "other", "second"])
        self.layout.functions["core.c", "other"].append((".text", 1024, 12))
        self.assertEqual(self.match()["block"], 2)
        self.layout.functions["core.c", "second"].append((".text", 1040, 12))
        self.assertIsNone(self.match())

    def test_wrong_block_size_and_alias(self):
        self.layout.file_blocks[".text", 256] = 1
        self.assertIsNone(self.match())
        self.layout.file_blocks[".text", 256] = 2
        self.layout.starts[".text", 256] += 1
        self.assertIsNone(self.match())
        self.layout.starts[".text", 256] -= 1
        self.layout.functions["core.c", "first"] = [(".text", 256, 8)]
        self.assertIsNone(self.match())
        self.layout.functions["core.c", "first"] = [(".text", 260, 12)]
        self.layout.file_blocks[".text", 260] = 2
        self.layout.starts[".text", 260] = 1
        self.assertIsNone(self.match())

    def test_input_and_data_ambiguity(self):
        self.claims.files["core.c"] += 1
        self.assertIsNone(self.match())
        layout = self.layout
        for pos in (8, 16):
            layout.add("core.c", "flag", ".bss", pos, 4, 1)
        self.assertEqual(len(layout.data_blocks["core.c", 2, "flag"]), 2)
        self.assertIsNone(owners.placement("core.c", "flag", 4, (), (".bss", [], []), layout, block=2))
        self.assertIsNone(owners.placement("core.c", "flag", 4, (), (".bss", [], []), layout))

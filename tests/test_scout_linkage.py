from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_owners, corpus_profile as cp, scout_global_calls as calls, scout_local_sites as sites


class LinkageTests(unittest.TestCase):
    def test_only_one_uppercase_text_definition(self):
        def lookup(kinds, extra=()):
            table = sorted([(i*8, kind, "entry") for i, kind in enumerate(kinds)]
                           + list(extra) + [(32, "T", "end")])
            image = cp.Image(bytes(36), (1024, table))
            return calls.global_site(image, table, "entry")
        self.assertEqual(lookup("tTt"), 8)
        for kinds in ("tt", "TT", "Tw", "Td", "T"):
            self.assertIsNone(lookup(kinds))
        self.assertIsNone(lookup("Tt", [(0, "t", "alias")]))
        self.assertIsNone(lookup("Tt", [(8, "d", "other")]))

    def test_branch_must_reject_the_local_and_interior_entry(self):
        table = [(0, "T", "caller"), (4, "T", "entry"), (12, "t", "entry"), (20, "T", "end")]
        def image(off):
            data = struct.pack("<I", 0xeb000000 | ((off-8)//4 & 0xffffff)) + bytes(20)
            return cp.Image(data, (1024, table))
        body = struct.pack("<I", 0xeb000000), {(0, 28): (("external", "entry", -8),)}
        providers = {"entry": {side: dict(offset=4) for side in calls.SIDES}}
        unit = (None, None, {}, {}, {})
        def verify(off):
            images = image(4), image(off)
            ctx = dict(images=images, layout={}, regions={}, literals=True)
            ordinary = {}, dict(stock={}, linked={}), {}
            with patch.object(calls.corpus_locals, "resolve", return_value=ordinary):
                return calls.compare("caller", unit, body, [im.spans["caller"] for im in images],
                                     ctx, [(0, 28, "entry")], providers)
        self.assertEqual(verify(4)["stock"]["rejected"], [("entry", 1032), ("entry", 1036)])
        self.assertIsNone(verify(8))
        self.assertIsNone(verify(12))

    def test_private_initializer_requires_its_own_file_block(self):
        name, owner, sec = "init", "device.c", ".init.text"
        layout = corpus_owners.Layout()
        layout.files[owner] = 2
        layout.functions[owner, name] = [(sec, 100, 4), (sec, 200, 4)]
        layout.starts[sec, 100] = 1
        layout.file_blocks.update({(sec, 100): 1, (sec, 200): 2})
        key = sec, 0, 0
        claims = corpus_owners.Claims()
        claims.files[owner] = 1
        claims[key] = (owner, name, 4)
        module = SimpleNamespace(functions={(sec, name): [(0, 4)]})
        unit = (None, module, {key: (name, 4)}, claims, {name: [(bytes(4), {})]})
        def prove(block):
            with patch.object(sites.scout_owners, "peers", return_value=dict(block=block, text_base=20)):
                return sites.local_entry(unit, "drivers/device.c", layout, 100, name, 4)
        self.assertEqual(prove(1)[0]["block"], 1)
        self.assertIsNone(prove(2))
        layout.file_blocks[sec, 200] = 1
        self.assertIsNone(prove(1))
        layout.file_blocks[sec, 200] = 2
        layout.starts[sec, 100] = 2
        self.assertIsNone(prove(1))

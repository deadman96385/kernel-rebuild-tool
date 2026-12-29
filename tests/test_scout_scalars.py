"""Negative controls for bounded scalar runs and independent A32 witnesses."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_owners, scout_scalars as ss
from krlib.config import ConfigError


OWNER, LABEL = "lamp.c", "counter"
KEY = ".data.unlikely", 0, 0
BASE = 0x10000


def image(delta=0, *, bss=False, ordinal=0):
    origin = BASE+delta
    start = 256 if bss else 64
    kind = "b" if bss else "d"
    end = start+(8 if bss else 3)
    table = [(0, "t", "on"), (8, "t", "off"), (16, "t", "next"),
             (start, kind, "left"), (start+1, kind, LABEL), (start+2, kind, LABEL),
             (end, kind, "right"), (end+1, kind, "after")]
    if bss:
        table[3] = start, kind, "left"
        table[4] = start+4, kind, LABEL
        table[5] = start+5, kind, LABEL
        table.extend([(192, "B", "__bss_start"), (384, "B", "__bss_stop")])
    data = bytearray(128)
    value = origin+start+1+ordinal
    for pos in (0, 8):
        struct.pack_into("<II", data, pos, 0xe3000000 | (value & 4095), 0xe3400001)
    return ss.cp.Image(data, (origin, sorted(table)))


def fixture(bss=False):
    images = image(bss=bss), image(32, bss=bss)
    section = ".bss" if bss else ".data.unlikely"
    output = ".bss" if bss else ".data"
    key = section, 0, 0
    module = SimpleNamespace(sections={section: (b"", {("size", 0): 1}) if bss else (b"\0", {})})
    entries = {key: (LABEL, 1)}
    claims = corpus_owners.Claims()
    claims.files[OWNER] = 1
    claims[key] = OWNER, LABEL, 1
    layout = corpus_owners.Layout()
    layout.files.update([OWNER, "other.c"])
    first = BASE+32+(256 if bss else 64)
    positions = [first+i for i in ((0, 4, 5, 8, 9) if bss else (0, 1, 2, 3, 4))]
    labels, sizes = ["left", LABEL, LABEL, "right", "after"], [4 if bss else 1, 1, 1, 1, 1]
    for i, (pos, after) in enumerate(zip(positions, positions[1:])):
        layout[output, pos] = labels[i], sizes[i], after, labels[i+1], sizes[i+1]
        layout.previous[output, after] = pos
    layout.add(OWNER, LABEL, output, positions[1], 1, 1)
    layout.add("other.c", LABEL, output, positions[2], 1, 1)
    regions = {section: dict(output=output, stock=(BASE+64, BASE+80), linked=(BASE+96, BASE+112),
                             linked_type="d")}
    return module, entries, key, OWNER, claims, images, regions, layout


class Runs(unittest.TestCase):
    def test_anchored_data_and_nobits(self):
        for bss in (False, True):
            proof = ss.placement(*fixture(bss))
            self.assertEqual(proof["ordinal"], 0)
            self.assertEqual(proof["blocks"], [(OWNER, 1), ("other.c", 1)])
            self.assertEqual(proof["stock"], BASE+(260 if bss else 65))
            self.assertEqual(proof["linked"], proof["stock"]+32)

    def test_wrong_storage_and_relocations(self):
        for section in ((b"\1", {}), (b"\0\0", {}), (b"\0", {(0, 2): (KEY,)})):
            data = fixture()
            data[0].sections[KEY[0]] = section
            self.assertIsNone(ss.placement(*data))
        for section in ((b"\0", {("size", 0): 1}), (b"", {("size", 0): 2})):
            data = fixture(True)
            data[0].sections[".bss"] = section
            self.assertIsNone(ss.placement(*data))
        for i in (0, 1):
            for at in (65, 66):
                data = fixture()
                data[5][i].data[at] = 1
                self.assertIsNone(ss.placement(*data))

    def test_anchors_and_order(self):
        for i in (0, 1):
            data = fixture()
            data[5][i].addresses["left"].add(BASE+91)
            self.assertIsNone(ss.placement(*data))
            data = fixture()
            data[5][i].addresses[LABEL].remove(data[5][i].origin+66)
            self.assertIsNone(ss.placement(*data))
            data = fixture()
            data[5][i].bases["right"] = "d", 2
            self.assertIsNone(ss.placement(*data))
        data = fixture()
        data[7].previous[".data", BASE+98] = BASE+98
        self.assertIsNone(ss.placement(*data))
        data = fixture()
        data[6][KEY[0]]["stock"] = BASE+65, BASE+80
        self.assertIsNone(ss.placement(*data))

    def test_ambiguous_owner_rejected(self):
        data = fixture()
        data[4].files[OWNER] += 1
        self.assertIsNone(ss.placement(*data))
        data = fixture()
        data[7].files[OWNER] += 1
        self.assertIsNone(ss.placement(*data))
        data = fixture()
        data[7].add(OWNER, LABEL, ".data", BASE+98, 1, 1)
        self.assertIsNone(ss.placement(*data))
        data = fixture()
        data[7].add("other.c", LABEL, ".data", BASE+97, 1, 1)
        self.assertIsNone(ss.placement(*data))

    def test_two_real_callers_exclude_each_alternative(self):
        data = fixture()
        proof, images = ss.placement(*data), data[5]
        body = struct.pack("<II", 0xe3000000, 0xe3400000), {(0, 43): (KEY,), (4, 44): (KEY,)}
        private = {"stock": {}, "linked": {}}
        before = deepcopy([im.addresses for im in images])

        def check(symbol):
            return ss.verify(body, symbol, images, KEY, proof, {}, private)

        records = []
        for i, symbol in enumerate(("on", "off")):
            result, used = check(symbol)
            self.assertEqual(used, {KEY})
            for key in ss.SIDES:
                self.assertEqual(result[key]["rejected_alternatives"], 1)
            records.append(dict(symbol=symbol, input=dict(section=".text", offset=i*8, size=8), **result))
        self.assertTrue(ss.independent(records))
        self.assertEqual(before, [im.addresses for im in images])
        images[0].data[0] ^= 1
        self.assertIsNone(check("on"))
        images[0].data[0] ^= 1
        images[1].data[4] ^= 1
        self.assertIsNone(check("on"))
        images[1].data[4] ^= 1
        real = ss.driver.compare_body

        def ambiguous(*args):
            result = real(*args)
            if result["status"] == "target-diff":
                return dict(status="agree")
            return result

        with patch.object(ss.driver, "compare_body", side_effect=ambiguous):
            self.assertIsNone(check("off"))

    def test_witnesses_do_not_overlap(self):
        a = {key: dict(offset=0, size=8) for key in ("input", *ss.SIDES)}
        b = {key: dict(offset=8, size=8) for key in ("input", *ss.SIDES)}
        a.update(symbol="on")
        b.update(symbol="off")
        self.assertFalse(ss.independent([a]))
        self.assertFalse(ss.independent([a, dict(b, symbol="on")]))
        self.assertTrue(ss.independent([a, b]))
        for key in ("input", *ss.SIDES):
            self.assertFalse(ss.independent([a, dict(b, **{key: dict(offset=4, size=8)})]))

    def test_queue_and_existing_verdicts_excluded(self):
        row = dict(scope="builtin", image="kernel", section="kallsyms", offset="0", size="8", symbol="on",
                   aliases="", status="open", object_status="unresolved/unresolved", source=OWNER)
        site = tuple(row[k] for k in ss.corpus_delta.IDENTITY[:4])
        census = {site: row}
        self.assertEqual(ss.pending(census, [row], [OWNER], set()), {OWNER: [row]})
        self.assertFalse(ss.pending(census, [row], [OWNER], {site}))
        self.assertFalse(ss.pending({site: dict(row, status="linked-verified")}, [row], [OWNER], set()))
        with self.assertRaises(ConfigError):
            ss.pending(census, [row, row], [OWNER], set())
        with self.assertRaises(ConfigError):
            ss.pending(census, [dict(row, size="12")], [OWNER], set())


if __name__ == "__main__":
    unittest.main()

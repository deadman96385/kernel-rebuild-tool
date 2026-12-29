"""Named constant proof and paired control regressions, without a device."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_owners, scout_named_constants as sc
from krlib.config import ConfigError

SOURCE, OWNER = "drivers/display/lamp.c", "lamp.c"
CALLER, SYMBOL = "lamp_setup", "lamp_levels"
KEY, LOCAL = (".rodata.cst8", 0, 8), (".data", 0, 4)
RAW = b"abcdefgh"
CODE = struct.pack("<IIIII", 0xe3001000, 0xe3401000, 0xe3002000, 0xe3402000, 0xe12fff1e)


def image(shift):
    base = 0x10000+shift*0x10000
    first = 40+shift
    table = [(0, "t", CALLER), (20, "t", "after"), (first, "r", SYMBOL), (first+16, "r", "next"),
             (first+20, "d", "other"), (first+24, "d", "other"), (first+28, "d", "last")]
    data = bytearray(128)
    data[:20] = CODE
    data[first:first+8] = RAW
    for off, addr in ((0, base+first), (8, base+first+24)):
        for pos, value in ((off, addr & 65535), (off+4, addr >> 16)):
            word, = struct.unpack_from("<I", data, pos)
            struct.pack_into("<I", data, pos, word | (value & 4095) | (value >> 12) << 16)
    return sc.cp.Image(data, (base, table))


class NamedConstants(unittest.TestCase):
    def setUp(self):
        self.images = image(0), image(8)
        self.entries = {KEY: (SYMBOL, 8)}
        self.claims = corpus_owners.Claims()
        self.claims[KEY] = OWNER, SYMBOL, 8
        self.claims.files[OWNER] = 1
        self.layout = corpus_owners.Layout()
        self.layout.files[OWNER] = 1
        self.link = self.images[1].origin+48
        self.layout.owners[OWNER, SYMBOL].append((".rodata", self.link, 8))
        self.layout[".rodata", self.link] = SYMBOL, 8, self.link+16, "next", 4
        self.module = SimpleNamespace(sections={KEY[0]: (bytes(8)+RAW, {})})
        self.flags = {KEY[0]: ("SHT_PROGBITS", 18, 8)}
        self.region = dict(output=".rodata", linked_type="r")
        private = {}
        for i, (tag, im) in enumerate(zip(sc.SIDES, self.images)):
            self.region[tag] = im.origin+32, im.origin+80
            private[tag] = {"\0local": {im.origin+64+8*i}}
        self.body = CODE, {(0, 43): (KEY,), (4, 44): (KEY,), (8, 43): (LOCAL,), (12, 44): (LOCAL,)}
        self.ordinary = {LOCAL: ("\0local", 4)}, private, {}

    def proof(self):
        return sc.prove(SOURCE, CALLER, KEY, self.module, self.flags, self.entries, self.claims,
                        self.images, {".rodata": self.region}, self.layout)

    def verify(self):
        return sc.verify(CALLER, self.body, self.images, self.ordinary, {KEY: self.proof()})

    def test_wider_extent_and_private_bindings(self):
        addresses = deepcopy([im.addresses for im in self.images])
        record = self.proof()
        self.assertEqual((record["stock"], record["linked"], record["size"], record["distance"]), (40, 48, 8, 16))
        self.assertEqual(record["gap_sha256"], sc.digest(bytes(8)))
        result = self.verify()
        for tag in sc.SIDES:
            self.assertEqual(result[tag]["checked_targets"], [SYMBOL, "\0local"])
            self.assertEqual(result[tag]["substitutions"], 2)
        self.assertEqual([im.addresses for im in self.images], addresses)

    def test_exact_span_and_plain_read_only_input(self):
        self.layout[".rodata", self.link] = SYMBOL, 8, self.link+8, "next", 4
        for im in self.images:
            im.bases[SYMBOL] = ("r", 8)
        result = self.proof()
        self.assertIsNone(result["gap_sha256"])
        self.assertIsNone(result["successor"])
        plain = ".rodata", 0, 8
        self.module.sections[plain[0]] = self.module.sections.pop(KEY[0])
        self.claims[plain] = self.claims.pop(KEY)
        self.entries[plain] = self.entries.pop(KEY)

        def check(flags):
            return sc.prove(SOURCE, CALLER, plain, self.module, {plain[0]: ("SHT_PROGBITS", flags, 0)},
                            self.entries, self.claims, self.images, {".rodata": self.region}, self.layout)

        self.assertEqual(check(2), dict(result, section=".rodata"))
        self.assertIsNone(check(3))

    def test_section_owner_overlap_and_extent(self):
        for flags in (("SHT_NOBITS", 18, 8), ("SHT_PROGBITS", 19, 8), ("SHT_PROGBITS", 18, 4)):
            with patch.dict(self.flags, {KEY[0]: flags}):
                self.assertIsNone(self.proof())
        with patch.dict(self.claims, {KEY: ("file.c", SYMBOL, 8)}):
            self.assertIsNone(self.proof())
        with patch.dict(self.claims, {(KEY[0], 0, 4): (OWNER, "alias", 8)}):
            self.assertIsNone(self.proof())
        with patch.dict(self.module.sections[KEY[0]][1], {(6, 2): ()}):
            self.assertIsNone(self.proof())
        self.layout.owners[OWNER, SYMBOL].append((".rodata", self.link, 8))
        self.assertIsNone(self.proof())

    def test_repeated_filename_needs_other_functions_and_same_block(self):
        self.layout.files[OWNER] = 2
        with patch.object(sc.scout_owners, "peers", return_value=None):
            self.assertIsNone(self.proof())
        peers = dict(block=2, text_base=100, witnesses=["left", "right"])
        with patch.object(sc.scout_owners, "peers", return_value=peers):
            self.assertIsNone(self.proof())
            self.layout.data_blocks[OWNER, 2, SYMBOL] = [(".rodata", self.link, 8)]
            self.assertEqual(self.proof()["linked_text_base"], 100)

    def test_wrong_object_gap_successor_or_duplicate_name(self):
        for i, im in enumerate(self.images):
            for pos in (40, 47, 48, 55):
                im.data[pos+i*8] ^= 1
                self.assertIsNone(self.proof())
                im.data[pos+i*8] ^= 1
            with patch.dict(im.bases, {SYMBOL: ("r", 8)}):
                self.assertIsNone(self.proof())
            with patch.dict(im.addresses, {"next": {im.origin+68}}):
                self.assertIsNone(self.proof())
            with patch.dict(im.addresses, {SYMBOL: {im.origin+40, im.origin+48}}):
                self.assertIsNone(self.proof())

    def test_wrong_instruction_target_or_private_binding(self):
        for im in self.images:
            for pos in (0, 4, 8, 12, 16):
                im.data[pos] ^= 1
                self.assertIsNone(self.verify())
                im.data[pos] ^= 1
        self.ordinary[1]["linked"] = self.ordinary[1]["stock"]
        self.assertIsNone(self.verify())

    def test_no_credit_if_substitution_is_unresolved(self):
        original = sc.driver.compare_body

        def unreliable(*args):
            result = original(*args)
            if result["status"] == "target-diff":
                return dict(status="unresolved")
            return result

        with patch.object(sc.driver, "compare_body", side_effect=unreliable):
            self.assertIsNone(self.verify())

    def test_independent_controls_and_frozen_identity(self):
        unit = dict(source=SOURCE, object="lamp.o", source_sha256="src", command_sha256="cmd", object_sha256="obj")
        pins = dict(stock="stock", summary="summary", inventory="inventory",
                    manifest="manifest", vmlinux="elf", image="image", objects="objects")
        a = dict(primary="main", checkpoint="cp", control="one", units={SOURCE: unit}, inputs=pins,
                 matches={CALLER: dict(source=SOURCE, **self.verify())})
        a["fingerprint"] = sc.fingerprint(a["matches"])
        b = deepcopy(a)
        b["control"] = "two"
        b["inputs"].update(manifest="new", vmlinux="elf2", image="image2", objects="objects2")
        b["units"][SOURCE].update(command_sha256="cmd2", object_sha256="obj2")
        b["matches"][CALLER]["constants"][SYMBOL]["linked"] += 16
        self.assertEqual(set(sc.paired([a, b], a["fingerprint"])), {CALLER})
        for key in ("command_sha256", "object_sha256", "source_sha256"):
            with patch.dict(b["units"][SOURCE], {key: "other" if key == "source_sha256" else unit[key]}):
                with self.assertRaises(ConfigError):
                    sc.paired([a, b], a["fingerprint"])
        for field in ("sha256", "owner", "input_offset", "successor", "gap_sha256", "stock"):
            with patch.dict(b["matches"][CALLER]["constants"][SYMBOL], {field: "changed"}):
                with self.assertRaises(ConfigError):
                    sc.paired([a, b], a["fingerprint"])
        with self.assertRaises(ConfigError):
            sc.paired([a, a], a["fingerprint"])


if __name__ == "__main__":
    unittest.main()

"""Round-zero callback proof, same-owner selection and negative A32 substitutions."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import scout_callback_users as sc
from krlib.config import ConfigError

SRC, NAME, TARGET = "drivers/test/lamp.c", "lamp_submit", "lamp_done"
KEY, LOCAL = (".text", 0, 12), (".data", 0, 0)
CODE = struct.pack("<IIIII", 0xe3001000, 0xe3401000, 0xe3002000, 0xe3402000, 0xe12fff1e)
TOKEN = "\0local:used"
ENTRIES = {KEY: (TARGET, 8), LOCAL: ("used", 4)}


def image(delta):
    base = 0x10000+delta*0x10000
    table = [(0, "t", NAME), (20, "t", "after"), (32, "t", TARGET), (40, "t", "next"),
             (48, "t", TARGET), (56, "t", "following"), (64, "d", "used"), (68, "d", "other")]
    table = [(p+delta, kind, n) for p, kind, n in table]
    data = bytearray(128)
    data[delta:delta+20] = CODE
    for pos, address in ((0, base+delta+32), (8, base+delta+64)):
        for at, imm in ((pos, address & 65535), (pos+4, address >> 16)):
            word, = struct.unpack_from("<I", data, at+delta)
            struct.pack_into("<I", data, at+delta, word | (imm & 4095) | (imm >> 12) << 16)
    return sc.cp.Image(data, (base, table))


class CallbackUsers(unittest.TestCase):
    def setUp(self):
        self.images = image(0), image(8)
        self.record = dict(source=SRC, symbol=TARGET, owner="lamp.c", input_offset=12, round=0)
        private = {}
        for i, (tag, im) in enumerate(zip(sc.SIDES, self.images)):
            pos = 32+8*i
            self.record[tag] = dict(offset=pos, size=8, checked_targets=[],
                                    sha256=sc.digest(im.data[pos:pos+8]))
            private[tag] = {TOKEN: {im.origin+pos+32}}
        self.direct = {32: dict(source=SRC, symbol=TARGET, offset="32", size="8", aliases="",
                                status="linked-verified", evidence="kbuild-repeated", object_status="agree/agree")}
        self.ordinary = {LOCAL: (TOKEN, 4)}, private, {LOCAL: dict(method="ordinary")}
        self.body = CODE, {(0, 43): (KEY,), (4, 44): (KEY,), (8, 43): (LOCAL,), (12, 44): (LOCAL,)}

    def prior(self, **kwargs):
        return sc.valid_prior(SRC, KEY, ENTRIES, [dict(self.record, **kwargs)], self.direct, self.images, {NAME})

    def verify(self, **kwargs):
        return sc.verify(SRC, NAME, self.body, self.images, ENTRIES, self.ordinary, {KEY: dict(self.record, **kwargs)})

    def test_requires_per_source_prior_and_exact_input(self):
        self.assertEqual(self.prior(), self.record)
        for changed in (dict(input_offset=16), dict(owner="other.c"), dict(symbol="other"), dict(round=1),
                        dict(source="fs/lamp.c"), dict(source="drivers/test/lamp.c.bak")):
            self.assertIsNone(self.prior(**changed))
        for records in ([], [self.record, self.record]):
            self.assertIsNone(sc.valid_prior(SRC, KEY, ENTRIES, records, self.direct, self.images, {NAME}))
        self.assertIsNone(sc.valid_prior(SRC, KEY, ENTRIES, [self.record], self.direct, self.images, {TARGET}))
        self.direct[32]["evidence"] = "kbuild"
        self.assertIsNone(self.prior())

    def test_target_words_hash_size_offset_and_cycle(self):
        for tag, im in zip(sc.SIDES, self.images):
            span = self.record[tag]
            for change in (dict(size=4), dict(offset=span["offset"]+4), dict(sha256="other"),
                           dict(checked_targets=[NAME])):
                self.assertIsNone(self.prior(**{tag: dict(span, **change)}))
            im.data[span["offset"]] ^= 1
            self.assertIsNone(self.prior())
            im.data[span["offset"]] ^= 1
            original = im.repeated_sites.pop((TARGET, im.origin+span["offset"]))
            self.assertIsNone(self.prior())
            im.repeated_sites[TARGET, im.origin+span["offset"]] = original

    def test_both_images_reject_all_other_same_name_and_interior_addresses(self):
        before = deepcopy([im.addresses for im in self.images])
        original = deepcopy(self.ordinary)
        verdict, result = self.verify()
        self.assertEqual(verdict, "agree")
        self.assertEqual(result["callbacks"], {TARGET: self.record})
        for tag in sc.SIDES:
            self.assertEqual(result[tag]["alternatives"], 1)
            self.assertEqual(result[tag]["interior"], 1)
            self.assertEqual(result[tag]["checked_targets"], [f"\0callback-user:{SRC}:12:{TARGET}", TOKEN])
        self.assertEqual([im.addresses for im in self.images], before)
        self.assertEqual(self.ordinary, original)

    def test_wrong_code_binding_callback_and_interior(self):
        for i, im in enumerate(self.images):
            for pos, mask in ((0, 4), (0, 16), (4, 1), (8, 1), (16, 1)):
                im.data[i*8+pos] ^= mask
                self.assertIsNone(self.verify()[1])
                im.data[i*8+pos] ^= mask
        for bad in (dict(owner="other.c"), dict(source="fs/lamp.c"), dict(input_offset=16),
                    dict(symbol=NAME), dict(round=1), dict(stock=dict(self.record["stock"], offset=48))):
            self.assertIsNone(self.verify(**bad)[1])
        for offset in (0, 4):
            self.body[1][offset, 43 if not offset else 44] = ((".text", 0, 16),)
        self.assertEqual(self.verify(), ("no-new-callback", None))

    def test_private_addresses_cannot_leak_across_images(self):
        self.ordinary[1]["linked"][TOKEN] = self.ordinary[1]["stock"][TOKEN]
        self.assertIsNone(self.verify()[1])
        self.ordinary[1]["linked"][TOKEN] = {self.images[1].origin+72}
        self.body[1][16, 28] = (("external", TOKEN, -8),)
        self.assertEqual(self.verify(), ("shadowed-reference", None))

    def test_an_inconclusive_negative_is_rejected(self):
        original = sc.driver.compare_body

        def inconclusive(*args):
            result = original(*args)
            if result["status"] == "target-diff":
                return dict(status="unresolved")
            return result

        with patch.object(sc.driver, "compare_body", side_effect=inconclusive):
            self.assertEqual(self.verify(), ("failed-negative-control", None))

    def reports(self):
        unit = dict(source=SRC, source_sha256="src", object="lamp.o", object_sha256="one", command_sha256="cmd1")
        pins = dict(stock="stock", inventory="inventory", summary="summary",
                    manifest="first", vmlinux="elf1", image="image1", objects="objects1")
        a = dict(control="first", inputs=pins, primary="main", checkpoint="base", units={SRC: unit},
                 matches={NAME: self.verify()[1]})
        a["fingerprint"] = sc.fingerprint(a["matches"])
        b = deepcopy(a)
        b["control"] = "second"
        b["inputs"].update(manifest="other", vmlinux="elf2", image="image2", objects="objects2")
        b["units"][SRC].update(object_sha256="two", command_sha256="cmd2")
        return a, b

    def test_independent_controls_and_caller_set(self):
        a, b = self.reports()
        fingerprint = a["fingerprint"]
        self.assertEqual(set(sc.paired([a, b], fingerprint)), {NAME})
        for key in ("stock", "inventory", "summary", "manifest", "vmlinux", "image", "objects"):
            changed = deepcopy(b)
            changed["inputs"][key] = "drift" if key in ("stock", "inventory", "summary") else a["inputs"][key]
            with self.assertRaises(ConfigError):
                sc.paired([a, changed], fingerprint)
        with self.assertRaises(ConfigError):
            sc.paired([a, b], "unexpected")
        with self.assertRaises(ConfigError):
            sc.paired([a, a], fingerprint)

    def test_cross_build_owner_and_target_mismatch(self):
        for field in ("source_sha256", "object_sha256", "command_sha256"):
            a, b = self.reports()
            b["units"][SRC][field] = "drift" if field == "source_sha256" else a["units"][SRC][field]
            with self.assertRaises(ConfigError):
                sc.paired([a, b], a["fingerprint"])
        a, b = self.reports()
        b["matches"][NAME]["callbacks"][TARGET]["stock"]["offset"] += 4
        with self.assertRaises(ConfigError):
            sc.paired([a, b], a["fingerprint"])


if __name__ == "__main__":
    unittest.main()

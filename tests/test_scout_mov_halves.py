"""Exact ARM split-immediate verification, including independently corrupted controls."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import scout_mov_halves as mh
from krlib.config import ConfigError

NAME, SOURCE = "led_send", "drivers/lights/led.c"
LITERAL = ("string", b"led device")
EXTERNAL = ("external", "led_mask", 0)
KEY = (".data", 0, 4)
LOCAL = "\0private:lock"
# One branch converges on a MOVT after either of two MOVW instructions.
CODE = struct.pack("<7I", 0xe3000000, 0xea000000, 0xe3000000, 0xe3400000,
                   0xe3001000, 0xe3401000, 0xe12fff1e)


def image(delta):
    base = 0x10000+0x10000*delta
    target = 48+delta
    symbols = [(0, "t", NAME), (28, "t", "after"), (target, "r", "led_mask"),
               (target+12, "r", "next"), (92, "d", "lock"), (96, "d", "lock"), (100, "d", "last")]
    data = bytearray(128)
    data[:len(CODE)] = CODE
    data[target:target+10] = LITERAL[1]
    for pos, addr in ((0, base+target), (8, base+target), (12, base+target),
                      (16, base+96), (20, base+96)):
        value = addr >> 16 if pos in (12, 20) else addr & 65535
        word, = struct.unpack_from("<I", data, pos)
        struct.pack_into("<I", data, pos, word | (value & 4095) | ((value >> 12) << 16))
    return mh.cp.Image(data, (base, symbols))


class MovHalves(unittest.TestCase):
    def setUp(self):
        self.images = image(0), image(8)
        self.region = {".rodata": {tag: (im.origin+40, im.origin+92)
                                   for tag, im in zip(mh.SIDES, self.images)}}
        private = {tag: {LOCAL: {im.origin+96}} for tag, im in zip(mh.SIDES, self.images)}
        self.ordinary = {KEY: (LOCAL, 4)}, private, {KEY: {"method": "private"}}
        self.refs = {(0, 43): (LITERAL,), (8, 43): (LITERAL,), (12, 44): (LITERAL,),
                     (16, 43): (KEY,), (20, 44): (KEY,)}

    def verify(self, code=CODE):
        return mh.verify(NAME, (code, self.refs), self.images, self.ordinary, self.region)

    def use(self, target):
        for key in ((0, 43), (8, 43), (12, 44)):
            self.refs[key] = (target,)

    def test_literal_and_external_keep_all_canonical_checks(self):
        original = deepcopy([im.addresses for im in self.images])
        for target in (LITERAL, EXTERNAL):
            self.use(target)
            result = self.verify()
            for tag in mh.SIDES:
                side = result[tag]
                self.assertEqual(side["checked_targets"], [repr(LITERAL[1]) if target == LITERAL else "led_mask", LOCAL])
                self.assertEqual(side["substitutions"], 3)
                self.assertEqual(side["checks"][0]["pairs"], [(8, 12)])
                self.assertEqual(side["checks"][0]["extra"], [0])
        self.assertEqual(original, [im.addresses for im in self.images])

    def test_reject_modified_word_at_every_site_in_either_image(self):
        for im in self.images:
            for pos in range(len(CODE)):
                im.data[pos] ^= 1
                self.assertIsNone(self.verify(), pos)
                im.data[pos] ^= 1

    def test_duplicate_or_out_of_range_literal(self):
        for tag, im in zip(mh.SIDES, self.images):
            im.data[72:82] = LITERAL[1]
            self.assertIsNone(self.verify())
            im.data[72:82] = bytes(10)
            with patch.dict(self.region[".rodata"], {tag: (im.origin+40, im.origin+54)}):
                self.assertIsNone(self.verify())
        self.use(("string", b""))
        self.assertIsNone(self.verify())

    def test_named_target_requires_unique_unaliased_base_and_no_addend(self):
        self.use(EXTERNAL)
        for im in self.images:
            with patch.dict(im.addresses, {"led_mask": {im.origin+48, im.origin+56}}):
                self.assertIsNone(self.verify())
            with patch.dict(im.bases, {}, clear=True):
                self.assertIsNone(self.verify())
        self.use(("external", "led_mask", 4))
        self.assertIsNone(self.verify())

    def test_private_scope_and_target_identity(self):
        self.ordinary[1]["linked"][LOCAL] = self.ordinary[1]["stock"][LOCAL]
        self.assertIsNone(self.verify())
        self.ordinary[1]["linked"][LOCAL] = {self.images[1].origin+96}
        # Same address, different relocation identity.
        self.refs[0, 43] = (EXTERNAL,)
        self.assertIsNone(self.verify())
        self.refs[0, 43] = (LITERAL,)
        self.refs[12, 44] = (EXTERNAL,)
        self.assertIsNone(self.verify())

    def test_reject_malformed_and_incomplete_sequences(self):
        for key, refs in (((0, 43), (LITERAL, LITERAL)), ((0, 44), (LITERAL,)),
                          ((2, 43), (LITERAL,)), ((28, 43), (LITERAL,))):
            with patch.dict(self.refs, {key: refs}):
                self.assertIsNone(self.verify())
        for word in (0xe3001000, 0xe3400000, 0xe3000001, 0x13000000, 0xe300f000):
            self.assertIsNone(self.verify(struct.pack("<I", word)+CODE[4:]))
        del self.refs[12, 44]
        self.assertIsNone(self.verify())

    def test_unpaired_last_low_still_requires_complete_pair(self):
        refs = {(0, 43): (EXTERNAL,), (4, 44): (EXTERNAL,), (8, 43): (EXTERNAL,)}
        code = struct.pack("<3I", 0xe3002000, 0xe3402000, 0xe3002000)
        self.assertEqual(mh.plan((code, refs)), [(EXTERNAL, 2, [8], [(0, 4)])])
        del refs[8, 43]
        self.assertIsNone(mh.plan((code, refs)))

    def test_fail_closed_for_inconclusive_negative_checks(self):
        original = mh.driver.compare_body
        for status in ("code-diff", "target-diff"):
            def ambiguous(*args):
                result = original(*args)
                return {"status": "unresolved"} if result["status"] == status else result

            with patch.object(mh.driver, "compare_body", side_effect=ambiguous):
                self.assertIsNone(self.verify())

    def test_paired_controls_require_same_caller_and_independent_inputs(self):
        unit = dict(source=SOURCE, object="led.o", source_sha256="src", command_sha256="cmd", object_sha256="obj")
        pins = dict(stock="stock", summary="summary", inventory="inventory",
                    manifest="manifest", vmlinux="elf", image="image", objects="objects")
        a = dict(primary="main", checkpoint="basis", control="first", units={SOURCE: unit}, inputs=pins,
                 matches={NAME: dict(source=SOURCE, **self.verify())})
        a["fingerprint"] = mh.fingerprint(a["matches"])
        b = deepcopy(a)
        b["control"] = "second"
        b["inputs"].update(manifest="new", vmlinux="elf2", image="image2", objects="objects2")
        b["units"][SOURCE].update(command_sha256="cmd2", object_sha256="obj2")
        self.assertEqual(set(mh.paired([a, b], a["fingerprint"])), {NAME})
        for key in ("command_sha256", "object_sha256", "source_sha256"):
            with patch.dict(b["units"][SOURCE], {key: "other" if key == "source_sha256" else unit[key]}):
                with self.assertRaises(ConfigError):
                    mh.paired([a, b], a["fingerprint"])
        b["matches"][NAME]["stock"]["checks"][0]["extra"] = [4]
        with self.assertRaises(ConfigError):
            mh.paired([a, b], a["fingerprint"])
        with self.assertRaises(ConfigError):
            mh.paired([a, a], a["fingerprint"])


if __name__ == "__main__":
    unittest.main()

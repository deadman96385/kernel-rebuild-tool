"""Two independently relocated paths can arrive at one MOVT."""
from types import SimpleNamespace
import struct
import unittest

from krlib.corpus_sections import joined_low, callback_entries
from krlib.corpus_profile import Image


def words(*items):
    return b"".join(struct.pack("<I", i) for i in items)


class Joined(unittest.TestCase):
    def setUp(self):
        self.code = words(0xe3000000, 0xe3a01001, 0xea000001, 0xe3000000, 0xe3a01002, 0xe3400000)
        self.stock = words(0xe3050678, 0xe3a01001, 0xea000001, 0xe3050678, 0xe3a01002, 0xe3410234)
        self.refs = {key: (("external", "cfg", 0),) for key in ((0, 43), (12, 43), (20, 44))}

    def image(self, data):
        return Image(data, (0x12345660, [(0, "t", "fn"), (24, "d", "cfg"), (28, "d", "next")]))

    def test_one_movt_two_exact_materializations(self):
        im = self.image(self.stock)
        body, proof = joined_low(self.code, self.refs, im)
        self.assertEqual(im.compare("fn", body), "agree")
        self.assertEqual((proof[0]["first"], proof[0]["second"], proof[0]["high"]), (0, 12, 20))
        for off in range(24):
            changed = bytearray(self.stock)
            changed[off] ^= 1
            self.assertNotEqual(self.image(bytes(changed)).compare("fn", body), "agree")

    def test_reject_other_symbol_register_or_branch(self):
        im = self.image(self.stock)
        for pos in (4, 8, 12, 16, 20):
            raw = bytearray(self.code)
            raw[pos+1] ^= 0x10
            self.assertFalse(joined_low(raw, self.refs, im)[1])
        refs = dict(self.refs)
        refs[12, 43] = (("external", "next", 0),)
        self.assertFalse(joined_low(self.code, refs, im)[1])
        im.addresses["cfg"].add(0x12345679)
        self.assertFalse(joined_low(self.code, self.refs, im)[1])

    def test_jump_destinations_and_relocated_entry(self):
        caller = words(0xe3000000, 0xe3400000, 0xe12fff1e, 0)
        cb = words(0xe3000000, 0xe3400000, 0xe12fff1e)
        raw = words(0xe3010010, 0xe3400000, 0xe12fff1e, 0x1008,
                    0xe301001c, 0xe3400000, 0xe12fff1e)
        table = [(0, "t", "fn"), (16, "t", "cb"), (28, "d", "cfg"), (32, "d", "next")]

        def unit(split, dest=8, label="cfg"):
            left, right = (".text.fn", ".text.cb") if split else (".text", ".text")
            target = right, 0, 0 if split else 16
            internal = (left, 0, dest) if split else ("in-function", dest)
            entry = (("external", label, 0),)
            refs = {(0, 43): (target,), (4, 44): (target,), (12, 2): (internal,)}
            code = {(left, "fn"): (caller, refs), (right, "cb"): (cb, {(0, 43): entry, (4, 44): entry})}
            funcs = {(left, "fn"): [(0, 16)], (right, "cb"): [(target[2], 12)]}
            return SimpleNamespace(functions=funcs, bodies=lambda: code,
                                   sections={left: (caller, {}), right: (cb, {})})

        def check(data=raw, **options):
            return callback_entries("fn", unit(False), unit(True, **options), Image(data, (0x1000, table)),
                                    extended=True)

        self.assertTrue(check())
        self.assertFalse(check(dest=4))
        self.assertFalse(check(label="next"))
        self.assertFalse(check(data=raw[:12]+words(0x1004)+raw[16:]))
        self.assertFalse(check(data=raw[:-4]+words(0xe12fff1f)))

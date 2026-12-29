import struct
import unittest
from unittest import mock

from krlib import image_align as ia

BASE = 0xC0008000
RODATA = 0x100


def movpair(register, address):
    return [0xE3000000 | (h & 0xF000) << 4 | register << 12 | (h & 0xFFF) | top
            for h, top in ((address & 0xFFFF, 0), (address >> 16, 0x400000))]


def branch(at, target):
    return 0xEB000000 | ((target-at-8) >> 2 & 0xFFFFFF)


class Image:
    """caller, two helpers that share one name, a table and strings."""
    def __init__(self, shift=0, call="helper", text=b"\x013hello %d\n\0", key="lock.__key.12", table="caller"):
        self.at = dict(caller=0x10+shift, helper=0x30+shift, other=0x40+shift, twin1=0x50+shift, twin2=0x60+shift,
                       table=0x70+shift, data=0x80+shift)
        body = bytearray(0x200)
        def put(offset, *words):
            struct.pack_into(f"<{len(words)}I", body, offset, *words)
        string = RODATA+16+shift
        put(self.at["caller"], 0xE92D4010, *movpair(0, BASE+string), branch(self.at["caller"]+12, self.at[call]), *movpair(1, BASE+self.at["data"]), 0xE8BD8010)
        for name in ("helper", "other", "twin1", "twin2"):
            put(self.at[name], 0xE12FFF1E, 0xE1A00000, 0xE1A00000, 0xE1A00000)
        put(self.at["table"], BASE+self.at[table], 7, 0, 0)
        body[string:string+len(text)] = text
        self.data = bytes(body)
        self.symbols = [(0, "T", "_text"), (self.at["caller"], "T", "caller"), (self.at["helper"], "T", "helper"), (self.at["other"], "T", "other"),
                        (self.at["twin1"], "t", "twin"), (self.at["twin2"], "t", "twin"),
                        (self.at["table"], "t", "table"), (self.at["data"], "d", key), (self.at["data"]+16, "d", "last"), (0x200, "d", "_end")]


def aligned(stock, linked):
    with mock.patch.object(ia.builtins, "symbol_table", side_effect=[(BASE, im.symbols) for im in (stock, linked)]):
        return ia.Alignment(ia.Side(stock.data), ia.Side(linked.data), [(BASE+RODATA, BASE+0x200)]*2)


class ImageAlignTests(unittest.TestCase):
    def verdict(self, linked, stock=None, symbol=1, kind="code"):
        a = aligned(stock or Image(), linked)
        return getattr(a, kind)(symbol)[0]

    def test_moved_targets_strings_and_renumbered_names_agree(self):
        self.assertEqual(self.verdict(Image(shift=4)), "agree")
        self.assertEqual(self.verdict(Image(key="lock.__key.9")), "agree")

    def test_wrong_callee_string_or_variable_is_rejected(self):
        self.assertEqual(self.verdict(Image(call="other")), "target-diff")
        self.assertEqual(self.verdict(Image(shift=4, call="other")), "target-diff")
        self.assertEqual(self.verdict(Image(text=b"\x013hello %x\n\0")), "target-diff")
        self.assertEqual(self.verdict(Image(key="other_lock")), "target-diff")

    def test_repeated_names_pair_by_order_and_only_with_equal_counts(self):
        a = aligned(Image(), Image(shift=4))
        self.assertEqual([a.pairs.get(i) for i in (4, 5)], [4, 5])
        self.assertEqual(self.verdict(Image(shift=4, call="twin2"), Image(call="twin1")), "target-diff")
        fewer = Image(shift=4)
        fewer.symbols = [s for s in fewer.symbols if s[0] != fewer.at["twin2"]]
        self.assertNotIn(4, aligned(Image(), fewer).pairs)

    def test_every_single_bit_of_a_function_matters(self):
        stock = Image()
        for bit in range(0x10*8, 0x2C*8):
            changed = bytearray(stock.data)
            changed[bit//8] ^= 1 << bit % 8
            other = Image()
            other.data = bytes(changed)
            self.assertNotEqual(self.verdict(Image(shift=4), other), "agree", bit)

    def test_unnamed_constants_need_equal_content(self):
        first, second = Image(), Image()
        spot = 0x1A0
        second.data = second.data[:spot]+b"\5"+second.data[spot+1:]
        self.assertTrue(aligned(first, first).same(BASE+spot, BASE+spot))
        self.assertFalse(aligned(first, second).same(BASE+spot, BASE+spot))

    def test_tables_follow_their_addresses(self):
        self.assertEqual(self.verdict(Image(shift=4), symbol=6, kind="table"), "agree")
        self.assertEqual(self.verdict(Image(shift=4, table="helper"), symbol=6, kind="table"), "target-diff")

    def test_empty_strings_need_the_same_neighbours(self):
        def image(text):
            made = Image()
            made.data = made.data[:0x120]+text.ljust(0xE0, b"\0")
            return made
        a = aligned(image(b"abcdefgh\0next one\0"), image(b"abcdefgh\0next one\0"))
        self.assertTrue(a.string(BASE+0x128, BASE+0x128))
        a = aligned(image(b"abcdefgh\0next one\0"), image(b"abcdefgX\0next one\0"))
        self.assertFalse(a.string(BASE+0x128, BASE+0x128))
        self.assertFalse(a.string(BASE+0x1F0, BASE+0x1F0))


if __name__ == "__main__":
    unittest.main()

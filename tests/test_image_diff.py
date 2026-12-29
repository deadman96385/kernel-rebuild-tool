import unittest

from krlib import image_diff as diff

SYMBOLS = [(0, "T", "first"), (8, "t", "second"), (8, "t", "$a"), (16, "D", "notes")]


def image(ident=b"i"*20, body=b"A"*16):
    return body+diff.NOTE+ident+b"tail"


class ImageDiff(unittest.TestCase):
    def test_equal(self):
        r = diff.compare(image(), image(), SYMBOLS, SYMBOLS)
        self.assertTrue(r["identical"] and r["identical_except_build_id"] and r["symbol_addresses"])
        self.assertEqual(r["places"], [])

    def test_only_the_build_id(self):
        r = diff.compare(image(), image(b"j"*20), SYMBOLS, SYMBOLS)
        self.assertFalse(r["identical"])
        self.assertTrue(r["identical_except_build_id"])
        self.assertEqual([(p["name"], p["bytes"]) for p in r["places"]], [("GNU build ID", 20)])

    def test_every_byte_outside_the_id_counts(self):
        good = image()
        ident = diff.build_id(good)
        for at in range(len(good)):
            bad = bytearray(good)
            bad[at] ^= 1
            r = diff.compare(good, bytes(bad), SYMBOLS, SYMBOLS)
            self.assertEqual(r["different_bytes"], 1)
            self.assertEqual(r["identical_except_build_id"], ident[0] <= at < ident[1], at)
        r = diff.compare(good, b"A"*9+b"B"+good[10:], SYMBOLS, SYMBOLS)
        self.assertEqual((r["places"][0]["name"], r["places"][0]["first"]), ("second", 9))

    def test_size_symbols_and_repeated_notes(self):
        self.assertFalse(diff.compare(image(), image()+b"x", SYMBOLS, SYMBOLS)["identical_except_build_id"])
        moved = [(4, "T", "first"), *SYMBOLS[1:]]
        r = diff.compare(image(), image(), SYMBOLS, moved)
        self.assertTrue(r["symbol_order"])
        self.assertFalse(r["symbol_addresses"])
        self.assertFalse(diff.compare(image(), image(), SYMBOLS, SYMBOLS[::-1])["symbol_order"])
        self.assertIsNone(diff.build_id(image()+image()))
        self.assertFalse(diff.compare(image()*2, image(b"j"*20)*2, SYMBOLS, SYMBOLS)["identical_except_build_id"])


if __name__ == "__main__":
    unittest.main()

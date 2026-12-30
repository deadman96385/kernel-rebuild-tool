"""Distinct ways to compute one table and a bounded sparse switch."""
import unittest

from krlib import arm64_aligned, kernel_image
from krlib.arm64_flow import Flow, OTHER

RET, NOP = 0xd65f03c0, 0xd503201f

class Switches(unittest.TestCase):
    def test_reaching_tables(self):
        f = Flow([0x90000009, 0x91040129, 0x90000009, 0x91040129, RET], data=bytes(256)+bytes([0, 1]))
        key = (1, 0, 1, 2)
        f.formed[1] = {(0, 1), (2, 3)}
        self.assertEqual(f.switch(key), (0, 1))
        for known in (set(), {OTHER, (0, 1)}, {(0, 1), (2, 0)}):
            f.formed[1] = known
            self.assertFalse(f.switch(key))

    def sparse(self, changes=(), table=None, fixups=None):
        # and w1,w0,#31 / sub w2,w1,#1 / cmp w2,#28 / b.hs to the dispatch
        w = [0x12001001, 0x51000422, 0x7100705f, 0x54000042, RET,
             0x90000009, 0x91040129, 0x1000008a, 0x3861692b, 0x8b0b094a, 0xd61f0140,
             RET, RET, RET, RET]
        for i, value in changes:
            w[i] = value
        if table is None:
            table = bytes([0]+[255]*28+[1, 2, 3])
        return Flow(w, data=bytes(256)+table, fixups=fixups)

    def test_sparse(self):
        f = self.sparse()
        self.assertTrue(f.complete)
        self.assertEqual(f.labels(10), (0, 29, 30, 31))
        self.assertEqual(f.tables[10], (11, 12, 13, 14))

    def test_guard_and_bounds(self):
        for index, word in [(0, NOP), (0, 0x12001401), (1, 0x51000462), (2, 0x7100745f),
                            (3, 0x54000048), (4, 0x14000001), (4, 0x17fffffe), (7, 0x52800001),
                            (14, 0x17fffff7), (14, 0x17fffff4), (14, 0x17fffff8)]:
            with self.subTest(change=(index,word)):
                self.assertFalse(self.sparse([(index,word)]).complete)
        for table in (bytes(31), bytes(31)+bytes([255])):
            self.assertFalse(self.sparse(table=table).tables[10])
        for target in (4, 8, 12, 20, 24, 28, 32):
            self.assertFalse(self.sparse(fixups={0:target}).complete)

    def test_comparison_names_the_real_case(self):
        def image(last, dead=255):
            f = self.sparse(table=bytes([0]+[dead]*28+[1, 2, last]))
            words = b"".join(w.to_bytes(4, "little") for w in f.words)
            raw = words.ljust(256, b"\0")+f.data[256:]
            raw = raw.ljust(4096, b"\0")
            return kernel_image.Image(raw[:56]+b"ARM\x64"[:4]+raw[60:], 0, [(0, "T", "_text"), (0, "T", "f"), (60, "T", "end"), (256, "r", "table")])

        def settled(a, b):
            # The header mark of an Image would sit inside this function, so compare the words themselves.
            for i in (a, b):
                i.data = i.data[:56]+RET.to_bytes(4, "little")+i.data[60:]
            return arm64_aligned.settle(a, b, 0, 0, 60)
        self.assertEqual(settled(image(3), image(3))[0], [])
        self.assertEqual(settled(image(3), image(3, dead=7))[0], [])          # these indices never reach the table
        self.assertEqual(settled(image(3), image(2))[0], [(40, "switch", "case 31: 0x38", "case 31: 0x34")])


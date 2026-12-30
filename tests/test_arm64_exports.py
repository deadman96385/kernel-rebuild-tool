import struct
import unittest
from krlib.kernel_exports import table
from krlib.config import ConfigError


class Exports(unittest.TestCase):
    def setUp(self):
        self.data = bytes(32)+struct.pack("<II", 0x12345678, 0xfedcba98)
        self.syms = [(0,"R","__start___ksymtab"), (16,"R","__stop___ksymtab"),
                     (32,"R","__start___kcrctab"), (36,"R","__stop___kcrctab"),
                     (16,"R","__start___ksymtab_gpl"), (32,"R","__stop___ksymtab_gpl"),
                     (36,"R","__start___kcrctab_gpl"), (40,"R","__stop___kcrctab_gpl"),
                     (16,"r","__ksymtab_first"), (0,"r","__ksymtab_last")]

    def test_order_and_kind(self):
        self.assertEqual(table(self.data, self.syms),
                         {"last":(0x12345678,"EXPORT_SYMBOL"), "first":(0xfedcba98,"EXPORT_SYMBOL_GPL")})

    def test_reject_bad_input(self):
        for data, syms in [(self.data[:-1], self.syms), (self.data,self.syms[:-1]),
                           (self.data,self.syms[1:]), (self.data,self.syms+[self.syms[-1]]),
                           (self.data,self.syms[:-1]+[(0,"r","__ksymtab_first")])]:
            with self.assertRaises(ConfigError):
                table(data, syms)

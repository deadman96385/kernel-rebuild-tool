import unittest
import struct
from krlib.kernel_debug import compare, read_sites, ConfigError


class DebugSites(unittest.TestCase):
    base = 0xffffff8008080000
    table = [(0, "D", "__start___verbose"), (40, "D", "__stop___verbose")]

    def fixture(self, rela=False):
        addrs = tuple(self.base + v for v in [40, 42, 44, 48])
        head = struct.pack("<4QII", *((0,)*4 if rela else addrs), 12+(1<<18), 0)
        body = head + b"m\0f\0a.c\0print\\\t\0"
        if rela:
            body += b"".join(struct.pack("<QQQ",self.base+8*i,1027,p) for i,p in enumerate(addrs))
        return body

    def test_direct_and_rela(self):
        old, new = [list(read_sites(self.fixture(r), self.base, self.table)) for r in (False,True)]
        self.assertEqual(old, new)
        self.assertEqual(old, [((b"a.c",b"m",b"f",b"print\\\t"),(12,1,0))])

    def test_bad_layout(self):
        for table in ([], self.table+self.table, self.table[:1]+[(39,"D","__stop___verbose")]):
            with self.assertRaises(ConfigError):
                list(read_sites(self.fixture(), self.base, table))

    def test_bad_pointer_or_string(self):
        for image in (self.fixture()[:-1], bytes(8)+self.fixture()[8:], self.fixture(True)[:-24]):
            with self.assertRaises(ConfigError):
                list(read_sites(image, self.base, self.table))

    def test_ambiguous_relatives(self):
        data = self.fixture(True)
        with self.assertRaises(ConfigError):
            list(read_sites(data+data[-24:], self.base, self.table))

    def test_symmetric_duplicate_accounting(self):
        key = (b"f.c", b"x", b"y", b"\xff\n")
        left = [(key,(i,0,i*8)) for i in (1,1,2,8)]
        right = [(key,(i,0,i*8)) for i in (2,1,3)]
        out = list(compare(left,right))
        self.assertEqual([x["reason"] for x in out],["line","stock only"])
        self.assertEqual(out[0]["delta"],2)
        self.assertEqual(out[0]["repeated"],1)
        self.assertEqual(out[0]["format"],r"\udcff\n")
        self.assertEqual(list(compare(right,left))[1]["reason"],"trial only")

    def test_flag_difference(self):
        key = (b"f.c", b"x", b"y", b"fmt")
        self.assertEqual(list(compare([(key,(2,0,1))],[(key,(2,1,2))]))[0]["reason"],"flags")

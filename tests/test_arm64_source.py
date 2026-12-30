import unittest
from collections import Counter
from krlib.kernel_bugs import ENTRY, ConfigError, diff, records
from krlib import kernel_bugs


def locations(image, table):
    return kernel_bugs.locations(records(image, table))


class SourceLocations(unittest.TestCase):
    def setUp(self):
        self.table=[(16,'D','__start___bug_table'), (40,'D','__stop___bug_table')]
        self.image=bytes(16)+ENTRY.pack(-12,24,56,3)+ENTRY.pack(-20,12,56,3)+b'src.c\0'

    def test_record_relative_and_repeated(self):
        self.assertEqual(locations(self.image,self.table),{(b'src.c',3,56):2})

    def test_bad_boundaries(self):
        for table in ([],self.table*2,[self.table[0],(39,'D',self.table[1][2])]):
            with self.assertRaises(ConfigError):
                locations(self.image,table)

    def test_bad_path(self):
        with self.assertRaises(ConfigError):
            locations(self.image[:-1],self.table)

    def test_outside(self):
        for code,path in ((-24,24),(-12,-28),(400,24),(-12,1<<16),(-1,24)):
            with self.assertRaises(ConfigError):
                locations(bytes(16)+ENTRY.pack(code,path,12,2)+self.image[28:],self.table)

    def test_pairs(self):
        a = Counter({(b'x',1,5):3,(b'x',2,7):1})
        b = Counter({(b'x',1,5):1,(b'x',1,6):2,(b'y',2,7):1})
        rows = list(diff(a,b))
        self.assertEqual([(r['reason'],r['occurrences'],r['delta']) for r in rows],
                         [('line',2,1),('stock only',1,None),('trial only',1,None)])

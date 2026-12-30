from contextlib import redirect_stdout
import io
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest import mock

from krlib import kernel_bugs, kernel_image
from krlib.kernel_bugs import ENTRY, ConfigError, records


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


def kernel(functions):
    """An image with only a symbol table: [(name, start, extra symbols)]."""
    table = sorted([(0, "T", "_text")]+[(off, "t", name) for name, off in functions]+[(0x900, "T", "_etext")])
    return kernel_image.Image(bytes(56)+b"ARM\x64"+bytes(0x1000), 0, table)


def judged(a, b, x, y):
    return sorted((r["reason"], r["function"], r["stock_line"], r["trial_line"], r["occurrences"])
                  for r in kernel_bugs.diff(kernel_bugs.pair(a, b, x, y)))


F, G = b"x.c", b"y.h"


class Pairs(unittest.TestCase):
    def test_moved_kernel_and_line(self):
        a, b = kernel([("f.12", 0x100), ("g", 0x200)]), kernel([("f.7", 0x140), ("g", 0x240)])
        x = [(0x110, F, 1, 5), (0x120, F, 1, 9), (0x210, G, 3, 7)]
        self.assertEqual(judged(a, b, x, [(0x150, F, 1, 5), (0x160, F, 1, 9), (0x250, G, 3, 7)]), [])
        self.assertEqual(judged(a, b, x, [(0x150, F, 1, 5), (0x160, F, 1, 11), (0x250, G, 3, 7)]), [("line", "f", 9, 11, 1)])

    def test_lines_are_not_paired_by_their_order(self):
        """Lines that swap would look equal when only file and line count."""
        a = kernel([("f", 0x100), ("g", 0x200)])
        self.assertEqual(judged(a, a, [(0x110, F, 1, 5), (0x210, F, 1, 9)], [(0x110, F, 1, 9), (0x210, F, 1, 5)]),
                         [("line", "f", 5, 9, 1), ("line", "g", 9, 5, 1)])

    def test_copies_of_one_name(self):
        """Two static functions share a name. The position in the symbol table says which is which."""
        a, b = kernel([("probe.1", 0x100), ("probe.2", 0x200)]), kernel([("probe.8", 0x140), ("probe.9", 0x240)])
        x = [(0x110, F, 1, 5), (0x210, F, 1, 6)]
        self.assertEqual(judged(a, b, x, [(0x150, F, 1, 5), (0x250, F, 1, 7)]), [("line", "probe", 6, 7, 1)])
        # Another number of copies leaves no position to rely on.
        c = kernel([("probe.8", 0x140), ("probe.9", 0x240), ("probe.10", 0x340)])
        self.assertEqual(judged(a, c, x, [(0x250, F, 1, 5), (0x350, F, 1, 6)]), [])

    def test_code_that_moved_inside_a_function(self):
        a = kernel([("f", 0x100), ("g", 0x200)])
        self.assertEqual(judged(a, a, [(0x110, F, 1, 5), (0x120, F, 1, 6)], [(0x118, F, 1, 5), (0x130, F, 1, 8)]), [("line", "f", 6, 8, 1)])

    def test_missing_extra_and_other_function(self):
        a = kernel([("f", 0x100), ("g", 0x200)])
        self.assertEqual(judged(a, a, [(0x110, F, 1, 5)], []), [("stock only", "f", 5, None, 1)])
        self.assertEqual(judged(a, a, [(0x110, F, 1, 5)], [(0x110, F, 1, 5), (0x120, F, 1, 5)]), [("trial only", "f", None, 5, 1)])
        self.assertEqual(judged(a, a, [(0x110, F, 1, 5)], [(0x210, F, 1, 5)]), [("function", "f -> g", 5, 5, 1)])

    def test_file_and_flags_at_one_place(self):
        a = kernel([("f", 0x100)])
        self.assertEqual([r[0] for r in judged(a, a, [(0x110, F, 1, 5), (0x120, F, 1, 6)], [(0x110, G, 1, 5), (0x120, F, 3, 6)])], ["file", "flags"])

    def test_other_flags_in_moved_code(self):
        a = kernel([("f", 0x100)])
        self.assertEqual(judged(a, a, [(0x110, F, 0, 5)], [(0x130, F, 9, 5)]), [("flags", "f", 5, 5, 1)])

    def test_report(self):
        a = kernel([("f", 0x100)])
        with TemporaryDirectory() as folder, mock.patch.object(kernel_image, "pair", return_value=(a, a)), \
                mock.patch.object(kernel_bugs, "of", side_effect=[[(0x110, F, 1, 5)], [(0x110, F, 1, 6)]]), redirect_stdout(io.StringIO()):
            result = kernel_bugs.report(SimpleNamespace(arch="arm64", reports=Path(folder)))
            self.assertIn("x.c\tf\t0x1\t5\t6\t1\t1\tline", Path(folder, "arm64-source.tsv").read_text())
        self.assertEqual((result["paired"], dict(result["reasons"]), result["odd"]), (1, {"line": 1}, [1, 1]))


if __name__ == "__main__":
    unittest.main()

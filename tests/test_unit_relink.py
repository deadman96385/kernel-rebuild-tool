from pathlib import Path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import struct
import unittest

from krlib import unit_relink as relink
from krlib.config import ConfigError


class UnitRelinkTests(unittest.TestCase):
    def test_word_alignment_after_flags_only(self):
        fields = {"flag": (0, 1), "state": (4, 4)}
        self.assertEqual(relink.aligned_fields(fields, 8), [(0, "flag", 4), (4, "state", 4)])
        for change in ({"flag": (0, 2)}, {"state": (5, 3)}, {"extra": (1, 3), "flag": (0, 2)},
                       {"state": (6, 2)}, {"flag": (1, 1)}):
            with self.assertRaises(ConfigError):
                relink.aligned_fields(dict(fields, **change), 8)
        with self.assertRaises(ConfigError):
            relink.aligned_fields({"flag": (0, 1)}, 4)

    @unittest.skipUnless(shutil.which("arm-linux-gnueabihf-as") and shutil.which("arm-linux-gnueabihf-ld"),
                         "requires ARM binutils")
    def test_export_pointers_class_name_and_crc(self):
        source = """
        .text
        .global notify
        .type notify,%function
        notify: bx lr
        .size notify,.-notify
        .section __ksymtab_strings,"a"
        .Lname: .asciz "notify"
        .section "___ksymtab+notify","a"
        .word notify, .Lname
        .section "___kcrctab+notify","a"
        .word __crc_notify
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw, obj = root/"original.o", root/"versioned.o"
            def assemble(text):
                subprocess.run(["arm-linux-gnueabihf-as", "-o", raw, "-"], input=text.encode(), check=True)
                subprocess.run(["arm-linux-gnueabihf-ld", "-r", "--defsym=__crc_notify=42", "-o", obj, raw],
                               check=True)
            exports = {"notify": ("EXPORT_SYMBOL", 42)}
            assemble(source)
            self.assertEqual(relink.exports(obj, exports, {"notify"}), exports)
            for expected in (("EXPORT_SYMBOL_GPL", 42), ("EXPORT_SYMBOL", 43)):
                with self.assertRaises(ConfigError):
                    relink.exports(obj, {"notify": expected}, {"notify"})
            for old, new in ((".word notify,", ".word notify+4,"), (", .Lname", ", .Lname+1"),
                             ('"notify"', '"differ"'), (".word __crc_notify", ".word __crc_notify+4")):
                assemble(source.replace(old, new))
                with self.assertRaises(ConfigError):
                    relink.exports(obj, exports, {"notify"})

    def test_only_contiguous_unit_layout(self):
        entries = {"a": (0, 4), "b": (4, 8)}
        rows = relink.contiguous(entries, 12)
        image = SimpleNamespace(origin=32, addresses={"a": {32}, "b": {36, 60}, "end": {44}},
                                bases={"a": ("t", 4)}, repeated_sites={("b", 36): ("t", 8)})
        table = [(0, "t", "a"), (4, "t", "b"), (12, "t", "end")]
        relink.interval(image, table, 32, rows, "t", "end")
        for bad in (table+[(4, "t", "c")], table[:1], table[::-1]):
            with self.assertRaises(ConfigError):
                relink.interval(image, bad, 32, rows, "t", "end")
        for bad in (dict(entries, a=(0, 8)), dict(entries, b=(8, 4)), dict(entries, c=(4, 8))):
            with self.assertRaises(ConfigError):
                relink.contiguous(bad, 12)

    def test_literal_pointer_and_all_remaining_bytes(self):
        image = SimpleNamespace(origin=32, data=b"abc\0sample\0")
        source = struct.pack("<III", 17, 36, 27)
        linked = struct.pack("<III", 17, 88, 27)
        refs = {(4, 2): (("string", b"sample"),)}
        self.assertEqual(relink.table_equal(source, linked, refs, image, b"sample\0", 88), 1)
        for i in (0, 4, 8):
            wrong = bytearray(linked)
            wrong[i] ^= 1
            with self.assertRaises(ConfigError):
                relink.table_equal(source, wrong, refs, image, b"sample\0", 88)
        with self.assertRaises(ConfigError):
            relink.table_equal(source, linked, refs, image, b"samplex", 88)

    def test_unsafe_or_composite_linker_names(self):
        self.assertEqual(relink.symbol("read_data_2"), "read_data_2")
        for name in ("abc;", "", "two names", "f()", "0x42"):
            with self.assertRaises(ConfigError):
                relink.symbol(name)

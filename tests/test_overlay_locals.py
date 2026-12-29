import struct
from types import SimpleNamespace
from unittest.mock import patch
import unittest

from krlib import bundle_audit, overlay_locals as ol
from krlib.config import ConfigError


class OverlayLocalTests(unittest.TestCase):
    def test_export_namesake_requires_same_class_and_slot(self):
        data = bytearray(96)
        data[64:69] = b"func\0"
        symbols = [(0, "t", "func"), (12, "T", "func"), (16, "T", "next"),
                   (32, "r", "__start___ksymtab_gpl"), (32, "r", "__ksymtab_func"),
                   (40, "r", "__stop___ksymtab_gpl")]
        struct.pack_into("<II", data, 32, 12, 64)
        with patch.object(bundle_audit, "tables", return_value={"func": ("EXPORT_SYMBOL_GPL", 72)}):
            def check(cls="EXPORT_SYMBOL_GPL"):
                image = ol.cp.Image(bytes(data), (0, symbols))
                return ol.imported_entry(image, symbols, "func", cls)
            self.assertEqual(check(), 12)
            with self.assertRaises(ConfigError):
                check("EXPORT_SYMBOL")
            for target, label in [(0, 64), (12, 65), (16, 64)]:
                struct.pack_into("<II", data, 32, target, label)
                with self.assertRaises(ConfigError):
                    check()

    def test_local_call_with_and_without_displacement_change(self):
        section = ".text.callee"
        split = SimpleNamespace(functions={(section, "callee"): [(0, 4)]},
                                sections={section: (bytes(4), {})})
        mark = [0], {0: {"$a"}}
        maps = {".text.caller": mark, section: mark}
        caller = struct.pack("<I", 0xeb000000), {}
        piece = struct.pack("<I", 0xeb000000), {(0, 28): (("function", "callee", -8),)}
        entries = {"caller": (0, 4), "callee": (8, 4)}
        for offset in (8, 12):
            data = struct.pack("<I", 0xeb000000+(offset-8)//4)+bytes(24)
            table = [(0, "t", "caller"), (4, "t", "gap"), (offset, "t", "callee"),
                     (offset+4, "t", "next")]
            image = ol.cp.Image(data, (0, table))
            old = ol.driver.compare_body(data, 0, image.spans["caller"], caller, {})
            def check(branch, symbols):
                return ol.verify_calls("caller", caller, branch, symbols, image, old, mark, maps, split)
            calls = check(piece, entries)
            self.assertEqual(calls[0]["changed"], offset != 8)
            with self.assertRaises(ConfigError):
                check(piece, dict(entries, callee=(12, 4)))
            with self.assertRaises(ConfigError):
                check((piece[0], {(0, 29): piece[1][0, 28]}), entries)

    def test_zero_storage_requires_exact_boundaries(self):
        im = SimpleNamespace(bases={"flag": ("b", 1)})
        module = SimpleNamespace(sections={".bss": (b"", {("size", 0): 5})})
        with patch.object(ol.kernel_trial, "layout", return_value={(".bss", 0, 5): ("flag", 1)}):
            with self.assertRaisesRegex(ConfigError, "outside zero"):
                ol.bound_data(None, module, im, {"flag": 1})
            with self.assertRaisesRegex(ConfigError, "extent"):
                ol.bound_data(None, module, im, {"flag": 2})

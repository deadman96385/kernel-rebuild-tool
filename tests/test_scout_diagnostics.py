import struct
import unittest

from krlib import scout_diagnostics as diag


class DiagnosticsTests(unittest.TestCase):
    def test_calls_levels_and_multisets(self):
        import capstone
        cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        cs.detail = cs.skipdata = True
        data = struct.pack("<5I", 0xeb000002, 0xeb000001, 0xe3000014, 0xe3400000, 0)
        data += b"\x016device %d\n\0"
        image = data, 0, {}, {16: [("T", "printk")]}
        found = diag.observations(cs, image, dict(offset=0, size=16))
        self.assertEqual(found["target", "printk"], [0, 4])
        self.assertEqual(found["level", "6"], [12])
        self.assertEqual(len([k for k in found if k[0] == "format"]), 1)

    def test_formats_independent_of_log_level(self):
        a, b = [dict(diag.describe({}, "reference", 4, "\x01"+level+"format %ld")) for level in "36"]
        self.assertEqual(a["format"], b["format"])
        self.assertNotEqual(a["level"], b["level"])
        labels = {4: [("D", "mask")], 8: [("t", "one"), ("t", "two")]}
        self.assertEqual(list(diag.describe(labels, "call", 8, None)), [])
        self.assertEqual(list(diag.describe(labels, "tail", 4, None)), [])
        self.assertEqual(list(diag.describe(labels, "reference", 4, None)), [("data", "mask")])

    def test_isolate_sources_and_opposite_directions(self):
        def site(src, a, b, verified=False):
            return dict(source=src, kind="target", item="printk", stock=range(a), linked=range(b),
                        verified=verified)
        rows = diag.summarize([site("a", 2, 0), site("a", 4, 1), site("a", 1, 0, True),
                               site("a", 0, 8), site("b", 1, 0)])
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0], dict(source="a", kind="target", item="printk", excess="stock",
                                       callers=3, difference=6, verified=1, remaining=2))

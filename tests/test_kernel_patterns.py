from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest

from krlib import kernel_image
from krlib.arm64_aligned import Reader
from krlib.kernel_patterns import edit, explain, literal, missing, named, patterns, search
from tests.test_arm64_aligned import BASE, RET, bl, words


def run(found, offsets=None):
    return patterns(found, offsets or {n: 0x1000*i for i, n in enumerate(found)}, {})


class Patterns(unittest.TestCase):
    def test_numbers_with_one_distance_are_lines(self):
        # Values of GEM trial 83.
        rows = run({"cam_ife_get_bus_dmi_debug": [(0, "value", "0x182b", "0x1842")],
                    "cam_ife_mgr_cmd": [(8, "value", "0x11ca", "0x11e1"), (12, "value", "0x11d0", "0x11e7")]})
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["pattern"], rows[0]["change"], rows[0]["functions"], rows[0]["places"]), ("lines", "+23", 2, 3))
        self.assertIn(f"above built line {0x11e1}", rows[0]["detail"])

    def test_one_number_is_not_called_a_line(self):
        self.assertEqual(run({"psi_trigger_create": [(0, "value", "0x63", "0x1")]})[0]["pattern"], "number")

    def test_equal_distance_far_away_stays_separate(self):
        found = {n: [(0, "value", hex(v), hex(v+1)), (4, "value", hex(v+5), hex(v+6))] for n, v in (("a", 100), ("b", 200))}
        self.assertEqual(len(run(found, {"a": 0, "b": 0x8000})), 1)
        self.assertEqual(len(run(found, {"a": 0, "b": 0x80000})), 2)

    def test_field_address_belongs_to_the_moved_fields(self):
        rows = run({"sx9310_read_raw": [(0, "field", "0x538", "0x530"), (4, "value", "0x550", "0x548")],
                    "sx9310_write_raw": [(0, "field", "0x38", "0x30")]})
        self.assertEqual([(r["pattern"], r["change"], r["functions"], r["places"]) for r in rows], [("fields", "-8", 2, 3)])
        self.assertIn("lowest shifted offset: stock 0x38, built 0x30", rows[0]["detail"])

    def test_one_flag_in_distant_drivers(self):
        rows = run({"qmp_mbox_probe": [(0, "value", "0x81", "0x4081")], "qcom_smp2p_probe": [(0, "value", "0x2000", "0x6000")]},
                   {"qmp_mbox_probe": 0, "qcom_smp2p_probe": 0x900000})
        self.assertEqual([(r["pattern"], r["change"], r["functions"]) for r in rows], [("flag", "bit 0x4000 only in built", 2)])

    def test_register_pairs_are_not_mixed_with_bytes(self):
        self.assertEqual({r["pattern"] for r in run({"a": [(0, "field", "pair 1", "pair 2"), (4, "field", "0x8", "0x9")]})},
                         {"number", "fields"})

    def test_callback_type(self):
        # venus_hfi_pm_handler of GEM trial 83
        rows = [(at, "value", hex(x), hex(y)) for at, (x, y) in
                zip((40, 44, 48, 52), ((0x29b2, 0x4c34), (0x416d, 0x37df), (0x7066, 0x25b6), (0xffc8, 0x9e3a)))]
        found = run({"venus_hfi_pm_handler": rows+[(80, "value", "0x3", "0x5")]})
        self.assertEqual([(r["pattern"], r["places"]) for r in found], [("type", 4), ("number", 1)])

    def test_adjacent_line_numbers_are_no_type(self):
        self.assertEqual(run({"a": [(4*i, "value", hex(1000*i+9), hex(1000*i+609)) for i in range(4)]})[0]["pattern"], "lines")

    def test_text_edits(self):
        self.assertEqual(edit("'BAM handle:0x%lx.'", "'BAM handle:0x%pK.'"), (("%lx", "%pK"),))
        self.assertEqual(edit("'%s: failed'", "'\\x013%s: failed'"), (("", "\\x013"),))
        rows = run({"sps_h2bam": [(0, "string", "'a 0x%lx.'", "'a 0x%pK.'")],
                    "sps_disconnect": [(0, "string", "'src 0x%lx dest 0x%lx'", "'src 0x%pK dest 0x%pK'")],
                    "other": [(0, "string", "'one'", "'two'")]})
        self.assertEqual([(r["functions"], r["change"]) for r in rows], [(2, "%lx -> %pK"), (1, "one -> two")])


def image(call, texts, pad=0):
    raw = bytearray(0x1000)
    raw[56:60] = b"ARM\x64"
    raw[0x100:0x100+8+4*pad] = words(bl(0x100, call), *[0xd503201f]*pad, RET)
    blob = b"\0".join(texts)+b"\0"
    raw[0x400:0x400+len(blob)] = blob
    table = [(0, "T", "_text"), (0x100, "t", "caller"), (0x180, "t", "first.cfi"), (0x190, "t", "second.cfi"),
             (0x400, "T", "_etext"), (0x800, "T", "__init_begin")]
    return kernel_image.Image(bytes(raw), BASE, table)


class Sides(unittest.TestCase):
    def test_calls_of_one_side_only(self):
        a, b = image(0x180, [b"x"]), image(0x190, [b"x"], pad=2)
        old, new = explain(a, b, 0x100, 8, 0x100, 16, Reader(a), Reader(b))
        self.assertEqual((named(old), named(new)), ("call first", "call second"))
        self.assertEqual(explain(a, a, 0x100, 8, 0x100, 8, Reader(a), Reader(a)), ({}, {}))

    def test_missing_texts(self):
        a = image(0x180, [b"same text", b"handle 0x%lx here\n", b"stock alone", b"shared tail"])
        b = image(0x180, [b"same text", b"handle 0x%pK here\n", b"other things: 5", b"longer shared tail"])
        rows = missing(a, b, [dict(symbol="user", only_stock="call x; text 'stock alone'"),
                              dict(symbol="cut", only_stock="")],
                       {"printer": [(0, "string", "'handle 0x%lx here\\n'", "'handle 0x%pK here\\n'"), (4, "string", "'cut off", "'x'")]})
        self.assertEqual([(r["status"], r["text"], r["functions"]) for r in rows],
                         [("changed", r"'handle 0x%lx here\n'", "printer"), ("stock only", "'stock alone'", "user"),
                          ("built only", "'longer shared tail'", ""), ("built only", "'other things: 5'", "")])

    def test_a_new_log_level_is_a_change(self):
        # The old text is still there as the end of the new one.
        rows = missing(image(0x180, [b"%s: failed to retrieve HW ID"]), image(0x180, [b"\x013%s: failed to retrieve HW ID"]))
        self.assertEqual([r["status"] for r in rows], ["changed"])

    def test_no_sections_gives_no_list(self):
        a = image(0x180, [b"some text"])
        bare = kernel_image.Image(a.data, BASE, [r for r in a.table if r[2] != "_etext"])
        self.assertEqual(missing(a, bare), [])

    def test_literal(self):
        self.assertEqual(literal('\x013%s: "bad"\n'), r'%s: \"bad\"\n')

    @unittest.skipUnless(shutil.which("git"), "needs git")
    def test_search_in_a_source_revision(self):
        rows = [dict(status="stock only", text=repr("\x013failed 0x%lx\n")), dict(status="stock only", text="'not there'"),
                dict(status="built only", text="'only in ours'")]
        with TemporaryDirectory() as folder:
            def git(*args):
                subprocess.run(["git", "-C", folder, "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                               check=True, capture_output=True)
            git("init", "-q")
            Path(folder, "a.c").write_text('int x;\npr_err("failed 0x%lx\\n");\nchar *y = "only in ours";\n')
            git("add", ".")
            git("commit", "-q", "-m", "x")
            self.assertEqual(search(folder, "HEAD", rows), 1)
            self.assertEqual([r.get("found") for r in rows], ["HEAD:a.c:2", None, None])
            with self.assertRaises(RuntimeError):
                search(folder, "nosuchrev", rows)


if __name__ == "__main__":
    unittest.main()

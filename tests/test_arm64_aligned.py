from collections import Counter
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest import mock

from krlib import kernel_image, kernel_report
from krlib.arm64_aligned import causes, describe, difference, functions, moves, objects

BASE = 0xffffff8008080000


def words(*values):
    return struct.pack("<%dI" % len(values), *values)


def adrp(reg, pc, target):
    pages = (target >> 12)-(pc >> 12)
    return 0x90000000 | (pages & 3) << 29 | (pages >> 2 & 0x7ffff) << 5 | reg


def ldr(reg, base, offset):
    return 0xf9400000 | offset//8 << 10 | base << 5 | reg


def bl(pc, target):
    return 0x94000000 | (target-pc)//4 & 0x3ffffff


RET = 0xd65f03c0


def kernel(shift=0, called="helper", variable="counter", field=16, bit=5, text=b"hello world"):
    """A caller that uses a variable, a structure field, a flag bit, a string and a call. `shift` moves everything else."""
    at, helper, data = 0x100, 0x180+shift, 0x2000+shift*2
    names = {"counter": data, "other": data+8}
    body = words(adrp(8, at, names[variable]), ldr(8, 8, names[variable] & 4095), ldr(9, 8, field),
                 0x36000000 | bit << 19 | 2 << 5 | 9, bl(at+16, helper if called == "helper" else helper+8),
                 adrp(0, at+20, data+24), 0x91000000 | (data+24 & 4095) << 10, RET)
    raw = bytearray(0x3000)
    raw[56:60] = b"ARM\x64"
    raw[at:at+32] = body
    raw[helper:helper+16] = words(RET, RET, RET, RET)
    raw[data+24:data+24+len(text)+1] = text+b"\0"
    struct.pack_into("<QQQ", raw, 0x2800, BASE+data+64, 1027, BASE+helper)
    table = [(0, "T", "_text"), (at, "t", "caller.12" if shift else "caller.3"), (at+32, "A", "gap"), (helper, "t", "helper"),
             (helper+8, "t", "second"), (helper+16, "A", "pad"), (data, "d", "counter"), (data+8, "d", "other"),
             (data+16, "d", "strings"), (data+64, "d", "ops"), (data+72, "d", "end")]
    return kernel_image.Image(bytes(raw), BASE, table)


def status(a, b, name="caller"):
    return next((r, f) for r, f in functions(a, b) if r["symbol"] == name)


class Aligned(unittest.TestCase):
    def test_moved_addresses_are_the_same(self):
        a, b = kernel(), kernel(shift=0x40)
        self.assertNotEqual(a.data[0x100:0x120], b.data[0x100:0x120])
        row, found = status(a, b)
        self.assertEqual((row["status"], found), ("same", []))

    def test_every_real_change_is_found_and_named(self):
        for change, expected in ((dict(called="second"), [(16, "target", "helper", "second")]),
                                 (dict(variable="other"), [(4, "target", "counter", "other")]),
                                 (dict(field=24), [(8, "field", "0x10", "0x18")]),
                                 (dict(bit=6), [(12, "bit", "5", "6")]),
                                 (dict(text=b"hello there"), [(24, "string", "'hello world'", "'hello there'")])):
            with self.subTest(change):
                row, found = status(kernel(), kernel(shift=0x40, **change))
                self.assertEqual((row["status"], found), ("different", expected))

    def test_undecided_is_never_same(self):
        # Two short texts with different contents have no name to compare.
        row, _ = status(kernel(text=b"ab"), kernel(shift=0x40, text=b"cd"))
        self.assertEqual(row["status"], "unsure")

    def test_length_missing_and_repeated(self):
        a, b = kernel(), kernel()
        b.table = [r if r[2] != "gap" else (r[0]+4, *r[1:]) for r in b.table if r[2] != "second"]
        b = kernel_image.Image(b.data, BASE, b.table)
        self.assertEqual(status(a, b)[0]["status"], "size")
        self.assertEqual(status(a, b, "second")[0]["status"], "absent")

    def test_parts_cover_everything_once(self):
        a, b = kernel(), kernel(shift=0x40)
        whole = [r["symbol"] for r, _ in functions(a, b)]
        split = [r["symbol"] for i in range(3) for r, _ in functions(a, b, i, 3)]
        self.assertEqual(sorted(whole), sorted(split))

    def test_data_pointers_follow_their_target(self):
        a, b = kernel(), kernel(shift=0x40)
        self.assertNotIn("ops", [r["symbol"] for r in objects(a, b)])
        raw = bytearray(b.data)
        struct.pack_into("<Q", raw, 0x2810, BASE+0x180+0x40+8)
        row = next(r for r in objects(a, kernel_image.Image(bytes(raw), BASE, b.table)) if r["symbol"] == "ops")
        self.assertEqual((row["status"], row["reason"], row["stock"], row["trial"]), ("different", "pointer", "helper", "second"))

    def test_changed_initializer_and_line_number(self):
        raw = bytearray(kernel().data)
        raw[0x2000] = 7
        rows = list(objects(kernel(), kernel_image.Image(bytes(raw), BASE, kernel().table)))
        self.assertEqual([(r["symbol"], r["first"], r["reason"]) for r in rows], [("counter", "0x0", "bytes")])
        table = [(0, "T", "_text"), (0x100, "d", "f.descriptor"), (0x128, "d", "end")]
        raw = bytearray(0x200)
        raw[56:60] = b"ARM\x64"
        new = bytearray(raw)
        new[0x120] = 4
        rows = list(objects(*(kernel_image.Image(bytes(x), BASE, table) for x in (raw, new))))
        self.assertEqual([r["status"] for r in rows], ["line"])

    def test_moves_ignore_single_displaced_symbols(self):
        def image(gap, swapped=0):
            return SimpleNamespace(unique={f"s{i}": 16*i+(gap if i >= 6 else 0)+(swapped if i == 3 else 0) for i in range(12)})
        rows = list(moves(image(0), image(8, swapped=400)))
        self.assertEqual([(r["symbol"], r["change"]) for r in rows], [("s6", 8)])

    def test_causes_need_two_functions(self):
        rows = list(causes({"a": [(0, "bit", "5", "6")], "b": [(8, "bit", "5", "6"), (12, "value", "1", "2")],
                            "c": [(0, "code", "", "")], "d": [(0, "code", "", "")]}, {"a": "x.c"}))
        self.assertEqual([(r["functions"], r["kind"], r["files"]) for r in rows], [(2, "bit", "x.c(1) ?(1)")])

    def test_registers_written(self):
        self.assertIn(3, describe(0xf9400023)[3])                  # ldr x3
        self.assertNotIn(3, describe(0xf9000023)[3])               # str x3
        self.assertEqual(describe(0xa9400443)[3], (3, 1))          # ldp x3, x1
        self.assertIn(2, describe(0xf8408443)[3])                  # ldr x3, [x2], #8
        self.assertIn(0, describe(0x94000001)[3])                  # bl
        self.assertEqual(difference(0x52800020, 0x52800040), ("value", "0x1", "0x2"))


class Report(unittest.TestCase):
    def test_summary_and_progress(self):
        a, b = kernel(), kernel(shift=0x40, bit=6)
        with TemporaryDirectory() as folder, mock.patch.object(kernel_image, "pair", return_value=(a, b)):
            dev = SimpleNamespace(arch="arm64", stock_config=None, stock_kernel=None, reports=Path(folder), out=Path("/out"))
            parts = [list(functions(a, b)), "", ("", None), (list(objects(a, b)), list(moves(a, b)), Counter(data=5)), (None, "")]
            result, data, moved = kernel_report.summarize(dev, parts, dict(image="old", open={"helper": "size"}))
            self.assertEqual((result["open"], result["gained"], result["lost"]), ({"caller": "different"}, ["helper"], ["caller"]))
            text = "\n".join(kernel_report.lines(result, data, moved))
            self.assertIn("1 differ", text)
            self.assertIn("Whole image identical: False", text)
            self.assertIn("bit:1", (dev.reports/"arm64-functions.tsv").read_text())

    def test_show_names_symbols(self):
        try:
            import capstone  # noqa: F401
        except ImportError:
            self.skipTest("capstone is missing")
        with mock.patch.object(kernel_image, "pair", return_value=(kernel(), kernel(shift=0x40, bit=6))):
            rows = [r for r in kernel_report.show(None, "caller") if r[0] in "+-"][2:]
        self.assertEqual(rows, ["-tbz w9, #5, +0x14", "+tbz w9, #6, +0x14"])

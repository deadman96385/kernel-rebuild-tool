"""The 32-bit ARM side of the shared kernel tools, on a small made-up kernel."""
from collections import Counter
from contextlib import redirect_stdout
import io
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest import mock

from krlib import arm64_sites, kernel_arm, kernel_bugs, kernel_calls, kernel_exports, kernel_image, open_report, source_versions, toolbox, try_source
from krlib.config import ConfigError

BASE = 0xC0008000
RODATA, INIT, SIZE = 0x200, 0x300, 0x400


def movpair(register, address):
    return [0xE3000000 | (h & 0xF000) << 4 | register << 12 | (h & 0xFFF) | top
            for h, top in ((address & 0xFFFF, 0), (address >> 16, 0x400000))]


def kernel(shift=0, call="helper", text=b"hello %d\0", number=5, field=8, value=1, tail=0):
    """caller uses a helper, a text, a number and a field. ops points to the helper."""
    at = dict(caller=0x20+shift, helper=0x60+shift, other=0x80+shift, ops=0x240+shift, words=0x280+shift)
    body = bytearray(SIZE)
    where = at["caller"]
    code = [0xE92D4010, *movpair(0, BASE+0x210+shift), 0xEB000000 | ((at[call]-where-12-8) >> 2 & 0xFFFFFF),
            0xE3A01000 | number, 0xE5902000 | field, 0xE8BD8010]
    struct.pack_into(f"<{len(code)}I", body, where, *code)
    struct.pack_into("<2I", body, at["helper"], 0xE12FFF1E, 0xE1A00000)
    struct.pack_into("<2I", body, at["other"], 0xE12FFF1E, 0xE1A00000)
    body[0x210+shift:0x210+shift+len(text)] = text
    struct.pack_into("<2I", body, at["ops"], BASE+at["helper"], 7)
    struct.pack_into("<I", body, at["words"], value)
    table = [(0, "T", "_text"), (where, "T", "caller"), (where+len(code)*4+tail, "t", "pad"), (at["helper"], "t", "helper"),
             (at["other"], "t", "other"), (at["other"]+8, "t", "end"), (0x100, "T", "_etext"), (RODATA, "R", "__start_rodata"), (0x208, "r", "first"),
             (at["ops"], "d", "ops"), (at["ops"]+8, "d", "gap"), (at["words"], "d", "words"),
             (at["words"]+4, "d", "after"), (INIT, "R", "__end_rodata"), (INIT, "T", "_sinittext"), (INIT+16, "t", "__proc_info_begin"),
             (INIT+16, "T", "__arch_info_begin"), (SIZE, "B", "_end")]
    return kernel_image.Image(bytes(body), BASE, sorted(table))


def pair(a, b, relocated=None):
    with mock.patch.object(kernel_arm.image_align.builtins, "symbol_table", side_effect=[(BASE, i.table) for i in (a, b)]):
        return kernel_arm.Pair(a, b, relocated)


def judged(a, b, relocated=None):
    return {row["symbol"]: (row["status"], places) for row, places in kernel_arm.functions(pair(a, b, relocated))}


class Loader(unittest.TestCase):
    def test_architecture_comes_from_the_kernel(self):
        self.assertEqual(kernel().arch, "arm")
        with self.assertRaisesRegex(ConfigError, "expected an ARM or ARM64"):
            kernel_image.Image(bytes(64), 0, [(0, "T", "_text")])

    def test_readers_refuse_the_other_architecture(self):
        for part in ("pointers", "fixups"):
            with self.assertRaisesRegex(ConfigError, "reads arm64 code"):
                getattr(kernel(), part)
        dev = SimpleNamespace(arch="arm64", stock_kernel=Path("a"), out=Path("b"))
        with mock.patch.object(kernel_image, "load", return_value=kernel()), self.assertRaisesRegex(ConfigError, "the kernel is arm"):
            kernel_image.pair(dev)
        with mock.patch.object(kernel_image, "pair", return_value=(kernel(), kernel())), self.assertRaisesRegex(ConfigError, "reads arm64"):
            arm64_sites.report(dev)
        with self.assertRaises(ConfigError):
            kernel_calls.direct(0xEB000000, "mips")


class Functions(unittest.TestCase):
    def test_moved_kernel_is_the_same(self):
        result = judged(kernel(), kernel(shift=4))
        self.assertEqual({result[n][0] for n in ("caller", "helper", "other")}, {"same"})

    def test_every_kind_of_change_is_named(self):
        for change, want in ((dict(call="other"), (12, "target", "helper", "other")),
                             (dict(text=b"hello %x\0"), (8, "string", "'hello %d'", "'hello %x'")),
                             (dict(number=6), (16, "value", "0x5", "0x6")), (dict(field=12), (20, "field", "0x8", "0xc"))):
            result = judged(kernel(), kernel(**change))
            self.assertEqual(result.pop("caller"), ("different", [want]))
            self.assertEqual({s for s, _ in result.values()}, {"same"})

    def test_length(self):
        self.assertEqual(judged(kernel(), kernel(tail=4))["caller"][0], "size")

    def test_parts_cover_everything_once(self):
        p = pair(kernel(), kernel())
        whole = [r["symbol"] for r, _ in kernel_arm.functions(p)]
        self.assertEqual(sorted(whole), sorted(r["symbol"] for k in range(3) for r, _ in kernel_arm.functions(p, k, 3)))

    def test_every_bit_of_a_function_matters(self):
        a = kernel()
        for bit in range(0x20*8, 0x3C*8):
            raw = bytearray(a.data)
            raw[bit//8] ^= 1 << bit % 8
            status, places = judged(a, kernel_image.Image(bytes(raw), BASE, a.table))["caller"]
            self.assertEqual((status, bool(places)), ("different", True), bit)

    def test_instruction_fields(self):
        for x, y, kind in ((0xE3A01005, 0xE3001105, "value"), (0xE1D100B4, 0xE1D100B8, "field"), (0xED910A01, 0xED910A02, "field"),
                           (0xE5910004, 0xE5110004, "field"), (0xE0810002, 0xE0810003, "register"), (0xE0810002, 0xE0410002, "code"),
                           (0xE0810002, 0x00810002, "code")):
            self.assertEqual(kernel_arm.difference(x, y)[0], kind, f"{x:x} {y:x}")

    def test_data(self):
        def rows(b, relocated=None):
            tally = Counter()
            return [(r["symbol"], r["status"], r.get("reason")) for r in kernel_arm.objects(pair(kernel(), b, relocated), tally)], tally["data"]
        self.assertFalse({"ops", "words"} & {r[0] for r in rows(kernel(shift=4))[0]})
        self.assertGreater(rows(kernel())[1], 2)
        self.assertEqual(rows(kernel(value=2))[0], [("words", "different", "bytes")])


class Tables(unittest.TestCase):
    def test_calls(self):
        a, b = kernel(), kernel(call="other")
        rows = list(kernel_calls.compare(a.data, b.data, a.table, b.table, Counter(), "arm"))
        self.assertEqual({(r["caller"], r["target"], r["delta"]) for r in rows}, {("caller", "helper", -1), ("caller", "other", 1)})

    def test_exports_have_short_pointers(self):
        data = struct.pack("<4I2I", 1, 2, 3, 4, 77, 88)
        table = [(0, "R", "__start___ksymtab"), (0, "r", "__ksymtab_a"), (8, "r", "__ksymtab_b"), (16, "R", "__stop___ksymtab"),
                 (16, "R", "__start___kcrctab"), (24, "R", "__stop___kcrctab")]
        self.assertEqual(kernel_exports.table(data, table, 4), {"a": (77, "EXPORT_SYMBOL"), "b": (88, "EXPORT_SYMBOL")})
        with self.assertRaises(ConfigError):
            kernel_exports.table(data, table)

    def test_bug_records_drop_the_build_folder(self):
        texts = b"/home/x/fs/a.c\0/home/x/mm/b.c\0"
        data = struct.pack("<IIHHIIHH", BASE+4, BASE+24, 9, 0, BASE+8, BASE+39, 7, 1)+texts
        table = [(0, "T", "__proc_info_begin"), (0, "T", "__arch_info_begin"), (0, "R", "__start___bug_table"), (24, "R", "__stop___bug_table")]
        self.assertEqual(kernel_bugs.of(kernel_image.Image(data, BASE, table)), [(4, b"fs/a.c", 0, 9), (8, b"mm/b.c", 1, 7)])


class Versions(unittest.TestCase):
    def test_direct_comparison_names_the_result(self):
        with TemporaryDirectory() as folder:
            dev = SimpleNamespace(arch="arm", base=Path(folder), out=Path(folder), stock_kernel=Path(__file__), environment=dict)
            results = [("current", dict(f=2, g=0)), ("good", dict(f=0, g=0)), ("bad", dict(f=3, g=1)), ("lacks", dict(g=0)), ("broken", "error")]
            with mock.patch.object(source_versions, "stock_functions", return_value=dict(f=[1]*9, g=[1]*4)), \
                    mock.patch.object(try_source, "run", return_value=results):
                want, _, start, judged_ = source_versions.run(dev, "a.c", [])
        self.assertEqual((want, start), ({"f": {"words": 2}}, 2))
        self.assertEqual(judged_, [("good", {"f": ("explained", 2, 0)}, 0), ("bad", {"f": ("wrong", 2, 3), "g": ("breaks", 0, 1)}, 4),
                                   ("lacks", {"f": ("gone", 2, 9)}, 9), ("broken", {}, "error")])

    def test_module_needs_arm(self):
        with self.assertRaisesRegex(ConfigError, "32-bit ARM"):
            source_versions.run(SimpleNamespace(arch="arm64"), "a.c", [], module=Path("x.ko"))

    def test_owners_from_separate_objects(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root/"fs").mkdir()
            for name in ("a.c", "a.o", "built-in.o"):
                (root/"fs"/name).write_text("")
            dev = SimpleNamespace(arch="arm", base=root, out=root, environment=dict)
            listing = "fs/a.o:00000000 T first\nfs/a.o:00000010 t second\nfs/a.o:         U other\nfs/a.o:00000000 d data\n"
            with mock.patch.object(source_versions.subprocess, "run", return_value=SimpleNamespace(stdout=listing, stderr="")) as nm:
                self.assertEqual(source_versions.separate_objects(dev), ["first\tfs/a.o", "second\tfs/a.o"])
            self.assertEqual(Path(nm.call_args.kwargs["input"]), Path("fs/a.o"))


class Names(unittest.TestCase):
    def test_former_names_still_run(self):
        tools = toolbox.index()
        for old, new in toolbox.FORMER.items():
            self.assertNotIn(old, tools)
            self.assertIn(new, tools)
        with mock.patch.object(toolbox.runpy, "run_module") as run:
            toolbox.run("d.toml", "arm64-report", [])
        self.assertEqual(run.call_args.args[0], "krlib.kernel_report")

    def test_open_report_keeps_its_arguments_and_json(self):
        result = dict(functions=Counter(same=3), groups={"code": ["f"]}, symbols={}, note="", settings=None)
        with TemporaryDirectory() as folder, mock.patch.object(open_report.kernel_report, "main", return_value=result) as run, \
                redirect_stdout(io.StringIO()):
            path = Path(folder)/"x.json"
            open_report.main(["d.toml", "tree", "out", "--json", str(path)])
            self.assertIn('"agree": 3', path.read_text())
        self.assertEqual(run.call_args.args[0], ["d.toml", "--tree", "tree", "--build", "out"])


if __name__ == "__main__":
    unittest.main()

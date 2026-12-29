from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

from krlib import bundle_audit as audit, independent_build as runner, source_bundle as bundle
from krlib.config import ConfigError


class IndependentSource(unittest.TestCase):
    def test_module_edit_preserves_source_body(self):
        body = b"int f(void) { return 1; }\n"
        data = b'#line 1 "/source/x.c"\n'+body
        edit = bundle.module_edit(data, "x.c", "preserve-genksyms")
        self.assertTrue(edit.endswith(body))
        self.assertIn(b"__BASE_FILE__", edit)
        self.assertIn(b'"/source/x.c"', edit)
        relative = bundle.module_edit(body, "dir/x.c", "relative-diagnostics")
        self.assertIn(b'"dir/x.c"', relative)
        self.assertTrue(relative.endswith(body))
        with self.assertRaises(ConfigError):
            bundle.module_edit(data, "dir/x.c", "relative-diagnostics")
        exported = bundle.module_edit(body, "x.c", "export f")
        self.assertEqual(exported, body+b"EXPORT_SYMBOL(f);\n")
        for raw, op in ((body, "preserve-genksyms"), (body, "export absent"),
                        (exported, "export f"), (body, "export f;")):
            with self.assertRaises(ConfigError):
                bundle.module_edit(raw, "x.c", op)

    def test_assembler_and_sdk_paths_are_opt_in(self):
        opts = {}
        run, sdk = Path("/out/run"), Path("/compiler")
        self.assertEqual(runner.debug_flags(opts, run, sdk), ([], []))
        opts["map_assembler_paths"] = True
        with self.assertRaises(ValueError):
            runner.debug_flags(opts, run, sdk)
        opts["stable_debug_paths"] = True
        c, asm = runner.debug_flags(opts, run, sdk)
        self.assertEqual(asm, c+["-Wa,--debug-prefix-map=/out/run=/kernel",
                                "-Wa,--debug-prefix-map=/compiler/package=/sdk"])
        with self.assertRaises(ValueError):
            runner.debug_flags(opts, Path("/bad,path"), sdk)
        opts.pop("map_assembler_paths")
        self.assertEqual(runner.debug_flags(opts, run, sdk), (c[:1], c[:1]))

    def test_binary_utilities_are_pinned(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root/"ld.bfd").write_bytes(b"linker")
            pins = {"LD": {"file": "ld.bfd", "sha256": bundle.sha256(b"linker").hexdigest()}}
            self.assertEqual(runner.binutils_flags(None, {}), [])
            self.assertEqual(runner.binutils_flags(root, pins), [f"LD={root/'ld.bfd'}"])
            for where, wanted in ((root, {}), (None, pins)):
                with self.assertRaises(ValueError):
                    runner.binutils_flags(where, wanted)
            (root/"ld.bfd").write_bytes(b"other")
            with self.assertRaises(ValueError):
                runner.binutils_flags(root, pins)

    def test_module_steps_cover_each_module_once(self):
        first = dict(name="dsp", files=["a.ko"], sees=[])
        second = dict(name="codecs", files=["b.ko"], sees=["dsp"])
        files = ["a.ko", "b.ko"]
        self.assertEqual(runner.module_steps([first, second], files), [first, second])
        for steps in ([second, first], [first], [first, second, dict(name="x", files=["a.ko"], sees=[])],
                      [first, dict(second, name="dsp")], [first, dict(second, name="../x")],
                      [first, dict(second, extra=1)], [first, dict(second, files=["c.ko"])]):
            with self.assertRaises(ValueError):
                runner.module_steps(steps, files)

    def test_stock_certificate_is_exact(self):
        cert = b"\x30\x82\x00\x04body"
        data = b"pad!"+cert+b"rest"
        marks = [(4, "T", "__cert_list_start"), (12, "T", "__cert_list_end")]
        pin = bundle.sha256(cert).hexdigest()
        self.assertEqual(bundle.stock_certificate(data, marks, pin), cert)
        for raw, table, wanted in ((data, marks, "0"*64), (data, marks[:1], pin), (data, marks+marks[:1], pin),
                                   (data, [marks[0], (13, "T", "__cert_list_end")], pin),
                                   (b"\0"*len(data), marks, pin)):
            with self.assertRaises(ConfigError):
                bundle.stock_certificate(raw, table, wanted)

    def test_filename_after_unrelated_nonzero_data(self):
        origin = 0x8000
        table = [(0, "D", "__start___bug_table"), (12, "D", "__stop___bug_table")]
        raw = struct.pack("<IIHH", origin+12, origin+16, 100, 1)+b"xxxx/root/unit.c\0"
        self.assertEqual(bundle.bug_entries(raw, origin, table, b"/root/"), {"unit.c": [(16, 100, 1)]})
        self.assertEqual(bundle.bug_entries(raw, origin, table, b"/notroot/"), {})
        for marks, image in ((table[:-1], raw), (table*2, raw), (table, raw[:-1]),
                             (table, b"\0"*4+raw[4:]), (table, raw[:8]+bytes(2)+raw[10:])):
            with self.assertRaises(ConfigError):
                bundle.bug_entries(image, origin, marks, b"/root/")

    def test_separate_peripheral_image(self):
        data = b"data1234"
        symbols = [(0, "D", "peripheral"), (4, "d", "next")]
        record = dict(name="peripheral", start=0, bytes=4, sha256=bundle.sha256(data[:4]).hexdigest())
        self.assertEqual(bundle.peripheral(data, symbols, record), b"data")
        for altered in ([(0, "T", "peripheral"), symbols[1]], symbols[:1],
                        symbols+[(2, "D", "alias")], symbols+[(6, "D", "peripheral")]):
            with self.assertRaises(ConfigError):
                bundle.peripheral(data, altered, record)
        with self.assertRaises(ConfigError):
            bundle.peripheral(b"x"+data[1:], symbols, record)

    def test_archive_clock_is_narrow(self):
        prefix = b"quiet_cmd_initfs = GEN $@\n"
        target = b"      cmd_initfs = $(initramfs) -o $@ $(ramfs-args)\n"
        self.assertEqual(bundle.initramfs_clock(prefix+target, 15), prefix+target.replace(
            b"$(initramfs)", b"KBUILD_BUILD_TIMESTAMP=@15 $(initramfs)"))
        for data, stamp in ((prefix, 10), (target*2, 15), (target, "15"), (target, 0), (target, 2**32)):
            with self.assertRaises(ConfigError):
                bundle.initramfs_clock(data, stamp)

    def test_inventory_detects_changed_source_modes_and_links(self):
        with TemporaryDirectory() as root:
            tree = Path(root)/"source"
            tree.mkdir()
            item = tree/"helper"
            item.write_text("abc")
            link = tree/"other"
            link.symlink_to("helper")
            first = runner.sources(tree)
            self.assertEqual(first["other"], ["link", "helper"])
            item.write_text("def")
            self.assertNotEqual(first, runner.sources(tree))
            changed = runner.sources(tree)
            item.chmod(0o755)
            self.assertNotEqual(changed, runner.sources(tree))
            (tree/"escape").symlink_to("..")
            with self.assertRaises(ValueError):
                runner.sources(tree)

    def test_exact_bytes_and_trailing_data(self):
        for a, b, pos in ((b"a", b"a", None), (b"a", b"a\x00", 1),
                          (b"abc", b"abd", 2), (b"", b"b", 0)):
            result = audit.difference(a, b)
            self.assertEqual(result["first_difference"], pos)
            self.assertEqual(result["equal"], pos is None)

    def test_crc_missing_extra_changed_and_repeated(self):
        raw = struct.pack("<3I", 4, 5, 6)
        stock = [(i*4, "r", "__kcrctab_"+name) for i, name in enumerate(("same", "lost", "changed"))]
        lines = ["0x4\tsame\tvmlinux", "0x6\tadded\tvmlinux", "0x5\tchanged\tvmlinux"]
        self.assertEqual(audit.exports(raw, stock, lines), dict(stock=3, candidate=3, matching=1,
                         absent=["lost"], extra=["added"], changed=["changed"]))
        for entries, target in ((stock*2, lines), (stock, lines*2), (stock, ["0x1\tother\tmodule"])):
            with self.assertRaises(ConfigError):
                audit.exports(raw, entries, target)

    def test_linked_export_name_class_value_and_version(self):
        raw = struct.pack("<III", 0x1014, 0x100c, 77)+b"hello\0"+bytes(6)
        symbols = [(8, "r", "__kcrctab_hello"), (20, "T", "hello")]
        for suffix in ("", "_gpl", "_unused", "_unused_gpl", "_gpl_future"):
            for label, start, stop in (("ksymtab", 0, 8), ("kcrctab", 8, 12)):
                symbols.extend([(stop if suffix else start, "R", "__start___"+label+suffix),
                                (stop, "R", "__stop___"+label+suffix)])
        table = audit.tables(raw, 0x1000, symbols)
        self.assertEqual(table, {"hello": ("EXPORT_SYMBOL", 77)})
        line = ["0x4d\thello\tvmlinux\tEXPORT_SYMBOL"]
        self.assertTrue(audit.check_abi(table, table, line)["identical"])
        self.assertEqual(audit.check_abi({"hello": ("EXPORT_SYMBOL_GPL", 77)}, table, line)["changed_classes"],
                         ["hello"])
        for index in (0, 4, 12):
            mutant = bytearray(raw)
            mutant[index] ^= 1
            with self.assertRaises(ConfigError):
                audit.tables(mutant, 0x1000, symbols)
        with self.assertRaises(ConfigError):
            audit.check_abi(table, table, [line[0]+"_GPL"])
        with self.assertRaises(ConfigError):
            audit.tables(raw, 0x1000, symbols+symbols[-1:])

    def test_determinism_is_separate_from_stock(self):
        pins = dict(Image="1", vmlinux="a", wlan="b")
        result = audit.repeat(pins, dict(pins, vmlinux="c"), ["Image", "wlan"])
        self.assertEqual(result["delivery_differences"], [])
        self.assertEqual(result["different"], ["vmlinux"])
        with self.assertRaises(ConfigError):
            audit.repeat(pins, pins, ["missing"])
        with self.assertRaises(ConfigError):
            audit.repeat(pins, dict(Image="1"), ["Image"])

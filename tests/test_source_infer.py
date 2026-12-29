"""Synthetic ARM cases for inferred source and linked record boundaries."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import focaltech, source_infer as infer
from krlib.config import ConfigError


class SourceInference(unittest.TestCase):
    def test_private_chip_table_label(self):
        labels = [".Lfts_get_chip_types.ctype", ".L__const.fts_get_chip_types.ctype"]
        for label in labels:
            entries = [(472, label, 10)]
            self.assertEqual(infer.chip_literal(entries, {}), label)
            for bad in ([], entries*2, [(472, name, 10) for name in labels],
                        [(472, label, 11)], [(472, label+"2", 10)]):
                with self.assertRaises(ConfigError):
                    infer.chip_literal(bad, {})
            with self.assertRaises(ConfigError):
                infer.chip_literal(entries, {labels[0]: {4}})

    def test_conditional_word_and_byte_defaults(self):
        code = [0xe3000030, 0xe3400000, 0xe5900000,
                0xe5901004, 0xe3710001, 0x03a01022, 0x05801004,
                0xe5d02008, 0xe35200ff, 0x03a02000, 0x05c02008, 0xe12fff1e]
        table = [(0, "t", "init"), (48, "B", "info"), (52, "B", "other")]
        spec = dict(caller="init", state="info", guard="FIXED", prefix="FIX_", file="a.c")
        raw = (b"void init(void)\n{\n#if !defined(FIXED)\n\tread_info();\n#else\n"
               b"\tinfo->rows = FIX_rows;\n\tinfo->flag = FIX_flag;\n#endif\n\tfinish();\n}\n")
        files = {"a.c": raw}
        image = struct.pack("<12I", *code)
        report = infer.conditional_defaults(image, 0, table, files, spec)
        self.assertEqual(report["stores"], [dict(field="rows", offset=4, width=4, value=34),
                                            dict(field="flag", offset=8, width=1, value=0)])
        self.assertIn(b"if (info->rows == U32_MAX)\n\t\tinfo->rows = 34;", files["a.c"])
        self.assertIn(b"offsetof(typeof(*info), flag) != 8", files["a.c"])
        self.assertIn(b"if (info->flag == U8_MAX)\n\t\tinfo->flag = 0;", files["a.c"])
        self.assertTrue(files["a.c"].endswith(b"#endif\n\tfinish();\n}\n"))
        for pos, mask in ((0, 4), (2, 4), (3, 1), (4, 1), (5, 256), (6, 4), (7, 1<<22),
                          (8, 1), (9, 1<<12), (10, 1<<28)):
            changed = code.copy()
            changed[pos] ^= mask
            with self.subTest(pos=pos), self.assertRaises(ConfigError):
                infer.default_stores(changed, 48, 2)
        for bad in (raw*2, raw.replace(b"FIX_flag", b"other"), raw.replace(b"FIXED", b"OFF"),
                    raw.replace(b"info->flag", b"device->flag"), raw.replace(b"flag", b"rows")):
            with self.assertRaises(ConfigError):
                infer.conditional_defaults(image, 0, table, {"a.c": bad}, spec)

    def test_short_read_cleanup_edge(self):
        stock = struct.pack("<8I", 0xe3540040, 0xba000004, 0, 0, 0xe3540c01, 0, 0, 0)
        trial = bytearray(stock)
        struct.pack_into("<I", trial, 4, 0xba000001)
        self.assertEqual(focaltech.short_read_edge(stock, trial, 4, 64, 256), (16, 28))
        for pos, value in ((0, 0xe3540041), (4, 0x1a000004), (4, 0xba000006),
                           (4, 0xba000001), (16, 0xe3550c01), (16, 0xe3540c02)):
            changed = bytearray(stock)
            struct.pack_into("<I", changed, pos, value)
            with self.subTest(pos=pos, word=value), self.assertRaises(ConfigError):
                focaltech.short_read_edge(changed, trial, 4, 64, 256)

    def test_short_read_requires_stack_storage(self):
        raw = b"""#define PROC_BUF_SIZE 256
static ssize_t read_info(size_t count)
{
    int buflen = count;
    u8 tmpbuf[PROC_BUF_SIZE] = { 0 };
    u8 *readbuf;
    if (buflen > PROC_BUF_SIZE) {
        readbuf = (u8 *)kzalloc(buflen * sizeof(u8), GFP_KERNEL);
    } else {
        readbuf = tmpbuf;
    }
    switch (mode) {
    case PROC_GET_DRIVER_INFO:
        if (buflen >= 64) {
            readbuf[0] = value;
        }
        break;
    }
    if ((buflen > PROC_BUF_SIZE) && readbuf) {
        kfree(readbuf);
    }
    return 0;
}
"""
        changed, size, bound = focaltech.short_read_source(raw, "read_info")
        self.assertEqual((size, bound), (64, 256))
        self.assertIn(b"if (buflen < 64)\n            return 0;", changed)
        for old, new in [(b"256", b"32"), (b"readbuf = tmpbuf", b"readbuf = other"),
                         (b"kfree", b"release"), (b">= 64", b">= 0")]:
            with self.assertRaises(ConfigError):
                focaltech.short_read_source(raw.replace(old, new), "read_info")

    def test_formatted_version(self):
        table = [(0, "t", "read"), (32, "T", "snprintf"), (64, "r", "strings")]
        image = bytearray(128)
        struct.pack_into("<7I", image, 0, 0xe3002040, 0xe3003050, 0xe0860007, 0xe0441007,
                         0xe3402000, 0xe3403000, 0xeb000000)
        image[64:68] = b"%s\n\0"
        image[80:89] = b"3.7_A_02\0"
        header = b'#define DRIVER_VERSION "1.2"\n'
        spec = dict(caller="read", header="test.h", macro="DRIVER_VERSION")
        files = {"test.h": header}
        result = infer.version_literal(image, 0, table, files, spec)
        self.assertEqual(result["call"], 24)
        self.assertEqual(files["test.h"], header.replace(b"1.2", b"3.7_A_02"))
        for offset in (0, 4, 24, 64, 80):
            bad = image.copy()
            bad[offset] ^= 0x40
            with self.assertRaises(ConfigError):
                infer.version_literal(bad, 0, table, files, spec)
        with self.assertRaises(ConfigError):
            infer.version_literal(image, 0, table, {"test.h": header*2}, spec)

    def test_ambiguous_or_unrelated_sources_stay_open(self):
        wanted = {"a", "b"}
        for candidates in ({"x": {"c"}}, {"x": {"a"}, "y": {"b"}}):
            with self.assertRaises(ConfigError):
                focaltech.best_literals(wanted, candidates)
        choices = {"x": {"a"}, "y": {"a", "b", "c"}}
        self.assertEqual(focaltech.best_literals(wanted, choices), "y")

    def test_ordered_substrings(self):
        image = bytearray(256)
        table = [(0, "T", "choose"), (80, "t", "strstr"), (128, "D", "boot_command_line"),
                 (144, "r", "strings")]
        code = [0xe92d4080, 0xe3000080, 0xe3001090, 0xe3400000, 0xe3401000, 0xeb00000d,
                0xe1a01000, 0xe3a00003, 0xe3510000, 0x18bd8080, 0xe3000080, 0xe30010a0,
                0xe3400000, 0xe3401000, 0xeb000004, 0xe1a01000, 0xe3a00002, 0xe3510000,
                0x03e00000, 0xe8bd8080]
        struct.pack_into("<20I", image, 0, *code)
        image[144:149] = b"first"
        image[160:166] = b"second"
        source, evidence = infer.selector(bytes(image), 0, table, "choose")
        self.assertEqual(evidence["results"], [3, 2])
        self.assertIn(b'"first"', source)
        self.assertIn(b"return -1;", source)
        for at in (4, 20, 72):
            changed = image.copy()
            changed[at] ^= 1
            with self.assertRaises(ConfigError):
                infer.selector(bytes(changed), 0, table, "choose")
        image[144] = ord('"')
        with self.assertRaises(ConfigError):
            infer.selector(bytes(image), 0, table, "choose")

    def test_chip_copy_requires_complete_load_and_store(self):
        code = [0xe30b0040, 0xe3590002, 0xe34c0106, 0xe1d010b8,
                0xe1ca12b2, 0xe1c000d0, 0xe58a001a, 0xe58a101e]
        self.assertEqual(list(infer.copies(code)), [dict(low=0, high=8, address=0xc106b040, field=26)])
        for i in range(3, 8):
            changed = code.copy()
            changed[i] ^= 1
            self.assertFalse(list(infer.copies(changed)))
        code[1] = 0xe3a00000
        self.assertFalse(list(infer.copies(code)))

    def test_module_metadata_excludes_payloads(self):
        image = bytearray(96)
        table = [(0, "D", "fw_file"), (16, "D", "fw_file2"), (40, "D", "module_list"),
                 (96, "D", "end")]
        for i, (addr, size) in enumerate(((0, 16), (16, 24))):
            struct.pack_into("<I16sII", image, 40+i*28, i, b"", 1024+addr, size)
        names = ["fw_file", "fw_file2"]
        source, records = focaltech.modules(image, 1024, table, names)
        self.assertEqual(records, dict(fw_file=16, fw_file2=24))
        self.assertIn(b"extern u8 fw_file2[24];", source)
        image[:40] = b"X"*40
        self.assertEqual(focaltech.modules(image, 1024, table, names)[0], source)
        for at in (40, 44, 60, 64, 88, 92):
            changed = image.copy()
            changed[at] ^= 1
            with self.assertRaises(ConfigError):
                focaltech.modules(changed, 1024, table, names)

    def test_bss_slot_rejects_unknown_aliases_and_extents(self):
        table = [(0, "B", "fts_ftest"), (4, "B", "fwupgrade"), (4, "B", "other"), (8, "B", "next")]
        self.assertEqual(focaltech.pointer_slot(table, 4096, "other"), 4100)
        for changed in (table[:2]+table[3:], table[:-1]+[(12, "B", "next")],
                        table[:3]+[(4, "B", "extra"), table[-1]], table+[(12, "B", "other")]):
            with self.assertRaises(ConfigError):
                focaltech.pointer_slot(changed, 4096, "other")

    def test_macro_shape_and_repeatability(self):
        for data in (b"", b"#define MODE(X) X", b"#define MODE 0\n#define MODE 0", b"#define MODE 0\\\n+1"):
            with self.assertRaises(ConfigError):
                infer.replace_macro(data, b"MODE", b"0", b"#define MODE 1")

    def test_copy_boundary(self):
        code = [0xe3000040, 0xe3590002, 0xe3400000, 0xe1d010b8,
                0xe1ca12b2, 0xe1c000d0, 0xe58a001a, 0xe58a101e]
        image = bytearray(100)
        struct.pack_into("<8I", image, 0, *code)
        spec = dict(anchors=["left", "middle", "right"], probe="probe")
        table = [(0, "t", "probe"), (32, "r", "left"), (40, "r", "middle"),
                 (76, "r", "right"), (96, "r", "end")]
        self.assertEqual(infer.stock_chip(image, 0, table, spec)[1][0]["address"], 64)
        for addr in (32, 63, 72, 80):
            image[0] = addr
            with self.assertRaises(ConfigError):
                infer.stock_chip(image, 0, table, spec)

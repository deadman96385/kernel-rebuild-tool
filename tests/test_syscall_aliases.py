"""Synthetic source, ARM symbol and registration fixtures. No target builds needed."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import syscall_aliases as sa
from krlib.config import ConfigError
from krlib.corpus_profile import Image


HEADER = "".join("#define "+name+body.replace("\n", "\\\n")+"\n"
                 for name, body in sa.MACROS.items()).encode()
DECL = "SYSCALL_DEFINE2(sample, unsigned int, fd,\n const char __user *, buf) { return fd; }\n"
TABLE = "0 common sample sys_sample\n1 oabi old sys_old\n2 common next sys_next sys_compat\n3 common unused\n"
GENERATED = "NATIVE(0, sys_sample)\nCOMPAT(2, sys_next, sys_compat)\n"
COUNT = "#define __NR_syscalls 4\n"
SLOTS = ["sys_sample", sa.NI, "sys_next", sa.NI]


class SourceTests(unittest.TestCase):
    def test_macro_chain(self):
        sa.aliases(HEADER)
        for bad in (HEADER.replace(b"x, sname, __VA_ARGS__", b"x, name, __VA_ARGS__"),
                    HEADER.replace(b"(3, _##name", b"(2, _##name"),
                    HEADER.replace(b"alias(", b"aligned("),
                    HEADER.replace(b"SyS##name", b"sys##name", 1),
                    HEADER+b"#undef SYSCALL_DEFINE1\n",
                    b"#if 0\n"+HEADER+b"#endif\n", b"/*"+HEADER+b"*/"):
            with self.assertRaises(ConfigError):
                sa.aliases(bad)

    def test_plain_macro_only(self):
        self.assertEqual(sa.definitions("\n"+DECL), {"SyS_sample": dict(line=2, arity=2)})
        for n in range(1, 7):
            args = ", ".join(f"int, param{i}" for i in range(n))
            snippet = f"SYSCALL_DEFINE{n}(foo, {args})\n{{return 0;}}"
            self.assertEqual(sa.definitions(snippet)["SyS_foo"]["arity"], n)
        for bad in (DECL+DECL, "COMPAT_"+DECL, DECL.replace("2(", "1("),
                    DECL.replace("2(", "0("), DECL.replace("2(", "7("),
                    DECL.replace("*, buf", "*, fd"), DECL.replace("sample", "a+b"),
                    "/*"+DECL+"*/", "#if 0\n"+DECL+"#endif", "#define sample xyz\n"+DECL,
                    "#define SYSCALL_DEFINE2(...) ignored\n"+DECL, DECL[:-2],
                    'const char *msg = "SYSCALL_DEFINE1(sample, int, fd) {return fd;}";'):
            with self.subTest(bad=bad):
                self.assertFalse(sa.definitions(bad))

    def test_native_generation_and_holes(self):
        self.assertEqual(sa.native_slots(TABLE, GENERATED, COUNT), SLOTS)
        for bad in ((TABLE+TABLE, GENERATED, COUNT),
                    (TABLE, GENERATED.replace("sys_next", "sys_compat"), COUNT),
                    (TABLE, GENERATED.replace("NATIVE", "COMPAT"), COUNT),
                    (TABLE, GENERATED, COUNT.replace("4", "3")),
                    (TABLE.replace("2 common", "2 eabi"), GENERATED, COUNT),
                    (TABLE, GENERATED, COUNT+COUNT)):
            with self.assertRaises(ConfigError):
                sa.native_slots(*bad)


def image(origin):
    data = struct.pack("<4I", origin+16, origin+24, origin+20, origin+24)+bytes(12)
    return Image(data, (origin, [(0, "T", sa.TABLE), (16, "T", "SyS_sample"), (16, "T", "sys_sample"),
                                 (20, "T", "sys_next"), (24, "T", sa.NI), (28, "D", "end")]))


def index(im):
    names = {n: [(next(iter(im.addresses[n])), 4, 18, 0, 1)]
             for n in ("SyS_sample", "sys_sample", "sys_next", sa.NI)}
    names[sa.TABLE] = [(im.origin, 16, 17, 0, 1)]
    starts = {im.origin: [sa.TABLE], im.origin+16: ["sys_sample", "SyS_sample"],
              im.origin+20: ["sys_next"], im.origin+24: [sa.NI]}
    return sa.Symbols(names, starts, {im.origin: {"$d"}, im.origin+16: {"$a"}},
                      ["sample.c"], 1, im.origin, im.data)


class RegistrationTests(unittest.TestCase):
    def setUp(self):
        self.images = (image(0x1000), image(0x2000))
        self.symbols = index(self.images[1])

    def test_table_in_both_images(self):
        proof = sa.checked_table(self.symbols, SLOTS, self.images)
        self.assertEqual(proof["stock"]["size"], 16)
        self.assertNotEqual(proof["stock"]["sha256"], proof["linked"]["sha256"])
        for side in range(2):
            for slot in range(4):
                inputs = deepcopy(self.images)
                raw = bytearray(inputs[side].data)
                raw[slot*4] ^= 4
                inputs[side].data = bytes(raw)
                with self.assertRaises(ConfigError):
                    sa.checked_table(self.symbols, SLOTS, inputs)

    def test_relocation_coverage_and_zero_addends(self):
        class Relocations(dict):
            def iter_relocations(self):
                return self.records

        class Name(dict):
            def __init__(self, name):
                self.name = name
                super().__init__(st_other={"visibility": "STV_DEFAULT"}, st_shndx="SHN_UNDEF",
                                 st_info={"bind": "STB_GLOBAL", "type": "STT_NOTYPE"},
                                 st_value=0, st_size=0)

        rel = Relocations(sh_type="SHT_REL", sh_info=1, sh_link=3)
        rows = [dict(r_offset=4*i, r_info_type=2, r_info_sym=i) for i in range(4)]
        tab = SimpleNamespace(name=".symtab", get_symbol=lambda i: Name(SLOTS[i]))
        elf = Mock(iter_sections=lambda: [rel], get_section=lambda _: tab)
        unit = index(image(0))
        unit.data = bytes(16)
        with patch.object(sa, "ELFFile", return_value=elf), patch.object(sa, "symbols", return_value=unit):
            rel.records = rows
            path = Path(__file__)
            self.assertEqual(sa.registration(path, SLOTS), 0)
            for records in (rows[:-1], rows+[rows[0]], [dict(rows[0], r_info_type=28)]+rows[1:],
                            [dict(rows[0], r_offset=1)]+rows[1:], [dict(rows[0], r_info_sym=1)]+rows[1:]):
                rel.records = records
                with self.assertRaises(ConfigError):
                    sa.registration(path, SLOTS)
            rel.records = rows
            unit.data = bytes(15)+b"\x01"
            with self.assertRaisesRegex(ConfigError, "nonzero"):
                sa.registration(path, SLOTS)

    def test_reject_truncation_or_wrong_symbol_kind(self):
        for change in (lambda e: e.names[sa.TABLE].append(e.names[sa.TABLE][0]),
                       lambda e: e.names.update(sys_call_table=[(0x2000, 12, 17, 0, 1)]),
                       lambda e: e.names.update(sys_next=[(0x2014, 4, 34, 0, 1)]),
                       lambda e: e.names.update(sys_next=[(0x2014, 4, 17, 0, 1)]),
                       lambda e: e.markers.update({0x2010: {"$t"}})):
            idx = deepcopy(self.symbols)
            change(idx)
            with self.assertRaises(ConfigError):
                sa.checked_table(idx, SLOTS, self.images)
        with self.assertRaises(ConfigError):
            sa.checked_table(self.symbols, SLOTS, self.images[:1])

    def test_reject_extra_alias_wrong_binding_and_bad_size(self):
        self.assertEqual(sa.pair(self.symbols, "SyS_sample", "sys_sample"), (0x2010, 4))
        for change in (lambda e: e.names["sys_sample"].append(e.names["sys_sample"][0]),
                       lambda e: e.starts[0x2010].append("unexpected"),
                       lambda e: e.names.update(sys_sample=[(0x2010, 4, 34, 0, 1)]),
                       lambda e: e.names.update(sys_sample=[(0x2010, 8, 18, 0, 1)]),
                       lambda e: e.names.update(sys_sample=[(0x2010, 4, 18, 0, 2)]),
                       lambda e: e.names.update(sys_sample=[(0x2014, 4, 18, 0, 1)])):
            idx = deepcopy(self.symbols)
            change(idx)
            self.assertIsNone(sa.pair(idx, "SyS_sample", "sys_sample"))

    def test_candidate_filters_and_private_span(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        c, obj = root/"sample.c", root/"sample.o"
        c.write_text(DECL)
        obj.touch()
        cmd = root/".sample.o.cmd"
        cmd.write_text(str(root/"include/linux/syscalls.h")+"\n")
        ctx = sa.Context(root, root, self.images, self.symbols, {"sample": [0]}, {})
        unit = index(image(0))
        with patch.object(sa, "ELFFile"), patch.object(sa, "symbols", return_value=unit):
            rejected = {}
            got = sa.candidates(ctx, c, obj, selected={"SyS_sample", "SyS_missing"}, rejected=rejected)
            self.assertEqual(rejected, {"SyS_missing": "missing-declaration"})
            self.assertEqual(got["SyS_sample"]["stock"]["offset"], 16)
            self.assertEqual(got["SyS_sample"]["slots"], [0])
            self.assertFalse(sa.candidates(ctx, c, obj, selected=set()))
            self.images[0].rows[16]["aliases"] += "|another"
            self.assertFalse(sa.candidates(ctx, c, obj))
            self.images[0].rows[16]["aliases"] = "sys_sample"
            ctx.slots.clear()
            self.assertFalse(sa.candidates(ctx, c, obj))
            ctx.slots["sample"] = [0]
            unit.files = ["wrong.c"]
            self.assertFalse(sa.candidates(ctx, c, obj))
            unit.files = ["sample.c"]
            cmd.write_text("include/linux/different.h\n")
            self.assertFalse(sa.candidates(ctx, c, obj))


if __name__ == "__main__":
    unittest.main()

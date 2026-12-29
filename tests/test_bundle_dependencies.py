"""Provider graph invariants and a tiny in-memory ARM relocatable ELF fixture."""
from io import BytesIO
import struct
from types import SimpleNamespace
from unittest import TestCase

from krlib import bundle_dependencies as bd
from krlib.config import ConfigError


EXPORT = "EXPORT_SYMBOL"
KERNEL = {"module_layout": (EXPORT, 42)}


def module(name, imports=(), versions=None, exports=None, depends=()):
    return bd.Module(name, set(imports), {"module_layout": 42, **(versions or {})},
                     exports or {}, tuple(depends))


def fixture(*, addend=0, wrong_label=False, duplicate=False):
    # Minimal ELF32 .rel__ksymtab and .rel__kcrctab, with real symbol and string offsets.
    sections = []
    names = bytearray(b"\0.shstrtab\0")
    body = bytearray(52)

    def add(name, data, kind=1, flags=2, link=0, info=0, width=0):
        sections.append((len(names) if name else 0, kind, flags, 0, len(body), len(data),
                         link, info, 4, width))
        names.extend(name.encode()+b"\0")
        body.extend(data)
        body.extend(bytes(-len(body) % 4))

    add("", b"", 0, 0)
    add(".strtab", b"\0f\0__crc_f\0x\0", 3, 0)
    symbols = bytes(16) + b"".join(struct.pack("<IIIBBH", *v) for v in [
        (1, 0, 4, 18, 0, 6), (3, 123, 0, 16, 0, 0xfff1), (0, 0, 0, 3, 0, 7), (11, 0, 0, 16, 0, 0)])
    add(".symtab", symbols, 2, 0, 1, 1, 16)
    add(".modinfo", b"depends=\0name=codec\0")
    add(".gnu.linkonce.this_module", bytes(12)+b"codec"+bytes(55))
    add("__versions", struct.pack("<I60s", 42, b"module_layout")*(2 if duplicate else 1))
    add(".text", bytes(4), flags=6)
    add("__ksymtab_strings", b"z\0" if wrong_label else b"f\0")
    add("__ksymtab", bytes(8))
    add("__kcrctab", struct.pack("<I", addend))
    add(".rel__ksymtab", struct.pack("<IIII", 0, 258, 4, 770), 9, 0, 2, 8, 8)
    add(".rel__kcrctab", struct.pack("<II", 0, 514), 9, 0, 2, 9, 8)
    add(".shstrtab", bytes(names), 3, 0)
    sections[-1] = (1, *sections[-1][1:])
    body[:52] = struct.pack("<16sHHIIIIIHHHHHH", b"\x7fELF\x01\x01\x01", 1, 40, 1, 0, 0,
                            len(body), 0, 52, 0, 0, 40, len(sections), len(sections)-1)
    for values in sections:
        body.extend(struct.pack("<10I", *values))
    return SimpleNamespace(open=lambda mode: BytesIO(body))


class ModuleMetadata(TestCase):
    def test_real_arm_slots(self):
        m = bd.read_module(fixture())
        self.assertEqual(m, module("codec", ["x"], exports={"f": (EXPORT, 123)}))

    def test_rejects_bad_slot_or_duplicate_version(self):
        for option in ("addend", "wrong_label", "duplicate"):
            with self.subTest(option=option), self.assertRaises(ConfigError):
                bd.read_module(fixture(**{option: True}))

    def test_symvers_requires_exact_owner_crc_and_class(self):
        mods = {"codec": module("codec", exports={"f": (EXPORT, 123)})}
        owners = {"/modules/codec": "codec"}
        row = "0x0000007b\tf\t/modules/codec\tEXPORT_SYMBOL"
        bd.declarations([row], owners, mods)
        for lines in ([], [row, row], [row+"_GPL"], [row.replace("7b", "7c")],
                      [row.replace("modules", "wrong")]):
            with self.subTest(rows=lines), self.assertRaises(ConfigError):
                bd.declarations(lines, owners, mods)


class ProviderGraphs(TestCase):
    def test_whole_provider_omission(self):
        prov = module("p", exports={"a": (EXPORT, 1), "b": (EXPORT, 2)})
        before = {"p": prov, "c": module("c", ["a", "b"])}
        after = {"p": prov, "c": module("c", ["a", "b"], {"a": 1, "b": 2}, depends=["p"])}
        report, links, pairs = bd.compare(before, after, KERNEL, KERNEL)
        self.assertEqual(report["versions_added"], 2)
        self.assertEqual(report["dependency_differences"]["c"], dict(removed=[], added=["p"]))
        self.assertEqual([r["coverage"] for r in pairs], ["unversioned", "versioned"])
        self.assertTrue(all(v["provider"] == "p" for v in links if v["symbol"] in ("a", "b")))
        self.assertEqual(report["graphs"]["stock"]["dependency_discrepancies"], [])

    def test_conflicts_and_layout(self):
        data = {"c": module("c", ["x", "missing"], {"orphan": 4}),
                "p": module("p", exports={"x": (EXPORT, 0)})}
        links, edges, _, conflicts = bd.graph(data, {"x": (EXPORT, 0)})
        self.assertEqual(len(conflicts["x"]), 2)
        self.assertIn("provider-conflict", links["c", "x"]["issues"])
        self.assertIn("version-without-import", links["c", "orphan"]["issues"])
        self.assertIn("unresolved", links["c", "module_layout"]["issues"])
        self.assertFalse(edges)

    def test_mixed_versioning_and_declared_name(self):
        modules = {"c": module("c", ["x", "y"], {"x": 1}, depends=["alias"]),
                   "p": module("p", exports={"x": (EXPORT, 2), "y": (EXPORT, 3)})}
        links, pairs, deps, _ = bd.graph(modules, KERNEL)
        self.assertEqual(links["c", "x"]["issues"], "wrong-crc")
        self.assertEqual(pairs["c", "p"]["coverage"], "mixed")
        self.assertEqual(deps["c"]["missing"], ["p"])
        self.assertEqual(deps["c"]["unknown"], ["alias"])

    def test_auxiliary_is_never_a_stock_provider(self):
        before = {"c": module("c", ["f"])}
        after = {"c": module("c", ["f"], {"f": 1}, depends=["extra"]),
                 "extra": module("extra", exports={"f": (EXPORT, 1)})}
        report, _, pairs = bd.compare(before, after, KERNEL, KERNEL)
        self.assertEqual(report["graphs"]["stock"]["unresolved"], [["c", "f"]])
        self.assertEqual(report["graphs"]["candidate"]["paired_imports"], 0)
        self.assertEqual(pairs[0]["provider_scope"], "auxiliary")
        self.assertEqual(report["auxiliary"], ["extra"])

    def test_import_and_export_changes(self):
        a = {"p": module("p", ["old"], exports={"x": (EXPORT, 1)})}
        b = {"p": module("p", ["new"], exports={"x": (EXPORT+"_GPL", 2)})}
        report, links, _ = bd.compare(a, b, KERNEL, {**KERNEL, "new": (EXPORT, 0)})
        self.assertEqual({v["changed"] for v in links if v["imported"]}, {"stock-only", "candidate-only"})
        self.assertEqual(report["export_differences"]["p"]["x"]["candidate"],
                         dict(export_class=EXPORT+"_GPL", crc="0x00000002"))
        self.assertIn("new", report["export_differences"]["vmlinux"])

"""Independent A32 modules with byte-identical local siblings and a numbered literal."""
import struct
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from krlib import module_locals, module_numbering, module_tables


class Entry(dict):
    def __init__(self, name, data=b"", **kw):
        super().__init__(sh_size=len(data), **kw)
        self.name = name
        self.data = lambda: data


def fixture(unit="unit.c", number=6, literal=12, peer=b"item", blob=b"ab\0",
            anchor=b"item", base="caller.params", alias=False, moved=False,
            register=1, extra=False, split=False, outgoing=False, overlap=False):
    data = anchor + peer + blob
    spec = [(base, 0, len(anchor)), (f"{base}.{number}", len(anchor), len(peer)),
            (f".L.str.{literal}", len(anchor)+len(peer), len(blob))]
    symbols = [Entry(unit or "", st_info=dict(type="STT_FILE" if unit else "STT_NOTYPE"),
                     st_shndx="SHN_ABS")]
    for name, start, size in spec:
        symbols.append(Entry(name, st_info=dict(type="STT_OBJECT", bind="STB_LOCAL"),
                             st_shndx=2, st_value=start, st_size=size))
    if alias:
        symbols.append(symbols[2])
    if overlap:
        symbols.append(Entry("other", st_info=dict(type="STT_OBJECT", bind="STB_LOCAL"),
                             st_shndx=2, st_value=2, st_size=4))
    code = bytearray(48)
    raw, refs, addresses, uses = bytearray(), {}, {}, {}
    for slot, pos in [(1, 0), (2, 12 if moved else 8), (3, 20), (3, 28)] + ([(2, 36)] if extra else []):
        name, start, size = spec[slot-1]
        for kind, off, op in [(43, pos, 0xe3000000), (44, pos+4, 0xe3400000)]:
            if slot == 2 and kind == 44 and split:
                continue
            raw.extend(struct.pack("<II", off, slot << 8 | kind))
            struct.pack_into("<I", code, off, op | register << 12)
            refs[off, kind] = ((".rodata", 0, start),)
            if slot == 3:
                uses[".text", off, kind] = ".rodata", start, name, size
            else:
                addresses[".text", off, kind] = ".rodata", 0, start
    sections = [
        Entry("", sh_type="SHT_NULL"), Entry(".text", code, sh_type="SHT_PROGBITS", sh_flags=6),
        Entry(".rodata", data, sh_type="SHT_PROGBITS", sh_flags=2, sh_entsize=0),
        Entry(".symtab", sh_type="SHT_SYMTAB"),
        Entry(".rel.text", raw, sh_type="SHT_REL", sh_info=1, sh_link=3)]
    if outgoing:
        sections.append(Entry(".rel.rodata", struct.pack("<II", 4, 2), sh_type="SHT_REL",
                              sh_info=2, sh_link=3))
    elf = Entry("", e_machine="EM_ARM", e_type="ET_REL")
    elf.elfclass, elf.little_endian = 32, True
    elf.iter_sections = lambda: sections
    elf.get_section_by_name = lambda name: sections[2] if name == ".rodata" else SimpleNamespace(
        iter_symbols=lambda: symbols)
    local = module_locals.Locals(sections, symbols)
    local.uses = uses
    local.intervals[".text"].append((0, len(code)))
    entries = {(".rodata", 0, pos): (n, size) for n, pos, size in spec[:2]}

    def identity(section, pos):
        if section == ".text":
            return "caller", len(code), pos
        if (section, 0, pos) in entries:
            return (*entries[section, 0, pos], 0)

    ix = SimpleNamespace(module=SimpleNamespace(sections={".rodata": (data, {})}),
                         locals=local, data_ranges=local.intervals, addresses=addresses,
                         exec={".text"}, bodies={(".text", "caller"): (code, refs)},
                         positions={".text": [0]}, marks={".text": {0: {"$a"}}},
                         identity=identity, branch=lambda sec, pos: "caller" if pos == 0 else None,
                         entries=entries, constants={}, children={},
                         data_sections={".rodata": ("SHT_PROGBITS", 2, 4)})
    return elf, ix


class NumberingTests(TestCase):
    def check(self, a=None, b=None, private=None, paths=("src/unit.c",)):
        a = a or fixture(unit=None, number=8, literal=14)
        b = b or fixture()
        indexes = (a[1], b[1])
        before = [(dict(i.constants), dict(i.addresses), dict(i.locals.uses)) for i in indexes]
        with patch.object(module_numbering, "ELFFile", side_effect=[a[0], b[0]]):
            records = module_numbering.apply(*indexes, __file__, __file__, {(".text", "caller"): paths},
                                             private or {})
        if not records:
            self.assertEqual(before, [(i.constants, i.addresses, i.locals.uses) for i in indexes])
        return records

    def test_independent_tables_and_preservation(self):
        a, b = fixture(unit=None, number=8, literal=14), fixture()
        for _, index in (a, b):
            index.constants[".rodata", 100] = "previous", 4, "prior"
        records = self.check(a, b)
        self.assertEqual(len(records), 2)
        self.assertEqual({v["shift"] for v in records.values()}, {-2})
        self.assertEqual({v["stock"] for v in records.values()}, {4, 8})
        tables = module_tables.Tables(a[1], b[1])
        for pos in (4, 8):
            ref = ".rodata", 0, pos
            self.assertIn(tables.prove(ref, ref, caller="caller"), records)
        self.assertEqual(len(tables.records), 2)
        for _, index in (a, b):
            self.assertEqual(index.constants[".rodata", 100], ("previous", 4, "prior"))
            self.assertEqual(len(index.addresses), 8)
        self.assertFalse(self.check(a, b))

    def test_first_number_is_never_enough(self):
        for options in (dict(literal=11), dict(literal=14), dict(number=8), dict(peer=b"Item"),
                        dict(anchor=b"Item"), dict(blob=b"ac\0"), dict(unit="wrong.c"),
                        dict(base="caller.other"), dict(unit=None), dict(moved=True),
                        dict(extra=True), dict(register=2)):
            with self.subTest(options=options):
                self.assertFalse(self.check(b=fixture(**options)))
        self.assertFalse(self.check(paths=["src/unit.c", "other/unit.c"]))
        self.assertFalse(self.check(private={"caller.params@unit.c#literal": {}}))

    def test_shared_invalid_evidence(self):
        for options in (dict(blob=b"abc"), dict(alias=True), dict(overlap=True), dict(outgoing=True),
                        dict(split=True), dict(base="other.params"), dict(anchor=b"blah")):
            with self.subTest(options=options):
                self.assertFalse(self.check(fixture(unit=None, number=8, literal=14, **options),
                                            fixture(**options)))

    def test_conflicts_never_overwrite_prior_proofs(self):
        for conflict in ("children", "constants"):
            b = fixture()
            getattr(b[1], conflict)[".rodata", 8] = "prior", 3, "label"
            self.assertFalse(self.check(b=b))
        b = fixture()
        b[1].addresses[".text", 20, 43] = ".rodata", 0, 0
        self.assertFalse(self.check(b=b))

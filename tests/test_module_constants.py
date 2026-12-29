"""In-memory ELF fixtures for strict local literal ownership."""
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from krlib import module_constants as mc, module_locals, module_tables


class Entry(dict):
    def __init__(self, name, data=b"", **fields):
        super().__init__(sh_size=len(data), **fields)
        self.name = name
        self.data = lambda: data


def fixture(unit="unit.c", blob=b"a\0b\0", name=".L.str.8", section=".rodata",
            sites=((0, 43), (4, 44)), flags=None, start=0, reg=1, addend=0,
            duplicate=False, outgoing=False, mark="$a", bind="STB_LOCAL"):
    flags0, entsize = mc._SECTIONS[section]
    key = ".text", "caller"
    data = bytes(start)+blob
    code = bytearray(32)
    refs, raw = {}, bytearray()
    for pos, kind in sites:
        word = {43: 0xe3000000, 44: 0xe3400000}.get(kind, 0)
        struct.pack_into("<I", code, pos, word | (reg << 12 if kind in (43, 44) else 0) | addend)
        raw.extend(struct.pack("<II", pos, 256 | kind))
        refs[pos, kind] = ((section, 0, start),)
    sections = [
        Entry("", sh_type="SHT_NULL"),
        Entry(".text", code, sh_type="SHT_PROGBITS", sh_flags=6),
        Entry(section, data, sh_type="SHT_PROGBITS", sh_flags=flags0 if flags is None else flags,
              sh_entsize=entsize),
        Entry(".symtab", sh_type="SHT_SYMTAB"),
        Entry(".rel.text", raw, sh_type="SHT_REL", sh_info=1, sh_link=3)]
    if outgoing:
        sections.append(Entry(".rel.rodata", struct.pack("<II", 0, 2), sh_type="SHT_REL",
                              sh_info=2, sh_link=3))
    symbols = [Entry(unit or "", st_info=dict(type="STT_FILE" if unit else "STT_NOTYPE"),
                     st_shndx="SHN_ABS"),
               Entry(name, st_info=dict(type="STT_OBJECT", bind=bind), st_value=start,
                     st_size=len(blob), st_shndx=2)]
    if duplicate:
        symbols.append(symbols[1])
    elf = Entry("", e_machine="EM_ARM", e_type="ET_REL")
    elf.elfclass, elf.little_endian = 32, True
    elf.iter_sections = lambda: sections
    elf.get_section_by_name = lambda _: SimpleNamespace(iter_symbols=lambda: symbols)
    local = module_locals.Locals(sections, symbols)
    local.intervals[".text"].append((0, len(code)))
    for pos, kind in sites:
        local.uses[".text", pos, kind] = section, start, name, len(blob)
    index = SimpleNamespace(module=SimpleNamespace(sections={section: (data, {})}),
                            locals=local, addresses={}, exec={".text"}, bodies={key: (code, refs)},
                            positions={".text": [0]}, marks={".text": {0: {mark}}},
                            identity=lambda sec, pos: ("caller", len(code), pos) if sec == ".text" else None,
                            branch=lambda sec, pos: "caller" if pos == 0 else None,
                            data_sections={section: ("SHT_PROGBITS", flags0, 4)})
    return elf, index


class ConstantsTests(unittest.TestCase):
    def compare(self, left=None, right=None, paths=("src/unit.c",), private=None):
        a, b = left or fixture(unit=None), right or fixture()
        with patch.object(mc, "ELFFile", side_effect=[a[0], b[0]]):
            records = mc.apply(a[1], b[1], __file__, __file__, {(".text", "caller"): paths}, private or {})
        for index in (a[1], b[1]):
            if not records:
                self.assertFalse(index.addresses)
                self.assertFalse(index.locals.at)
            else:
                record, = records.values()
                self.assertEqual(module_tables.data_site(index, (record["section"], 0, 0)),
                                 (".L.str.8@unit.c", 4, 0))
                self.assertEqual(set(index.addresses), set(index.locals.uses))
        return records

    def test_preserves_every_pair(self):
        sites = ((0, 43), (8, 44), (12, 43), (20, 44))
        for section in mc._SECTIONS:
            record, = self.compare(fixture(unit=None, section=section, sites=sites),
                                   fixture(section=section, sites=sites)).values()
            self.assertEqual([(c["movw"], c["movt"]) for c in record["callers"]], [(0, 8), (12, 20)])
            self.assertEqual(record["source_path"], "src/unit.c")

    def test_owner_and_alias_guards(self):
        self.assertTrue(self.compare(fixture()))
        for paths in [[], ["unit.c", "other/unit.c"], ["wrong.c"], ["unit.h"]]:
            self.assertFalse(self.compare(paths=paths))
        self.assertFalse(self.compare(private={".L.str.8@unit.c": {}}))
        self.assertFalse(self.compare(left=fixture(unit="wrong.c")))
        for options in [dict(unit=None), dict(duplicate=True), dict(bind="STB_GLOBAL"),
                        dict(name=".L.str.9"), dict(flags=3), dict(start=4), dict(blob=b"a\0c\0"),
                        dict(blob=b"a\0"), dict(section=".rodata.cst4")]:
            with self.subTest(options=options):
                self.assertFalse(self.compare(right=fixture(**options)))

    def test_reference_multiset(self):
        for sites in [((4, 43), (8, 44)), ((0, 43),), ((0, 44), (4, 43)),
                      ((0, 43), (4, 44), (12, 43), (20, 44))]:
            self.assertFalse(self.compare(right=fixture(sites=sites)))
        self.assertFalse(self.compare(right=fixture(reg=2)))

    def test_even_identical_bad_inputs_are_rejected(self):
        for options in [dict(mark="$d"), dict(addend=1), dict(reg=15), dict(outgoing=True),
                        dict(blob=b"abcx"), dict(sites=((0, 43), (4, 44), (4, 44))),
                        dict(sites=((0, 43), (4, 44), (8, 2))), dict(sites=((0, 43), (4, 45)))]:
            with self.subTest(options=options):
                self.assertFalse(self.compare(fixture(**options), fixture(**options)))

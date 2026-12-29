from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import scout_definitions as sd
from krlib.config import ConfigError


def unit(name, binding=1, offset=0):
    return dict(object=name+".o", source=name+".c", binding=binding, offset=offset,
                size=8, section=".text")


class Selection(unittest.TestCase):
    def test_order_does_not_select_owner(self):
        main, alt = unit("main"), unit("fallback", 2)
        for pair in ([main, alt], [alt, main]):
            self.assertEqual(sd.select(pair, set()), (main, alt, "weak fallback"))
            self.assertIsNone(sd.select(pair, {"fallback.o"}))
        other = unit("decompress")
        self.assertEqual(sd.select([other, main], {"decompress.o"}), (main, other, "boot executable"))
        for pair in ([main, other], [main, alt, other], [alt, dict(main, object="fallback.o")],
                     [main, dict(alt, source="main.c")], [main, unit("local", 0)]):
            self.assertIsNone(sd.select(pair, set()))
        self.assertIsNone(sd.select([main, other], {"main.o", "decompress.o"}))

    def test_boot_peer_constraints(self):
        owners = {n: (unit("main"), unit("boot", offset=off), "boot executable")
                  for n, off in (("one", 0), ("two", 8))}
        records = {n: [dict(st_shndx=1, st_value=100+alt["offset"], st_size=8,
                            st_info=dict(type="STT_FUNC", bind="STB_GLOBAL"))]
                   for n, (_, alt, _) in owners.items()}
        table = SimpleNamespace(get_symbol_by_name=records.get)
        section = dict(sh_flags=6, sh_addr=100, sh_size=16)
        elf = SimpleNamespace(get_section_by_name=lambda _: table, get_section=lambda _: section)
        self.assertEqual(sd.projected(elf, owners), {"one": 100, "two": 108})
        self.assertFalse(sd.projected(elf, {"one": owners["one"]}))
        sym, = records["two"]
        for changed in ([], [sym, sym], [dict(sym, st_value=104)], [dict(sym, st_size=4)],
                        [dict(sym, st_value=100)], [dict(sym, st_shndx="SHN_UNDEF")]):
            records["two"] = changed
            self.assertFalse(sd.projected(elf, owners))
        records["two"] = [sym]
        section["sh_addr"] += 4
        self.assertFalse(sd.projected(elf, owners))

    def test_distinct_controls_and_pinned_owners(self):
        main, alt = unit("main"), unit("fallback", 2)

        def report(label):
            pins = dict.fromkeys(("manifest", "image", "vmlinux", "objects"), label)
            pins.update(summary="same", inventory="same", stock="same")
            units = {u["source"]: dict(u, source_sha256="src", emitted_sha256="emit",
                                       command_sha256=label, object_sha256=label) for u in (main, alt)}
            match = dict(source="main.c", selected=main, alternate=alt, reason="weak fallback",
                         stock=dict(offset=64, size=8))
            return dict(control=label, inputs=pins, units=units, matches={"test": match})

        a, b = report("a"), report("b")
        self.assertEqual(sd.paired(a, b), a["matches"])
        with self.assertRaises(ConfigError):
            sd.paired(a, a)
        for path in (("inputs", "stock"), ("matches", "test", "stock", "size"),
                     ("matches", "test", "alternate", "offset"), ("units", "main.c", "emitted_sha256"),
                     ("units", "fallback.c", "object_sha256")):
            changed = deepcopy(b)
            obj = changed
            for key in path[:-1]:
                obj = obj[key]
            obj[path[-1]] = "a"
            with self.assertRaises(ConfigError):
                sd.paired(a, changed)

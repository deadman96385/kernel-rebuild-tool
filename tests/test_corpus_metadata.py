"""Address-level classification tests with a tiny synthetic A32 symbol table."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_metadata as cm
from krlib.config import ConfigError


def fixture(control=False, extra=False):
    data, symbols = bytearray(512), []
    kind = "d" if control else "t"
    anchors = [(100, "_einittext"), (112, "__arch_info_begin"), (120, "__tagtable_begin"),
               (128, "__smpalt_begin"), (136, "__pv_table_begin"), (144, "__pv_table_end"),
               (160, "first_init_object"), (168, "__setup_start")]
    for p, name in anchors:
        symbols.append((p, "T" if p == 100 else kind, name))
    pos = 180
    for i, (level, start) in enumerate(zip(cm.LEVEL_NAMES, cm.INIT_LEVELS)):
        callback = f"setup_{i}"
        symbols.extend([(4*i, "t", callback), (pos, kind, start), (pos, kind, "__initcall_"+callback+level)])
        struct.pack_into("<I", data, pos, 4*i)
        pos += 4
        if extra and level == "6":
            symbols.extend([(64, "t", "board_probe"), (pos, kind, "__initcall_board_probe6")])
            struct.pack_into("<I", data, pos, 64)
            pos += 4
    symbols.extend([(pos, kind, "__initcall_end"), (pos+4, kind, "__initramfs_start"),
                    (pos+4, kind, "__irf_start"), (pos+13, kind, "__irf_end"),
                    (pos+16, kind, "__initramfs_size")])
    struct.pack_into("<I", data, pos+16, 9)
    return data, sorted(symbols)


def inventory(block):
    rows = [dict(scope="builtin", status="linked-verified", offset=100, section="kallsyms")]
    offsets = list(block["names"])
    for p, q in zip(offsets, offsets[1:]+[offsets[-1]+4]):
        name, *aliases = sorted(block["names"][p])
        rows.append(dict(scope="builtin", offset=str(p), symbol=name, aliases="|".join(aliases),
                         status="ambiguous" if aliases else "open", object_status="no-candidate",
                         size=str(q-p), section="likely-init-data"))
    rows.append(dict(scope="module", status="open"))
    summary = dict(overall=dict(verified=1, remaining=len(rows)-1, total=len(rows)),
                   builtin=dict(total=len(rows)-1), likely_init_data=len(offsets))
    return summary, rows


class MetadataTests(unittest.TestCase):
    def setUp(self):
        data, table = fixture(extra=True)
        self.stock = cm.region(data, 0, table)
        data, table = fixture(control=True)
        self.control = cm.region(data, 0, table, control=True)

    def test_registration_order_and_alias_groups(self):
        changes, main = cm.ordered(self.stock, self.control, 32)
        self.assertEqual(changes, [])
        self.assertEqual(main, dict(stock=11, linked=10, ordered_matches=10,
                                    stock_only=[dict(index=9, registration="__initcall_board_probe6",
                                                     target="board_probe", offset=216)]))
        self.assertEqual(len(self.stock["names"]), len(self.control["names"])+1)

    def test_no_reclassification_or_module_credit(self):
        summary, rows = inventory(self.stock)
        snapshot = deepcopy((summary, rows))
        visible, estimate, statuses, exits = cm.reconcile(summary, rows, self.stock)
        self.assertEqual((summary, rows), snapshot)
        self.assertEqual(visible["total"], len(rows))
        self.assertEqual(visible["verified"], estimate["verified"])
        self.assertEqual(estimate, dict(total=2, verified=1, remaining=1, verified_percent=50.0))
        self.assertEqual(sum(statuses.values()), len(rows)-2)
        self.assertEqual(exits, 1)

    def test_reject_unsupported_inventory(self):
        for field, value in (("status", "object-verified"), ("object_status", "unresolved"),
                             ("section", "kallsyms"), ("symbol", "unrelated"), ("size", "1")):
            with self.subTest(field=field), self.assertRaises(ConfigError):
                summary, rows = inventory(self.stock)
                rows[1][field] = value
                cm.reconcile(summary, rows, self.stock)
        summary, rows = inventory(self.stock)
        rows[0]["offset"] = 90
        with self.assertRaises(ConfigError):
            cm.reconcile(summary, rows, self.stock)

    def test_reject_different_or_aliased_callback(self):
        data, table = fixture()
        struct.pack_into("<I", data, 180, 4)
        with self.assertRaises(ConfigError):
            cm.region(data, 0, table)
        data, table = fixture()
        with self.assertRaises(ConfigError):
            cm.region(data, 0, sorted(table+[(0, "t", "alias")]))

    def test_reject_shifted_name_or_moved_slot(self):
        block = deepcopy(self.control)
        block["names"][120] += ("unexplained",)
        with self.assertRaises(ConfigError):
            cm.ordered(self.stock, block, 32)
        changed = list(self.stock["calls"])
        changed[3], changed[4] = changed[4], changed[3]
        with self.assertRaises(ConfigError):
            cm.match_calls(changed, self.control["calls"], 180)
        with self.assertRaises(ConfigError):
            cm.match_calls(self.control["calls"], self.stock["calls"], 180)

    def test_reject_missing_boundary_or_wrong_archive(self):
        data, table = fixture()
        with self.assertRaises(ConfigError):
            cm.region(data, 0, table[:-1])
        with self.assertRaises(ConfigError):
            cm.region(data, 0, sorted(table+[(172, "t", "__setup_start")]))
        struct.pack_into("<I", data, 236, 8)
        with self.assertRaises(ConfigError):
            cm.region(data, 0, table)
        data, table = fixture()
        with self.assertRaises(ConfigError):
            cm.region(data, 0, sorted(table+[(230, "t", "extra")]))

    def test_linked_flags_and_extents(self):
        fields = {name: dict(offset=start, size=end-start, alignment=32,
                             flags=6 if name == ".exit.text" else 2)
                  for name, (start, end) in cm.expected_sections(self.control).items()}
        observed = cm.validate_sections(self.control, fields)
        self.assertEqual([n for n in observed if observed[n]["executable"]], [".exit.text"])
        for name, key, value in ((".exit.text", "flags", 2), (".init.data", "flags", 6),
                                 (".init.data", "alignment", 64), (".init.pv_table", "size", 12),
                                 (".init.smpalt", "offset", 129)):
            with self.subTest(section=name, field=key), self.assertRaises(ConfigError):
                altered = deepcopy(fields)
                altered[name][key] = value
                cm.validate_sections(self.control, altered)


if __name__ == "__main__":
    unittest.main()

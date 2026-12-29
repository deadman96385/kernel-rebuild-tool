"""Callback inventory must respect the original module, offset and proof graph."""
import csv
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import module_graph
from krlib.config import ConfigError


class ModuleGraph(unittest.TestCase):
    def setUp(self):
        self.dest = ("a.ko", ".text", "48")
        self.inventory = {
            self.dest: dict(symbol="show", source="foo.c", size="24", status="ambiguous"),
            ("b.ko", ".text", "48"): dict(symbol="show", source="other.c", size="24", status="open"),
            ("a.ko", ".init.text", "0"): dict(symbol="probe", status="object-verified",
                                               evidence="module-trials/source/a"),
        }
        self.binding = dict(kind="function", stock=48, trial=52, section=".text",
                            stock_size=24, stock_symbol="show")
        self.callback = dict(callback="show@foo.c", section=".text", stock=48, trial=52, offset=4)
        self.tables = {
            "state": dict(section=".data", stock=20, size=16, pointers=[dict(object="ops")]),
            "ops": dict(section=".rodata", stock=36, size=8,
                        pointers=[self.callback, dict(object="state")]),
        }
        self.entry = dict(section=".init.text", section_offset=0, symbol="probe", status="agree",
                          tables=["state"])
        result = dict(stem="a", private_symbols={"show@foo.c": self.binding}, tables=self.tables,
                      functions=[self.entry, dict(section=".text", symbol="show", section_offset=48,
                                                  private="show@foo.c", status="code-diff")])
        self.trials = {"source": {"comparisons": {"a.ko": result}}}

    def test_preserve_open_target_and_follow_cycle_once(self):
        refs, qualified, data = module_graph.links(self.trials, self.inventory)
        self.assertEqual(refs, {self.dest: {"ops+4"}})
        self.assertEqual(qualified, {self.dest: {"show@foo.c"}})
        row, = csv.DictReader(data.decode().splitlines(), delimiter="\t")
        self.assertEqual(row["target_status"], "ambiguous")
        self.assertEqual(row["target_source"], "foo.c")
        self.assertEqual(row["table_offset"], "36")

    def test_truncated_or_unbound_evidence_is_rejected(self):
        for item, key, change in [(self.binding, "trial", 48), (self.callback, "stock", 44),
                                  (self.entry, "status", "code-diff"), (self.callback, "offset", 8),
                                  (self.inventory[self.dest], "symbol", "other"),
                                  (self.tables["state"], "pointers", [dict(object="missing")])]:
            with self.subTest(key=key):
                original, item[key] = item[key], change
                self.assertRaises(ConfigError, module_graph.links, self.trials, self.inventory)
                item[key] = original

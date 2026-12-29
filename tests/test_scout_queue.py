"""Separate scheduling from verification and reject drift across scout snapshots."""
from pathlib import Path
import sys
import struct
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_modules, linked, scout_exports, scout_helpers, scout_queue, scout_stores
from krlib.config import ConfigError


class ScoutQueue(unittest.TestCase):
    def test_supplement_does_not_edit_frozen_schedule(self):
        base = dict(modules=["old"], sources=["overlays/first/proof.json"])
        extra = dict(overlay_trial={"first": {}, "second": {}}, control_evidence={"added": {}},
                     driver_benchmark={"third": {}}, module_trial={"new": {}})
        combined = scout_queue.extend_queue(base, extra)
        self.assertEqual(base, dict(modules=["old"], sources=["overlays/first/proof.json"]))
        self.assertEqual(combined["control_evidence"], ["added"])
        self.assertEqual(combined["modules"], ["old", "new"])
        self.assertEqual(combined["sources"], ["overlays/first/proof.json", "overlays/second/proof.json",
                                               "driver-benchmarks/third/proof.json"])

    def setUp(self):
        self.row = dict(scope="module", image="a.ko", section=".text", offset="4", size="20",
                        aliases="", symbol="f", status="open")
        self.key = ("module", "a.ko", ".text", "4")
        self.base = {self.key: self.row}
        self.item = dict(self.row, report="a", hold=True)

    def test_held_and_duplicate(self):
        hold = scout_queue.join(self.base, [self.item]*2)
        self.assertEqual(len(hold), 1)
        self.assertEqual(hold[0]["review"], "export hold")
        group, = scout_queue.join(self.base, [self.item, dict(self.item, report="b", hold=False)])
        self.assertEqual((group["review"], group["reports"]), ("candidate", "a|b"))
        self.assertEqual(self.row["status"], "open")
        self.row["status"] = "object-verified"
        self.assertFalse(scout_queue.join(self.base, [self.item]))

    def test_location(self):
        for change in (dict(image="b.ko"), dict(section=".init.text"), dict(offset=8),
                       dict(symbol="other"), dict(size=24)):
            with self.assertRaises(ConfigError):
                scout_queue.join(self.base, [dict(self.item, **change)])
        self.row["aliases"] = "other"
        with self.assertRaises(ConfigError):
            scout_queue.join(self.base, [self.item])

    def test_changed_exports(self):
        before = dict(foo=(1, "vmlinux", "EXPORT_SYMBOL"))
        after = dict(foo=(2, "vmlinux", "EXPORT_SYMBOL"))
        self.assertEqual(scout_exports.changed(before, after), [{"foo": 1}, {"foo": 2}])
        for bad in (before, {}, dict(foo=(2, "vmlinux", "EXPORT_SYMBOL_GPL")),
                    dict(foo=(2, "driver", "EXPORT_SYMBOL"))):
            with self.assertRaises(ConfigError):
                scout_exports.changed(before, bad)

    def test_scoped_inputs(self):
        old = ["-mllvm", "-control"]
        flags = old + list(linked.STORE_INPUT_FLAGS)
        units = {"driver": ["one/a.c", "two/b.c"]}
        result = corpus_modules.scope_flags(units, ["two/b.c"], flags, old)
        self.assertEqual(result, ["CFLAGS_b.o=-mllvm -sched-store-inputs"])
        for bad in (old+list(linked.BYTE_FLAGS)+list(linked.STORE_INPUT_FLAGS), flags+["-O1"]):
            with self.assertRaises(ConfigError):
                corpus_modules.scope_flags(units, ["two/b.c"], bad, old)

    def test_helpers_separate_sites_and_callers(self):
        row = dict(trial="a", callee="helper", caller="owner", role="open")
        sites = [row, row, dict(row, caller="known", role="control"), dict(row, trial="b")]
        top, second = scout_helpers.rank(sites)
        self.assertEqual((top["trial"], top["sites"], top["open_callers"], top["controls"]),
                         ("a", 2, 1, "known"))
        self.assertEqual(second["control_callers"], 0)

    def test_predictions_need_same_owner_and_control(self):
        build = dict(parent_artifacts={"m": "a"}, disabled_artifacts={"m": "a"},
                     compiler_units=["test.c"], repeated_builds=2)
        fn = dict(section=".text", section_offset=8, symbol="f", sources=["test.c"], status="agree")
        module = dict(stock_sha256="pin", functions=[fn])
        trial = dict(build=build, losses=[], comparisons={"m": module})
        rows = [dict(source="test.c", symbol="f", section=".text", offset=8, feeding=1)]
        result = scout_stores.evaluate(rows, trial, "m", "pin")
        self.assertEqual(result["totals"]["predicted_matches"], 1)
        fn["sources"] = ["other.c"]
        with self.assertRaises(ConfigError):
            scout_stores.evaluate(rows, trial, "m", "pin")
        fn["sources"] = ["test.c"]
        build["disabled_artifacts"] = {"m": "b"}
        with self.assertRaises(ConfigError):
            scout_stores.evaluate(rows, trial, "m", "pin")

    def test_straight_line_load(self):
        try:
            import capstone
        except ImportError:
            self.skipTest("requires capstone")
        cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        cs.detail = True
        def code(*mid):
            return b"".join(struct.pack("<I", n) for n in (0xe5d41010, *mid, 0xe88d0006))
        self.assertEqual(scout_stores.feeds(cs, code(0xe1a02005), 0), 8)
        for stop in (0xe3a01005, 0xeb000000, 0x1a000002, 0xe24dd004):
            self.assertIsNone(scout_stores.feeds(cs, code(stop), 0))
        self.assertIsNone(scout_stores.feeds(cs, code(), 0, {4}))
        self.assertIsNone(scout_stores.feeds(cs, code(*([0xe1a02005]*12)), 0))

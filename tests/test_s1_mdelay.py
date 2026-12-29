"""Verify the pinned RM330 S1 SDK overlay without rebuilding the shared kernel."""
import json
import os
from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import build, builtins, link_audit, source_adapt, stock, unit_recovery
from krlib.config import Device
from krlib.corpus_profile import Image


@unittest.skipUnless(os.getenv("KR_RM330_OVERLAYS"), "requires archived RM330 overlays")
class S1DelayTests(unittest.TestCase):
    def setUp(self):
        self.dev = Device(os.environ["KR_RM330_OVERLAYS"])
        self.name = "s1-mdelay"
        self.report = json.loads((self.dev.reports/"overlays"/self.name/"proof.json").read_bytes())
        self.archive = Path(self.report["archive"])
        self.recipe = self.dev.raw["overlay_trial"][self.name]
        self.assertEqual(self.recipe, self.report["recipe"])
        self.src, = self.recipe["files"]

    def test_only_delay_spelling_changes(self):
        original = self.dev.reports/"recovery/s1.kernel.c"
        diff = self.dev.root/"trials"/(self.name+".patch")
        self.assertEqual(build.digest(original), self.recipe["files"][self.src])
        self.assertEqual(build.digest(diff), self.recipe["patch_sha256"])
        files = {self.src: original.read_bytes()}
        source_adapt.apply_delta(files, diff.read_bytes())
        expected, count = re.subn(rb"    for \(i = 0; i < (\d+); i\+\+\)\n        udelay\(1000\);",
                                  rb"    mdelay(\1);", original.read_bytes())
        self.assertEqual(count, 9)
        self.assertEqual(files[self.src], expected.replace(b"    unsigned long i;\n", b""))
        self.assertEqual((self.archive/"source"/self.src).read_bytes(), files[self.src])

    def test_regular_and_split_bodies_against_stock(self):
        self.assertEqual(self.report["repeated_builds"], 2)
        for name, pin in self.report["artifacts"].items():
            self.assertEqual(build.digest(self.archive/name), pin)
        self.assertEqual(build.digest(self.dev.stock_kernel), self.report["stock_sha256"])
        data = stock.kernel_bytes(self.dev.stock_kernel)
        table = builtins.symbol_table(data)
        image = Image(data, table)
        objects = {k: self.archive/("0-"+k+".o") for k in
                   ("control", "control-split", "candidate", "candidate-split")}
        checks = link_audit.imported_functions(data, image.origin, image.addresses, table[1],
                                               objects, check_bss=True)
        row = self.report["units"][self.src]
        # JSON stores the BSS extents as arrays, while the audit returns tuples.
        for tag in ("control", "candidate"):
            self.assertEqual(json.loads(json.dumps(checks[tag])), row[tag])
        prior = unit_recovery.agreements(checks["control"]["functions"])
        fixed = unit_recovery.agreements(checks["candidate"]["functions"])
        self.assertEqual((len(prior), len(fixed)), (6, 10))
        self.assertEqual(fixed-prior, {"dji_s1_shutdown", "dji_s1_power_up", "dji_s1_power_down",
                                       "s1_power_store"})
        self.assertEqual(unit_recovery.agreements(checks["candidate-split"]["functions"]), fixed)
        for tag in checks:
            self.assertEqual(unit_recovery.agreements(checks[tag]["tables"]),
                             {"dji_s1_driver", "dev_attr_s1_power", "of_dji_s1_match"})
        # A split call relocation can establish each caller even in the control.
        self.assertEqual(fixed-unit_recovery.agreements(checks["control-split"]["functions"]),
                         {"dji_s1_power_up", "dji_s1_power_down"})


if __name__ == "__main__":
    unittest.main()

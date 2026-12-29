import json
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import driver_bindings, corpus_profile as cp
from krlib.config import ConfigError, Device


class StateBinding(unittest.TestCase):
    def test_local_target_extent_and_section(self):
        loc = (".bss", 0, 4)
        entries = {loc: ("slot", 4)}
        refs = {(8, 43): (loc,), (20, 44): (loc,), (28, 28): (("external", "printk", -8),)}
        expected = {"slot": (".bss", 4)}
        actual = driver_bindings.bind(refs, entries, expected)
        self.assertEqual(actual[8, 43], (("external", "slot", 0),))
        self.assertEqual(actual[20, 44], actual[8, 43])
        self.assertEqual(actual[28, 28], refs[28, 28])
        self.assertEqual(refs[8, 43], (loc,))
        for bad in ({loc: ("slot", 8)}, {loc: ("other", 4)}, {(".bss", 0, 0): ("slot", 4)}):
            with self.assertRaises(ConfigError):
                driver_bindings.bind(refs, bad, expected)
        with self.assertRaises(ConfigError):
            driver_bindings.bind(refs, entries, {"slot": (".data", 4)})

    @unittest.skipUnless(os.getenv("KR_RM330_CALLBACKS"), "optional paired driver evidence")
    def test_flash(self):
        d = Device(os.environ["KR_RM330_CALLBACKS"])
        for name in ("ft-irq", "ft-bindings"):
            p = json.loads((d.reports/"driver-benchmarks"/name/"proof.json").read_bytes())
            self.assertEqual(p["recipe"], d.raw["driver_benchmark"][name])
            cp.validate_trial(d, p)
            detail = p["section_calls"]["get_detail_threshold"]
            self.assertEqual([(c["offset"], c["target"]) for c in detail["calls"]],
                             [(328, "ini_get_string_value")])
            if name == "ft-irq":
                self.assertEqual(p["changes"]["gained"], ["fts_irq_handler"])
                self.assertFalse(p["changes"]["lost"])
                continue
            layouts = p["firmware_bindings"]
            self.assertEqual(layouts["linked"], layouts["regular"])
            self.assertEqual(set(layouts), {"regular", "linked", "split"})
            for layout in layouts.values():
                for caller, targets in (("fts_fwupg_init", {"upgrade_setting_list", "fts_fwupg_work"}),
                                        ("fts_fwupg_work", {"module_list"})):
                    self.assertEqual(layout[caller]["status"], "agree")
                    self.assertTrue(targets | {"fwupgrade"} <= set(layout[caller]["checked_targets"]))

"""Supplemental supply builds must preserve bindings, behavior and data checks."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import arm_supply_driver, recover, supply_join
from krlib.config import ConfigError


class SupplyJoin(unittest.TestCase):
    def setUp(self):
        fields = ["status", "field_18", "capacity", "voltage_now", "charging_enabled",
                  "charge_type", "interval_ms", "changed"]
        plan = dict(enter="start", global_name="supply", again="existing\n", allocation_error="failure",
                    supplied_to="consumers", battery="bat_desc", ac="ac_desc", bat_error="battery",
                    ac_error="ac", bat_queue="bat", ac_queue="ac", bat_work="poll", ac_work="charge",
                    group="attributes", group_error="%s failed", success="new\n",
                    initial=[dict(offset=i*4, value=i) for i in range(8)])
        self.meta = dict(family="dual-supply", probe="start", initializers=dict(start=plan),
                         fields=[dict(name=k, offset=i*4) for i, k in enumerate(fields)])
        self.src = "\n".join(arm_supply_driver.emit_init(self.meta, "start", plan,
                                                        {i*4: k for i, k in enumerate(fields)}, recover.c_string))
        self.prior = dict(functions=dict(start=dict(status="size-diff"), work=dict(status="agree")),
                          tables=dict(supply=dict(status="agree"), of=dict(status="size-diff")),
                          replay=dict(functions={k: dict(status="sampled-equal", passed=5, trace_sha256=k)
                                                 for k in ("start", "work")}))
        self.trial = deepcopy(self.prior)
        self.trial["functions"]["start"]["status"] = "agree"

    def test_literals_and_publication(self):
        text = supply_join.render(self.src, self.meta)
        self.assertIn('already_initialized ? "existing\\n"', text)
        self.assertIn('"new\\n"', text)
        self.assertEqual(text.count("goto success;"), 1)
        self.assertLess(text.index("data->capacity = 2;"), text.index("WRITE_ONCE(data->status, 0);"))
        self.assertLess(text.index("supply = state;"), text.index("data->changed = 7;"))
        self.assertIn("barrier();", text)

    def test_unsupported_shapes(self):
        for text in (self.src+self.src, self.src.replace("data->capacity", "data->other")):
            with self.assertRaises(ConfigError):
                supply_join.render(text, self.meta)
        self.meta["initializers"]["start"]["success"] = "unexpected %s"
        with self.assertRaises(ConfigError):
            supply_join.render(self.src, self.meta)
        self.meta["initializers"]["start"]["success"] = "new\n"
        self.meta["fields"][1]["name"] = "status"
        with self.assertRaises(ConfigError):
            supply_join.render(self.src, self.meta)

    def test_only_full_matches(self):
        changes = supply_join.guard(self.prior, self.trial, self.meta)
        self.assertEqual(changes["functions"]["gained"], ["start"])
        self.assertEqual(changes["tables"]["alternate"], 1)
        for group, name in (("functions", "start"), ("functions", "work"), ("tables", "supply")):
            trial = deepcopy(self.trial)
            trial[group][name]["status"] = "target-diff"
            with self.assertRaises(ConfigError):
                supply_join.guard(self.prior, trial, self.meta)

    def test_incomplete_or_changed_replay(self):
        for change in (dict(trace_sha256="changed"), dict(passed=4), dict(status="different")):
            trial = deepcopy(self.trial)
            trial["replay"]["functions"]["work"].update(change)
            with self.assertRaises(ConfigError):
                supply_join.guard(self.prior, trial, self.meta)
        for r in (self.prior, self.trial):
            del r["replay"]["functions"]["work"]
        with self.assertRaises(ConfigError):
            supply_join.guard(self.prior, self.trial, self.meta)

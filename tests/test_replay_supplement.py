from types import SimpleNamespace
import unittest

from krlib import replay_supplement
from krlib.config import ConfigError


class SupplementTest(unittest.TestCase):
    def test_supplemental_module_requires_existing_control(self):
        dev = SimpleNamespace(raw={"module_trial": {"parent": {"compiler_from": "src"}}})
        spec = dict(units="all", isolated_from="parent", unit_donor=dict(name="source", files={"c.c": "1"*64}))
        for bad in (dict(spec, isolated_from="unknown"), dict(units="all", isolated_from="parent")):
            with self.assertRaises(ConfigError):
                replay_supplement.attach(dev, {"module_trial": {"new": bad}})
        replay_supplement.attach(dev, {"module_trial": {"new": spec}})
        self.assertEqual(dev.raw["module_trial"]["new"], spec)

    def test_cannot_edit_or_partially_override_current_selection(self):
        dev = SimpleNamespace(raw={"driver_benchmark": {"old": {"x": 1}}})
        for bad in ({"corpus": {"anything": 1}}, {"source_bundle": []},
                    {"source_bundle": {"trial": {"x": 2}}, "driver_benchmark": {"old": {"x": 3}}}):
            with self.assertRaises(ConfigError):
                replay_supplement.attach(dev, bad)
            self.assertEqual(dev.raw, {"driver_benchmark": {"old": {"x": 1}}})
        good = {"source_bundle": {"trial": {"x": 2}}}
        replay_supplement.attach(dev, good)
        replay_supplement.attach(dev, good)
        self.assertEqual(dev.raw["source_bundle"], good["source_bundle"])

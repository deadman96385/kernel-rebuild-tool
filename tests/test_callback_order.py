import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import callback_order as order
from krlib.config import ConfigError


class CallbackOrder(unittest.TestCase):
    def setUp(self):
        self.slots = {name: dict(target=name+"_fn", offset=i*4, stock_instruction=i*8,
                                  trial_instruction=i*8) for i, name in enumerate("abcd")}
        self.split = {4*i: (name+"_fn", i*8) for i, name in enumerate("abcd")}
        self.source = ["\tops."+x+" = "+x+"_fn;\n" for x in "abcd"]

    def test_candidates_keep_every_assignment(self):
        choices = list(order.moves("".join(self.source), "ops", self.slots))
        self.assertEqual(len(choices), 9)
        self.assertEqual(len({t for _, t in choices}), len(choices))
        for meta, text in choices:
            self.assertEqual((meta["first_line"], meta["last_line"]), (1, 4))
            self.assertCountEqual(text.splitlines(True), self.source)

    def test_barriers(self):
        for barrier in ("#endif\n", "/* comment */\n", "\n", "ops.c = other;\n",
                        "ops.c = c_fn();\n", "callback();\n", "else_ops.c = c_fn;\n"):
            text = self.source[0]+barrier+self.source[1]
            self.assertEqual(list(order.moves(text, "ops", self.slots)), [])

    def test_cross_check(self):
        order.check_slots(self.slots, self.slots, self.split)
        for key in self.slots["a"]:
            wrong = dict(self.slots, a=dict(self.slots["a"], **{key: "drift"}))
            with self.assertRaises(ConfigError):
                order.check_slots(wrong, self.slots, self.split)
        for wrong in ({}, dict(self.split, **{"z": ("z_fn", 48)}),
                      {**self.split, 0: ("b_fn", 0)}, {**self.split, 0: ("a_fn", 8)}):
            with self.assertRaises(ConfigError):
                order.check_slots(self.slots, self.slots, wrong)

    @patch.object(order, "Module")
    def test_split_entry(self, mock):
        m = mock.return_value
        m.bodies.return_value = {(".text.init", "init"): (bytes(4), {})}
        m.functions = {(".text.init", "init"): [(0, 4)], (".text.a", "a"): [(0, 8)]}
        spec = dict(caller="init", symbol="ops", trial=[0, 4])
        with patch.object(order.callback_stores, "stores", side_effect=lambda *args: args[3]):
            resolve = order.split_slots(None, spec, 4)
            self.assertEqual(resolve((".text.a", 0, 0)), ("function", "a"))
            self.assertEqual(resolve(("external", "ops", 0)), ("base", 0))
            for target in ((".text.a", 0, 4), (".text.b", 0, 0), ("external", "ops", 4)):
                with self.assertRaises(ConfigError):
                    resolve(target)
            m.functions[".text.a", "alias"] = [(0, 8)]
            with self.assertRaises(ConfigError):
                order.split_slots(None, spec, 4)((".text.a", 0, 0))
            m.functions[".text.init", "alias"] = [(0, 4)]
            with self.assertRaises(ConfigError):
                order.split_slots(None, spec, 4)


@unittest.skipUnless(os.getenv("KR_RM330_CALLBACKS"), "optional paired driver evidence")
class PairedCallbacks(unittest.TestCase):
    def test_himax(self):
        from krlib.config import Device
        from krlib import build, corpus_profile
        d = Device(os.environ["KR_RM330_CALLBACKS"])
        def report(name):
            path = d.reports/"driver-benchmarks"/name/"proof.json"
            r = json.loads(path.read_bytes())
            self.assertEqual(d.raw["driver_benchmark"][name], r["recipe"])
            corpus_profile.validate_trial(d, r)
            return r
        current = report("hx-zf")
        for prior in ("hx-reset", "hx-sdk", "hx-input", "hx-core", "hx-init"):
            for name, row in report(prior)["functions"].items():
                if row["status"] == "agree":
                    self.assertEqual(current["functions"][name]["status"], "agree", name)
        self.assertEqual(current["changes"]["alternate"], 141)
        self.assertEqual(current["callback_order"]["split_checked"], 80)
        self.assertEqual(current["changes"]["lost"], [])
        self.assertEqual(build.digest(d.root/"trials/hx-zf.patch"),
                         current["recipe"]["source_delta"]["patch_sha256"])
        for field in current["callback_order"]["slots"].values():
            self.assertEqual(field["body_status"], "agree", field)

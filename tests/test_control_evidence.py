from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import control_evidence
from krlib.config import ConfigError


class IndependentObjects(unittest.TestCase):
    def setUp(self):
        row = dict(source="chip.c", source_sha256="src", object_sha256="obj1",
                   targets=[dict(symbol="flag", size=1, interval=dict(stock=88, linked=76))],
                   checks=dict(stock=dict(span=dict(offset=12, size=36, sha256="code"))))
        self.first = dict(trial="first", summary="sum", stock="stock", agreements=dict(callback=row))
        self.second = deepcopy(self.first)
        self.second["trial"] = "second"
        self.record = self.second["agreements"]["callback"]
        self.record["object_sha256"] = "obj2"
        self.record["targets"][0]["interval"]["linked"] = 92

    def test_confirm_by_stock_identity(self):
        self.assertEqual(control_evidence.paired([self.first, self.second]),
                         dict(callback=dict(source="chip.c", stock=dict(offset=12, size=36, sha256="code"))))
        self.record["targets"][0]["interval"]["stock"] += 4
        self.assertFalse(control_evidence.paired([self.first, self.second]))

    def test_cannot_repeat_input_or_change_owner(self):
        for key in ("stock", "summary", "trial"):
            value = "first" if key == "trial" else "different"
            with self.assertRaises(ConfigError):
                control_evidence.paired([self.first, dict(self.second, **{key: value})])
        for delta in [dict(object_sha256="obj1"), dict(source="main.c"), dict(source_sha256="other"),
                      dict(targets=[]), dict(checks=dict(stock=dict(span=dict(offset=12, size=40))))]:
            report = dict(self.second, agreements=dict(callback=dict(self.record, **delta)))
            self.assertFalse(control_evidence.paired([self.first, report]))


class IndependentScalarRuns(unittest.TestCase):
    def setUp(self):
        target = dict(name="flag", section=".data.unlikely", size=1, stock=160, linked=140,
                      owner="light.c", first="left", last="right", ordinal=0,
                      blocks=[("light.c", 1), ("other.c", 1)])
        callers = [dict(symbol=name, stock=dict(offset=i, size=8, sha256="code", rejected_alternatives=1),
                        linked=dict(offset=i+32, size=8), input=dict(section=".text", offset=i, size=8))
                   for i, name in ((0, "on"), (8, "off"))]
        first = dict(run="main", checkpoint="original", control="first", sources=["light.c"],
                     inputs=dict(stock="stock", inventory="inventory", summary="summary",
                                 manifest="first", vmlinux="elf1", image="img1"),
                     groups=[dict(source="light.c", target=target, callers=callers,
                                  unit=dict(source_sha256="source", object_sha256="obj1", command_sha256="cmd1"))])
        second = deepcopy(first)
        second["control"] = "second"
        second["inputs"].update(manifest="second", vmlinux="elf2", image="img2")
        group = second["groups"][0]
        group["unit"].update(object_sha256="obj2", command_sha256="cmd2")
        group["target"]["linked"] += 12
        self.pair = first, second

    def test_scoped_to_two_distinct_linked_images(self):
        self.assertEqual(set(control_evidence.paired_scalars(self.pair)), {"on", "off"})
        for key in ("manifest", "vmlinux", "image", "stock", "inventory", "summary"):
            a, b = deepcopy(self.pair)
            b["inputs"][key] = a["inputs"][key] if key in ("manifest", "vmlinux", "image") else "changed"
            with self.assertRaises(ConfigError):
                control_evidence.paired_scalars([a, b])

    def test_changed_input_or_stock_target(self):
        for key, delta in (("unit", dict(source_sha256="changed")), ("unit", dict(object_sha256="obj1")),
                           ("unit", dict(command_sha256="cmd1")), ("target", dict(stock=161)),
                           ("target", dict(ordinal=1)), ("target", dict(first="wrong"))):
            a, b = deepcopy(self.pair)
            b["groups"][0][key].update(delta)
            self.assertFalse(control_evidence.paired_scalars([a, b]))

    def test_only_shared_witnesses_can_confirm_each_other(self):
        for key in ("stock", "linked", "input"):
            a, b = deepcopy(self.pair)
            callers = b["groups"][0]["callers"]
            callers[1][key]["offset"] -= 4
            self.assertFalse(control_evidence.paired_scalars([a, b]))
        a, b = deepcopy(self.pair)
        b["groups"][0]["callers"][1]["symbol"] = "different"
        self.assertFalse(control_evidence.paired_scalars([a, b]))
        a, b = deepcopy(self.pair)
        b["groups"][0]["callers"][1]["stock"]["rejected_alternatives"] = 0
        self.assertFalse(control_evidence.paired_scalars([a, b]))

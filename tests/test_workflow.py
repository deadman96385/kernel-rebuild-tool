"""Experiment files, tool dispatch, next steps and shared causes."""
from collections import Counter
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import bundle_supplement, experiments as ex, next_step as ns, source_drift as sd, toolbox  # noqa: E402
from krlib.config import ConfigError, tomllib                 # noqa: E402

MAIN = '''name = "x"
[corpus]
workers = 2

# first trial
[module_trial.one]
donor = "a"
[module_trial.one.options]
A = "y"
[stock]
kernel = "k"
[overlay_trial.two]
files = ["b"]
'''


class Experiments(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.file = self.root/"device.toml"
        self.file.write_text(MAIN)
        self.dev = SimpleNamespace(root=self.root, file=self.file, raw=tomllib.loads(MAIN), work=self.root/"work")

    def add(self, name, text):
        (self.root/"experiments").mkdir(exist_ok=True)
        (self.root/"experiments"/name).write_text(text)

    def test_merge_rejects_overrides_and_settings(self):
        self.add("a.toml", '[module_trial.three]\ndonor = "c"\n')
        self.assertEqual(set(ex.merge(self.root, MAIN)["module_trial"]), {"one", "three"})
        self.add("b.toml", '[module_trial.one]\ndonor = "c"\n')
        with self.assertRaisesRegex(ConfigError, "already exists in device.toml"):
            ex.merge(self.root, MAIN)
        self.add("b.toml", '[corpus]\nworkers = 9\n')
        with self.assertRaisesRegex(ConfigError, "not an experiment group"):
            ex.merge(self.root, MAIN)

    def test_split_keeps_every_setting(self):
        groups, before, after = ex.migrate(self.dev)
        self.assertEqual((groups, self.file.read_text()), (dict(module_trial=1, overlay_trial=1), MAIN))
        ex.migrate(self.dev, apply=True)
        text = self.file.read_text()
        self.assertNotIn("module_trial", text)
        self.assertEqual(ex.merge(self.root, text), self.dev.raw)
        self.assertIn("# first trial", (self.root/"experiments/module_trial.toml").read_text())

    def test_new_files_do_not_disturb_a_stage(self):
        self.add("a.toml", '[drivers.a]\n')
        pins = ex.pins(self.root)
        self.add("b.toml", '[drivers.b]\n')
        self.assertTrue(ex.unchanged(self.root, pins))
        self.add("a.toml", '[drivers.a]\nx = 1\n')
        self.assertFalse(ex.unchanged(self.root, pins))

    def test_scratch_records_a_result(self):
        path = ex.scratch(self.dev, "probe", "Why is it 4 bytes off")
        self.assertEqual(list(ex.scratch_list(self.dev)), [("probe", "Why is it 4 bytes off", "")])
        path.write_text(path.read_text().replace("Result:", "Result: missing field"))
        ex.scratch(self.dev, "probe")
        self.assertEqual(next(ex.scratch_list(self.dev))[2], "missing field")


class Toolbox(unittest.TestCase):
    def test_every_standalone_module_is_listed_with_a_summary(self):
        self.assertTrue(toolbox.standalone(None, []))
        self.assertTrue(toolbox.standalone("kernel_report", ["--help"]))
        self.assertTrue(toolbox.standalone("independent-build", []))
        self.assertFalse(toolbox.standalone("kernel_report", ["--limit", "3"]))
        tools = toolbox.index()
        self.assertTrue({"publish_queue", "stage_queue", "scout_history", "bundle_profile", "source_drift"} <= set(tools))
        self.assertEqual([n for n, (summary, _) in tools.items() if not summary], [])

    def test_device_is_passed_the_way_each_tool_expects(self):
        seen = []
        with mock.patch.object(toolbox.runpy, "run_module", side_effect=lambda *a, **k: seen.append(sys.argv[1:])):
            toolbox.run("d.toml", "scout-history", ["run", "check"])
            toolbox.run("d.toml", "corpus_profile", ["--run", "r"])
        self.assertEqual(seen, [["d.toml", "run", "check"], ["--device", "d.toml", "--run", "r"]])
        with self.assertRaises(ConfigError):
            toolbox.run("d.toml", "config", [])

    def test_real_parsers_accept_the_dispatch(self):
        for name in toolbox.index():
            with self.subTest(name), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stop:
                toolbox.run("d.toml", name, ["--help"])
            self.assertEqual(stop.exception.code, 0)


def row(**kw):
    return dict(dict(scope="builtin", status="open", object_status="", donor="same-size", section="kallsyms",
                     source="a.c", symbol="f"), **kw)


class Next(unittest.TestCase):
    def test_causes(self):
        for expected, fields in (("no-source", dict(donor="absent", object_status="no-candidate")),
                                 ("size-differs", dict(object_status="size-diff/unresolved")),
                                 ("code-differs", dict(object_status="code-diff/agree")),
                                 ("unresolved-reference", dict(object_status="unresolved/unresolved")),
                                 ("ambiguous-name", dict(status="ambiguous", object_status="ambiguous")),
                                 ("init-data", dict(section="likely-init-data")),
                                 ("module-absent", dict(scope="module", object_status="absent"))):
            self.assertEqual(ns.cause(row(**fields)), expected)

    def test_nearly_finished_files(self):
        rows = [row(symbol=f"d{i}", status="linked-verified") for i in range(6)]+[row(symbol="left")]
        self.assertEqual(ns.near_finished(rows), [("a.c", 1, 6, ["left"])])

    def test_wrong_compiler_comes_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dev = SimpleNamespace(reports=root/"reports", out=root/"out", work=root/"work", raw={}, arch="arm")
            self.assertIn("facts", next(ns.steps(dev))[0])
            dev.reports.mkdir()
            (dev.reports/"modules.tsv").write_text("x\n")
            status = dict(result="mismatch", accepted="", stock="snapdragon 8.0.12", using="clang 14.0.0")
            with mock.patch.object(ns.toolchain, "status", return_value=status):
                self.assertIn("compiler first", next(ns.steps(dev))[0])

    def test_changed_rules_are_noticed(self):
        with tempfile.TemporaryDirectory() as tmp:
            dev, summary = SimpleNamespace(work=Path(tmp)), dict(reports={"functions.tsv": "a"})
            self.assertIsNone(ns.rules_changed(dev, "r", summary))
            ns.record(dev, "r", summary)
            self.assertFalse(ns.rules_changed(dev, "r", summary))
            with mock.patch.object(ns.scan_cache, "FORMAT", 9):
                self.assertTrue(ns.rules_changed(dev, "r", summary))


def code(*lines):
    out = []
    for text in lines:
        op, _, rest = text.partition(" ")
        call = rest if op == "bl" else None
        shape = (op, rest) if call else (op, sd.REGISTER.sub("R", sd.NUMBER.sub("#", rest)))
        out.append((shape, op, rest, call))
    return out


class Drift(unittest.TestCase):
    def test_kinds(self):
        a = code("ldr r0, [r1, #0x44]", "movw r1, #0x111", "bl printk", "ldr r2, [sp, #4]", "mov r3, r4", "bx lr")
        b = code("ldr r0, [r1, #0x40]", "movw r1, #0x110", "ldr r2, [sp, #8]", "mov r3, r5", "bx lr")
        self.assertEqual(Counter(sd.pairs(a, b)), Counter([
            ("field", (0x44, 0x40)), ("constant", (0x111, 0x110)), ("stack", ""), ("registers", ""),
            ("call", ("printk", "stock"))]))

    def test_addresses_are_not_constants(self):
        a, b = (code(f"movw r1, #{x}", "movt r1, #0xc0de", "bx lr") for x in ("0x111", "0x222"))
        self.assertEqual(list(sd.pairs(a, b)), [("address", "")])

    def test_a_cause_needs_several_functions(self):
        one = {"f": [("field", (0x44, 0x40))]}
        self.assertEqual(sd.summarize({"d/a.c": one}, 3), [])
        many = {f"f{i}": [("field", (0x44, 0x40)), ("constant", (100+i, 99+i))] for i in range(3)}
        causes = {r["cause"]: r for r in sd.summarize({"d/a.c": many, "d/b.c": many}, 3)}
        self.assertEqual(set(causes), {"field-shift", "line-shift", "shared-header"})
        self.assertIn("+4 bytes", causes["field-shift"]["hint"])

    def test_many_changed_calls_mean_another_revision(self):
        funcs = {f"f{i}": [("call", (f"c{n}", "stock")) for n in range(7)] for i in range(3)}
        row, = sd.summarize({"a.c": funcs}, 3)
        self.assertEqual((row["cause"], row["functions"]), ("other-revision", 3))


class Supplement(unittest.TestCase):
    def test_counts_each_address_once_and_never_a_verified_one(self):
        rows = [dict(offset="8", symbol="a", size="4", status="open"),
                dict(offset="16", symbol="b", size="4", status="linked-verified")]
        match = dict(symbol="a", offset=8, size=4, source="a.c")
        nested = dict(symbol="a", stock=dict(offset=8, size=4), source="a.c")
        found = bundle_supplement.merge(rows, {"x": [match], "y": [nested]})
        self.assertEqual([(f["symbol"], f["method"]) for f in found], [("a", "x")])
        with self.assertRaises(ConfigError):
            bundle_supplement.merge(rows, {"x": [dict(symbol="b", offset=16, size=4, source="b.c")]})


    def test_module_owners_follow_the_kbuild_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/"Kbuild").write_text("obj-m += a.o\na-y := x/one.o two.o\nab-y := three.o\n")
            fake = {"one.o": [(".text", "f")], "two.o": [(".text", "f"), (".text", "g")]}
            with mock.patch.object(bundle_supplement.elfmod, "Module",
                                   side_effect=lambda p: SimpleNamespace(functions=fake[p.name])):
                owners = bundle_supplement.module_owners(Path(tmp), "a")
            self.assertEqual(dict(owners), {(".text", "f"): ["x/one.c", "two.c"], (".text", "g"): ["two.c"]})
            with self.assertRaises(ConfigError):
                bundle_supplement.module_owners(Path(tmp), "b")

    def test_a_rejected_method_reports_and_gives_no_credit(self):
        state = bundle_supplement.STATE
        state.__dict__.update(units={"a.c": dict(source="a.c")}, unresolved={"a.c": [dict(symbol="f")]}, moved={})
        self.addCleanup(state.__dict__.clear)

        def inspect(method, unit, rows, s):
            if method == "mov-halves":
                raise ConfigError("changed input")
            return {"f": dict(offset=4, size=8, sha256="x")} if method == "section-units" else {}
        with mock.patch.object(bundle_supplement, "inspect", inspect):
            found, problems = bundle_supplement.worker("a.c")
        self.assertEqual(found, [("section-units", dict(symbol="f", source="a.c", stock=dict(offset=4, size=8)))])
        self.assertEqual(problems, [("mov-halves", "a.c", "changed input")])


if __name__ == "__main__":
    unittest.main()

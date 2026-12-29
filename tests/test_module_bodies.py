"""Module function credit requires a full A32 comparison and one C source."""
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_modules, corpus_profile, module_bodies
from krlib.config import ConfigError, tomllib


class ModuleTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def module(self, name, var="setting", number=13, call="send"):
        source = f'''
        __attribute__((section(".modinfo"), used)) static const char meta[] = "name=sample";
        static volatile int {var} = {number};
        int read_setting(void) {{ return {var}; }}
        extern int {call}(int);
        int update(int n) {{ return {call}(n); }}
        '''
        path = self.root/name
        subprocess.run(["clang", "--target=arm-linux-gnueabihf", "-marm", "-O2", "-fno-pic",
                        "-ffreestanding", "-c", "-x", "c", "-", "-o", path],
                       input=source.encode(), check=True)
        return path

    def test_same_offset_different_object_or_data(self):
        index = module_bodies.Index
        old = index(self.module("a"), "sample")
        key = ".text", "read_setting"
        for new, expected in [(self.module("b"), "agree"), (self.module("c", number=14), "unresolved"),
                              (self.module("d", var="something_else"), "unresolved")]:
            b = index(new, "sample")
            self.assertEqual(old.bodies[key], b.bodies[key])
            self.assertEqual(module_bodies.verify(old, b, key)["status"], expected)
        other = index(self.module("e", call="another"), "sample")
        self.assertEqual(module_bodies.verify(old, other, (".text", "update"))["status"], "relocation-diff")
        self.assertRaises(ConfigError, index, self.root/"a", "different")

    def test_one_source_only(self):
        old, new = self.module("a"), self.module("b")
        rows = list(corpus_profile.module_locations(old, "sample.ko"))
        owners = {(".text", "read_setting"): ["a.c"], (".text", "update"): ["a.c", "b.c"]}
        report = corpus_modules.compare_rows(rows, old, new, "sample", owners, "test", corpus_profile.credit)
        self.assertEqual(report["counts"], {"agree": 1, "ambiguous-source": 1})
        self.assertEqual([r["symbol"] for r in rows if r["status"] == "object-verified"], ["read_setting"])
        rows = list(corpus_profile.module_locations(old, "sample.ko"))
        changed = self.module("changed", number=22)
        report = corpus_modules.compare_rows(rows, old, changed, "sample", owners, "test", corpus_profile.credit)
        failure, = [r for r in report["functions"] if r["status"] == "unresolved"]
        self.assertIn("section_offset", failure)
        self.assertIn("offset", failure)

    def test_same_instruction_different_local_branch(self):
        key = ".text", "update"
        a = module_bodies.Index(self.module("a"), "sample")
        b = module_bodies.Index(self.module("b"), "sample")
        for index, name in [(a, "first"), (b, "second")]:
            index.module.functions[key] = [(0, 4)]
            index.module.functions[".text", name] = [(8, 4)]
            index.bodies[key] = struct.pack("<I", 0xeb000000), {}
            index.entries = {(".text", 0, 0): ("update", 4), (".text", 0, 8): (name, 4)}
        self.assertEqual(module_bodies.verify(a, b, key)["status"], "unresolved-branch")

    def test_kbuild_validates_inputs_and_order(self):
        with self.assertRaises(ConfigError):
            corpus_modules.kbuild({}, {"x": ["../wrong.c"]})
        with self.assertRaises(ConfigError):
            corpus_modules.kbuild({}, {"x": ["lib/a.c", "lib/a.c"]})
        with self.assertRaises(ConfigError):
            corpus_modules.kbuild({"defines": ["X=$(shell command)"]}, {"x": ["a.c"]})
        self.assertIn(b"x-y := b.o a.o", corpus_modules.kbuild({}, {"x": ["b.c", "a.c"]}))

    def test_independent_builds_merge_by_stock_location(self):
        rows = list(corpus_profile.module_locations(self.module("a"), "sample.ko"))
        def run(name, indexes):
            candidates = [dict(r) for r in rows]
            for i in indexes:
                corpus_profile.credit(candidates[i], "object-verified", name+".c", name)
            return name, dict(module=dict(status="code-diff"), counts=dict(agree=len(indexes))), candidates
        a, b = run("donor1", [0]), run("donor2", [0, 1])
        corpus_modules.merge_trials(rows, [a, b], corpus_profile.credit)
        self.assertTrue(b[1]["primary"])
        self.assertEqual([a[1]["added"], b[1]["added"]], [0, 2])
        self.assertEqual(rows[0]["evidence"], "donor1|donor2")
        self.assertEqual(rows[0]["source"], "donor2.c")
        self.assertEqual(rows[1]["evidence"], "donor2")
        a[2][0]["offset"] += 4
        self.assertRaises(ConfigError, corpus_modules.merge_trials, rows, [a], corpus_profile.credit)

    def test_diagnostic_literals_are_inert_and_need_two_witnesses(self):
        sources = {"a": ["d/a.c"], "b": ["d/b.c"]}
        names = {"a": {"/proj/linux/../vendor/d/a.c"}, "b": {"/proj/linux/../vendor/d/b.c"}}
        result = corpus_modules.diagnostic_paths(sources, names)
        self.assertEqual(result["d/a.c"], "/proj/linux/../vendor/d/a.c")
        for other in (set(), {"/different/d/b.c"}, {'/q"/d/b.c'}, {"/q/d/b.c", *names["b"]}):
            self.assertRaises(ConfigError, corpus_modules.diagnostic_paths, sources, dict(names, b=other))

    def test_capture_reads_ordered_inputs_and_rejects_inconsistent_options(self):
        root = self.root.resolve()
        (root/".tmp_versions").mkdir()
        mod = root/".tmp_versions/sample.mod"
        sub = root/"sub"
        sub.mkdir()
        for name in ("b", "a"):
            (sub/f"{name}.c").touch()
            (sub/f".{name}.o.cmd").write_text(
                f"cmd_{name} := clang -I{sub} -DTHING=1 -DKBUILD_BASENAME={name} -DMODULE "
                f"-c -o {sub}/.tmp_{name}.o {sub}/{name}.c\n")
        mod.write_text(f"{root}/sample.ko\n{sub}/b.o {sub}/a.o\n")
        data = corpus_modules.capture(root, "sample")
        self.assertEqual(tomllib.loads(data.decode()), {
            "kbuild": {"includes": ["sub"], "defines": ["THING=1"]},
            "sources": {"sample": ["sub/b.c", "sub/a.c"]}})
        cmd = sub/".a.o.cmd"
        cmd.write_text(cmd.read_text().replace("THING=1", "THING=2"))
        self.assertRaises(ConfigError, corpus_modules.capture, root, "sample")
        mod.write_text(f"{root}/sample.ko\n{root}/../bad.o\n")
        self.assertRaises(ConfigError, corpus_modules.capture, root, "sample")

    def test_reencode_only_same_resolved_branch_and_opcode(self):
        a, b = [module_bodies.Index(self.module(n), "sample") for n in ("a", "b")]
        key = ".text", "update"
        for index, address in ((a, 12), (b, 20)):
            index.module.functions[key] = [(0, 4)]
            index.module.functions[".text", "send"] = [(address, 4)]
            index.entries = {(".text", 0, 0): ("update", 4), (".text", 0, address): ("send", 4)}
            index.bodies[key] = struct.pack("<I", 0xeb000000 + (address-8)//4), {}
        result = module_bodies.verify(a, b, key)
        self.assertEqual(result["reencoded"][0]["target"], "send")
        for word in (0xea000003, 0xeb000002, 0x1b000003):
            b.bodies[key] = struct.pack("<I", word), {}
            self.assertEqual(module_bodies.verify(a, b, key)["status"], "code-diff")

    def test_probe_requires_unique_missing_definition_in_unchanged_control(self):
        original = b"/* find(int i) */\nstatic int *\nfind(int i) { return 0; }\n"
        files = {"a.c": original, "b.c": b"extern int *find(int i);\n"}
        def plan():
            return dict(revision="r", compiler_sha256="cc", flags=[], sources={"mod": list(files)},
                        files={s: corpus_modules.sha256(blob).hexdigest() for s, blob in files.items()})
        control = dict(plan(), comparisons={"test.ko": dict(stem="mod", functions=[
            dict(symbol="find", status="missing-source"), dict(symbol="other", status="code-diff")])})
        info = plan()
        corpus_modules.emit_missing(files, info, control)
        record, = info["emission_probes"]
        self.assertEqual(record["symbol"], "find")
        self.assertEqual(files["a.c"].replace(record["annotation"].encode(), b""), original)
        self.assertEqual(record["original_sha256"], control["files"]["a.c"])
        self.assertRaises(ConfigError, corpus_modules.emit_missing, files, plan(), control)
        files.update({"a.c": original, "b.c": original})
        control.update(plan())
        self.assertRaises(ConfigError, corpus_modules.emit_missing, files, plan(), control)
        self.assertIsNone(corpus_modules.module_declaration(b"int find(int i){\n#ifdef A\nreturn i;\n#endif\n}", "find"))

    def test_relocated_variable_needs_symbol_size_and_entire_value(self):
        a, b = [module_bodies.Index(self.module(n), "sample") for n in ("a", "b")]
        key = ".text", "read_setting"
        for index, pos in ((a, 12), (b, 20)):
            index.module.functions[key] = [(0, 4)]
            index.entries = {(".text", 0, 0): ("read_setting", 4)}
            index.objects[".data"] = [(pos, 4, "setting")]
            index.module.sections[".data"] = (bytes(pos)+b"abcd", {})
            index.addresses[".text", 0, 43] = (".data", 0, pos)
            index.bodies[key] = index.named[key] = struct.pack("<I", 0xe3000000), {
                (0, 43): ((".data", 0, pos),)}
        self.assertEqual(module_bodies.verify(a, b, key)["status"], "agree")
        b.module.sections[".data"] = (bytes(20)+b"abce", {})
        self.assertEqual(module_bodies.verify(a, b, key)["status"], "relocation-diff")
        b.module.sections[".data"] = (bytes(20)+b"abcd", {})
        b.addresses.clear()
        self.assertEqual(module_bodies.verify(a, b, key)["status"], "relocation-diff")

    def test_moved_call_needs_the_same_named_destination_and_bias(self):
        a = module_bodies.Index(self.module("a"), "sample")
        b = module_bodies.Index(self.module("b"), "sample")
        key = ".text", "update"
        for index, address in [(a, 12), (b, 16)]:
            index.module.functions[key] = [(0, 4)]
            index.module.functions[".text", "send"] = [(address, 4)]
            data = struct.pack("<I", 0xeb000000)
            index.bodies[key] = data, {(0, 28): ((".text", 0, address-8),)}
            index.named[key] = data, {(0, 28): (("function", "send", -8),)}
            index.entries = {(".text", 0, 0): ("update", 4), (".text", 0, address): ("send", 4)}
        self.assertEqual(module_bodies.verify(a, b, key)["status"], "agree")
        b.entries[".text", 0, 16] = ("wrong", 4)
        self.assertEqual(module_bodies.verify(a, b, key)["status"], "relocation-diff")
        b.entries[".text", 0, 16] = ("send", 4)
        b.named[key][1][0, 28] = (("function", "send", 0),)
        self.assertEqual(module_bodies.verify(a, b, key)["status"], "relocation-diff")

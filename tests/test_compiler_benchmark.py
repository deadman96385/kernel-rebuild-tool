from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import compiler_benchmark as benchmark, corpus_constants, linked
from krlib.config import ConfigError


class CompilerBenchmark(unittest.TestCase):
    def test_function_local_extent(self):
        name = ".Lparse.formats"
        target = (".rodata", 0, 0)
        entries = {target: (name, 8)}
        module = SimpleNamespace(sections={".rodata": (b"constant", {})},
                                 functions={(".text", "parse"): [(16, 12)]})
        stock = SimpleNamespace(data=b"....constantabcd", origin=256, addresses={})
        control = SimpleNamespace(data=b"constantabcdefgh", origin=512, addresses={})
        regions = {".rodata": {"stock": (256, 272), "linked": (512, 528)}}

        def check():
            return corpus_constants.function_literal(module, entries, target, (stock, control), regions)

        proof = check()
        self.assertEqual((proof["stock"], proof["linked"], proof["owner"]), (260, 512, "parse"))
        for data in (b"constantconstant", b"constanxabcdefgh"):
            control.data = data
            self.assertIsNone(check())
        control.data = b"constantabcdefgh"
        entries[".rodata", 0, 4] = "overlap", 4
        self.assertIsNone(check())
        del entries[".rodata", 0, 4]
        module.functions[".text", "parse"].append((64, 12))
        self.assertIsNone(check())
        module.functions.clear()
        self.assertIsNone(check())

    def test_clean_profile(self):
        custom = ["-mllvm", "-sched-store-inputs"]
        args = ["-isystem", "/old", *custom, "-O2"]
        self.assertEqual(benchmark.clean_flags(args, custom, "/new"), ["-isystem", "/new", "-O2"])
        self.assertEqual(args[1], "/old")
        for invalid in (args+custom, args+["-mllvm", "-extra"], args[2:], args[:2], args+["-isystem"]):
            with self.assertRaises(ConfigError):
                benchmark.clean_flags(invalid, custom, "/new")

    def test_package_closure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def put(name, value):
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(value)
                return sha256(value).hexdigest()
            files = {n: put("package/"+n, n.encode()) for n in ("bin/clang-8", "include/stddef.h", "lib/rt")}
            cfg = dict(root=tmp, compiler="bin/clang-8", resource="include",
                       sandbox_sha256=put("isolation/root/usr/bin/bwrap", b"box"),
                       launcher_sha256=put("isolated-clang", b"launcher"),
                       manifest_sha256=put("metadata/package.json", json.dumps(dict(files=files)).encode()))
            dev = SimpleNamespace(raw=dict(compiler_benchmark={"fresh": cfg}))
            options = dict(compiler_stages={"run": "fresh"})
            path, flags = linked.compiler_for_run(dev, options, "run", "compiler", ["-mllvm", "-custom"])
            self.assertEqual((path, flags), (root.resolve()/"isolated-clang", []))
            self.assertEqual(linked.compiler_for_run(dev, options, "other", "cc", ["-O2"]), ("cc", ["-O2"]))
            put("package/lib/extra", b"extra")
            with self.assertRaises(ConfigError):
                benchmark.isolated(cfg)
            (root/"package/lib/extra").unlink()
            put("package/lib/rt", b"modified")
            with self.assertRaises(ConfigError):
                benchmark.isolated(cfg)

    def test_intersection(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            cfg = dict(controls=["first", "second"], minimum=32, pilot=["a.c"], holdout=["b.c"])
            reports = {}
            for run in cfg["controls"]:
                objects = "source\tsource_sha256\temitted_sha256\tobject\n"
                functions = "source\tsymbol\toffset\tsize\taliases\tobject_status\n"
                for i, unit in enumerate("abcdefg"):
                    objects += f"{unit}.c\tsha\temit\t{unit}.o\n"
                    status = "agree/agree" if run == "first" or unit == "a" else "code-diff/agree"
                    functions += f"{unit}.c\t{unit}\t{i*32}\t32\t\t{status}\n"
                if run == "second":
                    objects = objects.replace("c.c\tsha", "c.c\tnew").replace("d.c\tsha\temit", "d.c\tsha\tfewer")
                    objects += "e.c\tsha\temit\te.o\n"
                    functions = functions.replace("160\t32\t\t", "160\t32\talias\t").replace("192\t32", "192\t28")
                for key, value in (("objects", objects), ("functions", functions)):
                    name = f"{key}-{run}.tsv"
                    (folder/name).write_bytes(value.encode())
                    reports[name] = sha256(value.encode()).hexdigest()
            args = folder, dict(reports=reports)
            result, _, _ = benchmark.controls(*args, cfg)
            self.assertEqual({key[0]: value[0] for key, value in result.items()}, {"a.c": "stable", "b.c": "varying"})
            with self.assertRaises(ConfigError):
                benchmark.controls(*args, dict(cfg, holdout=["a.c"]))
            (folder/"functions-first.tsv").write_bytes(b"changed")
            with self.assertRaises(ConfigError):
                benchmark.controls(*args, cfg)

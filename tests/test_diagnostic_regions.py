"""Bounded C diagnostic line changes must preserve all other source lines and exports."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import build, diagnostic_regions as dr, linked
from krlib.config import ConfigError, Device

SOURCE = "drivers/sample.c"
FILENAME = "/build/"+SOURCE
MARKER = linked.diagnostic_marker(SOURCE, FILENAME, "preserve-genksyms")
HEAD = b"#define log(x) trace(x, __LINE__)\nvoid before(void)\n{\n}\n"
MIDDLE = b"\nvoid middle(void)\n{\n\tlog(1);\n}\n"
TAIL = b"void after(void)\n{\n\tlog(2);\n}\n"


def mapped(data, regions):
    return dr.generate(MARKER+data, SOURCE, FILENAME, regions)


class Regions(unittest.TestCase):
    def test_plain_input_keeps_implicit_filename(self):
        data = HEAD+MIDDLE+TAIL
        result = dr.generate(data, SOURCE, None, [[5, 10, -2]], plain=True)
        self.assertEqual(result, HEAD+b"#line 3\n"+MIDDLE+b"#line 10\n"+TAIL)
        for before, name in ((MARKER+data, None), (data, FILENAME), (result, None)):
            with self.assertRaises(ConfigError):
                dr.generate(before, SOURCE, name, [[5, 10, -2]], plain=True)

    def test_half_open(self):
        expected = MARKER+HEAD+b"#line 3 KR_DIAGNOSTIC_UNIT\n"+MIDDLE+b"#line 10 KR_DIAGNOSTIC_UNIT\n"+TAIL
        self.assertEqual(mapped(HEAD+MIDDLE+TAIL, [[5, 10, -2]]), expected)
        # A second interval ends exactly one past the last logical line.
        expected = expected[:-len(TAIL)]+b"#line 16 KR_DIAGNOSTIC_UNIT\n"+TAIL+b"#line 14 KR_DIAGNOSTIC_UNIT\n"
        self.assertEqual(mapped(HEAD+MIDDLE+TAIL, [[5, 10, -2], [10, 14, 6]]), expected)

    @unittest.skipUnless(shutil.which("cpp"), "needs a local C preprocessor")
    def test_preprocessor_expansion(self):
        # Include a call outside the adjusted interval to catch line or filename leakage.
        body = (HEAD+MIDDLE+TAIL).replace(b"log(1)", b"log(__FILE__)").replace(b"log(2)", b"log(__FILE__)")
        source = mapped(body, [[5, 10, -2]])
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)/"sample.c"
            path.write_bytes(source)
            for flags, filename in (([], FILENAME), (["-D__GENKSYMS__"], path.name)):
                text = subprocess.check_output(["cpp", "-P", *flags, path.name], cwd=td).decode()
                self.assertIn(f'trace("{filename}", 6);', text)
                self.assertIn(f'trace("{filename}", 12);', text)

    def test_incomplete_or_ambiguous_exports(self):
        class Symbol(dict):
            def __init__(self, name, index):
                super().__init__(st_shndx=index, st_value=123)
                self.name = name

        table = Symbol("__ksymtab_probe", 1)
        version = Symbol("__crc_probe", "SHN_ABS")
        with patch.object(dr, "ELFFile") as elf:
            symbols = elf.return_value.get_section_by_name.return_value
            symbols.iter_symbols.return_value = (table, version)
            self.assertEqual(dr.export_versions(Path(__file__)), {"probe": 123})
            for rows in ((table,), (version,), (table, table, version), (table, version, version),
                         (table, Symbol("__crc_probe", "SHN_UNDEF"))):
                symbols.iter_symbols.return_value = rows
                with self.assertRaises(ConfigError):
                    dr.export_versions(Path(__file__))

    def test_invalid_spans(self):
        for regions in ([], [[5, 10]], [[5, 10, 0]], [[5, 10, True]], [[5, 10, -5]],
                        [[5, 10, 2147483640]], [[5, 15, 1]], [[10, 5, 1]], [[5, 5, -1]],
                        [[5, 9, 1]], [[6, 10, 1]], [[5, 14, 1], [10, 14, 1]],
                        [[10, 14, 1], [5, 10, 1]]):
            with self.subTest(regions=regions), self.assertRaises(ConfigError):
                mapped(HEAD+MIDDLE+TAIL, regions)

    def test_path_and_preamble(self):
        for marker in (b"", MARKER.replace(b"__BASE_FILE__", b"__FILE__"),
                       MARKER.replace(b"/build/", b"/other/"), MARKER.replace(b"#line 1", b"#line 7")):
            with self.assertRaises(ConfigError):
                dr.generate(marker+HEAD+MIDDLE, SOURCE, FILENAME, [[5, 10, -1]])

    def test_unsafe_directives(self):
        for extra in (b"#line 7\n", b"# 1\n", b"#define N __LINE__\n", b"#if __LINE__ == 1\n#endif\n",
                      b"#define log2(x) trace(x, __LINE__)\n", b"#define N \\\n__LINE__\n",
                      b"#undef KR_DIAGNOSTIC_UNIT\n", b"#i\\\nf 1\n#endif\n",
                      b"// comment\\\n#line 9\n"):
            with self.subTest(extra=extra), self.assertRaises(ConfigError):
                mapped(HEAD+MIDDLE+extra, [[5, 10, 3]])

    def test_unsafe_boundary(self):
        for invalid in (b"#if CONFIG_X\nvoid before(void)\n{\n}\n",
                        b"/*\nvoid before(void)\n{\n}\n",
                        b"\nvoid before(void)\n{ \\\n}\n",
                        b"void before(void) {\nif (x)\n{\n}\n"):
            with self.subTest(invalid=invalid), self.assertRaises(ConfigError):
                mapped(invalid+MIDDLE, [[5, 10, 1]])

    def test_unstable_build(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tree, out, work = root/"tree", root/"out", root/"scratch"
            obj = out/"drivers/sample.o"
            cmd = obj.with_name(".sample.o.cmd")
            src = tree/SOURCE
            build.put(obj, b"control")
            build.put(src, MARKER+HEAD+MIDDLE)
            build.put(cmd, f"cmd_drivers/sample.o := kr-trial-cc -Wp,-MD,drivers/.sample.o.d "
                           f"-O2 -c -o drivers/.tmp_sample.o {src}\n")
            unit = dict(source=SOURCE, source_sha256=build.digest(src), object_sha256=build.digest(obj),
                        command_sha256=build.digest(cmd), regions=[[5, 10, -1]], versioned=False)
            manifest = dict(diagnostic_paths={SOURCE: dict(filename=FILENAME)}, compiler="isolated-clang")
            writes = iter([b"control", b"control", b"candidate", b"changed"])

            def compile_fake(args, **kwargs):
                self.assertEqual(args[0], root/"bin/kr-trial-cc")
                self.assertEqual(kwargs["env"]["KR_TRIAL_CC"], "isolated-clang")
                Path(args[-2]).write_bytes(next(writes))
                return dr.subprocess.CompletedProcess(args, 0, b"", b"")

            with patch.object(dr, "export_versions", return_value={}), \
                    patch.object(dr.subprocess, "run", side_effect=compile_fake):
                with self.assertRaisesRegex(ConfigError, "did not reproduce"):
                    dr.compile_unit(root, out, work, manifest, unit, 0, None, None)
            with patch.object(dr, "export_versions", return_value={"export": 0}):
                with self.assertRaisesRegex(ConfigError, "incorrect export"):
                    dr.compile_unit(root, out, work, manifest, unit, 0, None, None)
            self.assertEqual(src.read_bytes(), MARKER+HEAD+MIDDLE)

    @unittest.skipUnless(os.getenv("KR_DIAGNOSTIC_REGIONS"), "optional isolated SDK replay")
    def test_replay(self):
        cfg = json.loads(Path(os.environ["KR_DIAGNOSTIC_REGIONS"]).read_bytes())
        record = dr.run(Device(os.environ["KR_DEVICE"]), cfg, check=True)
        self.assertEqual(record["repeated_builds"], 2)
        for unit in record["units"].values():
            self.assertEqual(record["artifacts"][unit["control"]], unit["object_sha256"])
            self.assertEqual(record["artifacts"][unit["generated"]], unit["generated_sha256"])
            for key in ("control", "candidate", "control-split", "candidate-split"):
                self.assertIn(unit[key], record["artifacts"])
            if unit["versioned"]:
                self.assertEqual(unit["exports"]["candidate"], unit["exports"]["stock"])

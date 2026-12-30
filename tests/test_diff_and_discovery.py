"""Tests for Bazel norm matching, ARM32 immediates, DATA-ONLY symbol diffs, compare --show, and fcntl guard."""
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import kr                                                      # noqa: E402
from krlib import elfmod, recipes                             # noqa: E402
from krlib.config import ConfigError                          # noqa: E402


class BazelNormAndDiscovery(unittest.TestCase):
    def test_bazel_matches_hyphen_and_underscore_stems(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mod_dir = root / "drivers" / "audio"
            mod_dir.mkdir(parents=True)
            (mod_dir / "codec.c").write_text("int x;\n", encoding="utf-8")
            (mod_dir / "BUILD.bazel").write_text(
                'ddk_module(name = "snd_soc_demo", out = "snd_soc_demo.ko", srcs = ["codec.c"])\n',
                encoding="utf-8",
            )
            dev = SimpleNamespace(vars={})
            donor = SimpleNamespace(name="d", path=root)
            found = recipes.bazel(dev, donor, set(), {"snd-soc-demo"})
            self.assertIn("snd-soc-demo", found)
            self.assertEqual(found["snd-soc-demo"][0].sources, ["codec.c"])


class Arm32Immediates(unittest.TestCase):
    def test_arm32_mov_and_movw_classified_as_mov(self):
        # mov r0, #10 (0xe3a0000a) vs mov r0, #42 (0xe3a0002a)
        a = struct.pack("<I", 0xe3a0000a)
        b = struct.pack("<I", 0xe3a0002a)
        self.assertEqual(elfmod.immediate_only(a, b, "EM_ARM"), {"mov"})
        self.assertEqual(elfmod.moved_constants(".text", (a, {}), (b, {}), "EM_ARM"), [".text+0x0 10->42"])

        # movw r0, #0x1234 vs movw r0, #0x1235
        w1 = 0xe3010234
        w2 = 0xe3010235
        ba, bb = struct.pack("<I", w1), struct.pack("<I", w2)
        self.assertEqual(elfmod.immediate_only(ba, bb, "EM_ARM"), {"mov"})
        self.assertEqual(elfmod.moved_constants(".text", (ba, {}), (bb, {}), "EM_ARM"), [".text+0x0 4660->4661"])

    def test_arm32_ldr_offset_classified_as_ldst(self):
        # ldr r0, [r1, #4] vs ldr r0, [r1, #8]
        a = struct.pack("<I", 0xe5910004)
        b = struct.pack("<I", 0xe5910008)
        self.assertEqual(elfmod.immediate_only(a, b, "EM_ARM"), {"ldst"})


@unittest.skipUnless(shutil.which("clang"), "clang missing")
class DataRowsAndShowDiff(unittest.TestCase):
    def _compile(self, tmp, name, code, target="aarch64-linux-gnu"):
        src = tmp / f"{name}.c"
        obj = tmp / f"{name}.ko"
        src.write_text(
            'static const char __modinfo[] __attribute__((section(".modinfo"), used)) = "name=demo\\0";\n' + code,
            encoding="utf-8",
        )
        subprocess.run(["clang", "-target", target, "-O2", "-c", str(src), "-o", str(obj)], check=True)
        return obj

    def test_data_only_reports_changed_data_symbol(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            a = self._compile(tmp, "a", "const int my_table[4] = {1, 2, 3, 4};\nint f(void) { return my_table[0]; }\n")
            b = self._compile(tmp, "b", "const int my_table[4] = {1, 2, 99, 4};\nint f(void) { return my_table[0]; }\n")
            row = elfmod.compare(a, b)
            self.assertEqual(row["hint"], "DATA-ONLY")
            symbols = [d["symbol"] for d in row["data_rows"]]
            self.assertIn("my_table", symbols)

    def test_diff_function_shows_annotated_disassembly(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            a = self._compile(tmp, "a", "extern int ext_fn(int);\nint calc(int x) { return ext_fn(x + 1); }\n")
            b = self._compile(tmp, "b", "extern int ext_fn(int);\nint calc(int x) { return ext_fn(x + 5); }\n")
            diff = elfmod.diff_function(a, b, "calc")
            self.assertIn("--- stock:calc", diff)
            self.assertIn("+++ trial:calc", diff)
            self.assertIn("#1", diff)
            self.assertIn("#5", diff)


class FcntlGuard(unittest.TestCase):
    def test_missing_fcntl_raises_friendly_config_error(self):
        dev = SimpleNamespace(work=Path(tempfile.gettempdir()))
        with mock.patch.dict(sys.modules, {"fcntl": None}):
            with self.assertRaisesRegex(ConfigError, "Linux or WSL"):
                with kr.locked(dev):
                    pass


if __name__ == "__main__":
    unittest.main()

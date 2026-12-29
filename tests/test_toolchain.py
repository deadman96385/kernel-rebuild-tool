from collections import Counter
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import kr                                                      # noqa: E402
from krlib import toolchain as tc                             # noqa: E402
from krlib.config import ConfigError                          # noqa: E402

SNAPDRAGON = "Snapdragon LLVM ARM Compiler 8.0.12 for Android NDK (based on llvm.org 7.0+)"
BANNER = "4.9.227-perf+ (a@b) (clang version 8.0.12 for Android NDK) #1 SMP PREEMPT"
UPSTREAM = "clang version 8.0.0 (tags/RELEASE_800/final)"


class Names(unittest.TestCase):
    def test_families(self):
        for text, family, version in (
                (SNAPDRAGON, "snapdragon", "8.0.12"), (UPSTREAM, "clang", "8.0.0"),
                ("Android (7284624, based on r416183b) clang version 12.0.5 (https://x)", "android-clang", "12.0.5"),
                ("GCC: (GNU) 4.9.x 20150123 (prerelease)", "gcc", "4.9.x"),
                ("gcc version 4.9.4 (Linaro)", "gcc", "4.9.4"),
                ("Ubuntu clang version 14.0.0-1ubuntu1.1", "clang", "14.0.0")):
            c = tc.parse(text)
            self.assertEqual((c.family, c.version), (family, version))
        self.assertIsNone(tc.parse("no compiler here"))
        self.assertEqual(tc.parse("Android (1, based on r416183b) clang version 12.0.5").build, "r416183b")

    def test_same_needs_vendor_and_version(self):
        stock, banner = tc.parse(SNAPDRAGON), tc.parse(BANNER, exact=False)
        self.assertTrue(tc.same(stock, banner))                # a banner cannot rule the vendor out
        self.assertFalse(tc.same(stock, tc.parse(UPSTREAM)))
        self.assertFalse(tc.same(stock, tc.parse("clang version 8.0.12 (upstream)")))
        self.assertIsNone(tc.same(stock, None))
        a, b = (tc.parse(f"Android (1, based on {r}) clang version 12.0.5") for r in ("r416183b", "r416183c"))
        self.assertFalse(tc.same(a, b))


class Gate(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.dev = SimpleNamespace(raw={}, out=root/"out", work=root/"work", reports=root/"reports",
                                   stock=root/"stock", stock_kernel=root/"zImage", arch="arm")
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(tc.stock, "kernel_facts", return_value=(dict(banner=BANNER), b"")).start()
        mock.patch.object(tc, "stock_modules", return_value=(Counter({tc.parse(SNAPDRAGON): 22}), [])).start()
        mock.patch.object(tc, "built", return_value=tc.parse(UPSTREAM)).start()

    def test_modules_name_the_vendor_the_banner_hides(self):
        self.assertEqual(tc.identify(self.dev)["kernel"].family, "snapdragon")

    def test_mismatch_blocks_and_exception_is_bound_to_the_pair(self):
        with self.assertRaisesRegex(ConfigError, "sweep stopped"):
            tc.require(self.dev, "sweep")
        self.dev.raw["compiler"] = dict(accept="not obtainable", stock="snapdragon 8.0.12", using="clang 8.0.0")
        self.assertEqual(tc.require(self.dev, "sweep")["accepted"], "not obtainable")
        with self.assertRaises(ConfigError):                  # another wrong compiler needs its own reason
            tc.require(self.dev, "link-trial", using=tc.parse("clang version 14.0.0"))
        self.dev.raw["compiler"]["accept"] = " "
        with self.assertRaises(ConfigError):
            tc.require(self.dev, "sweep")

    def test_unknown_only_warns(self):
        with mock.patch.object(tc, "built", return_value=None):
            self.assertEqual(tc.require(self.dev, "sweep")["result"], "unknown")

    def test_measured_stock_compiler_opens_kernel_work_only(self):
        with mock.patch.object(tc, "trials", return_value=[("proof", tc.parse(SNAPDRAGON))]):
            self.assertEqual(tc.require(self.dev, "recover")["evidence"], "proof")
            with self.assertRaises(ConfigError):              # sweep builds with the base compiler itself
                tc.require(self.dev, "sweep", "module")
            with self.assertRaises(ConfigError):
                tc.require(self.dev, "link-trial", using=tc.parse(UPSTREAM))

    def test_cli_gates_new_work_and_leaves_replay_open(self):
        with self.assertRaises(ConfigError):
            kr.gate(self.dev, SimpleNamespace(command="recover", check=False))
        kr.gate(self.dev, SimpleNamespace(command="recover", check=True))
        kr.gate(self.dev, SimpleNamespace(command="sweep", only=["one"]))
        kr.gate(self.dev, SimpleNamespace(command="facts"))


class Command(unittest.TestCase):
    def test_reuses_kbuild_flags_without_private_switches(self):
        raw = ("cmd_mm/a.o := old-cc -Wp,-MD,mm/.a.o.d -nostdinc -isystem /t/lib/clang/8.0.0/include -Iinc "
               "-Werror=foo -mllvm -x -O2 -c -o mm/a.o /src/mm/a.c\n")
        args, source = tc.command(raw, "/new/clang", "/new/include")
        self.assertEqual(args, "/new/clang -nostdinc -isystem /new/include -Iinc -O2".split())
        self.assertEqual(source, "/src/mm/a.c")

    def test_rejects_shell_recipes(self):
        self.assertEqual(tc.command("cmd_a.o := cc -c -O2 -DA -DB $(x) -o a.o a.c", "c", "i"), (None, None))
        self.assertEqual(tc.command("cmd_a.o := cc -c -O2 -DA -DB -o a.o a.S", "c", "i"), (None, None))


if __name__ == "__main__":
    unittest.main()

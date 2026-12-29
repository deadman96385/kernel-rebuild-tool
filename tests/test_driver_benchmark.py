from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import driver_benchmark as bench
from krlib.config import ConfigError


class DriverBenchmark(unittest.TestCase):
    def test_preserve_driver_flags(self):
        custom = ["-mllvm", "-arm-prefer-c0", "-mllvm", "-arm-prefer-c1"]
        flags = ["-O2", "-isystem", "/old", *custom, "-no-integrated-as", "-I.", "-DUSB"]
        self.assertEqual(bench.clean(dict(flags=flags), custom, "/new"),
                         ["-O2", "-isystem", "/new", "-no-integrated-as", "-I.", "-DUSB"])
        self.assertEqual(flags[2], "/old")
        for bad, profile in [(flags, custom[:-2]), (flags[:7], custom),
                             (flags+["-isystem", "/lib"], custom), (flags+["-mllvm"], custom+["-mllvm"]),
                             (flags[3:]+["-isystem"], custom)]:
            with self.assertRaises(ConfigError):
                bench.clean(dict(flags=bad), profile, "/new")

    def test_sandbox_bindings(self):
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp).resolve()
            folder = scratch/"regular"/"0"
            config = dict(scratch=str(scratch), readonly=["/usr/lib", "/usr/bin", "/base"], sandbox="/bwrap")
            args = bench.sandbox(config, folder)
            self.assertEqual(args[0], "/bwrap")
            for flag in ("--unshare-all", "--die-with-parent", "--clearenv"):
                self.assertIn(flag, args)
            self.assertNotIn("--share-net", args)
            self.assertEqual(args.count("--bind"), 1)
            i = args.index("--bind")
            self.assertEqual(args[i+1:i+3], [str(folder)]*2)
            self.assertEqual([args[i+1] for i, flag in enumerate(args) if flag == "--ro-bind"],
                             config["readonly"])
            for bad in (scratch.parent, scratch/".."/"other"):
                with self.assertRaises(ConfigError):
                    bench.sandbox(config, bad)

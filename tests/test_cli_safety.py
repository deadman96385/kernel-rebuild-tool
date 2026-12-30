"""Regression tests for CLI dispatch, config validation, compiler gating, and repair safety."""
from collections import Counter
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import kr                                                      # noqa: E402
from krlib import repair, toolbox, toolchain as tc            # noqa: E402
from krlib.config import ConfigError, Device                  # noqa: E402
from krlib.recipes import Recipe                              # noqa: E402


class ToolboxDispatch(unittest.TestCase):
    def test_no_device_tools_are_standalone(self):
        tools = toolbox.index()
        for name in ("independent_build", "image_diff", "donor_base", "overlay_source"):
            self.assertIn(name, tools)
            self.assertEqual(tools[name][1], "none", f"{name} should not inject device.toml")
            self.assertTrue(toolbox.standalone(name, ["arg1", "arg2"]))

    def test_former_aliases_resolve_for_standalone(self):
        self.assertFalse(toolbox.standalone("arm64_report", []))
        self.assertTrue(toolbox.standalone("arm64_report", ["--help"]))


class ConfigValidation(unittest.TestCase):
    def test_missing_required_keys_raise_config_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "device.toml"
            cfg.write_text('name = "test"\nwork = "work"\n', encoding="utf-8")
            with self.assertRaisesRegex(ConfigError, "missing required key"):
                Device(cfg)

    def test_spaces_in_base_or_out_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "device.toml"
            cfg.write_text(
                'name = "test"\nwork = "work"\n[stock]\nmodules = "stock"\n'
                '[base]\nsrc = "my base"\nout = "out"\narch = "arm64"\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ConfigError, "spaces"):
                Device(cfg)


class CompilerGateTools(unittest.TestCase):
    def test_tool_source_versions_and_patch_series_build_are_gated(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dev = SimpleNamespace(raw={}, out=root / "out", work=root / "work", reports=root / "reports",
                                  stock=root / "stock", stock_kernel=root / "Image", arch="arm64")
            with mock.patch.object(tc.stock, "kernel_facts", return_value=(dict(banner="4.14 (clang version 8.0.12)"), b"")), \
                 mock.patch.object(tc, "stock_modules", return_value=(Counter({tc.parse("Snapdragon LLVM ARM Compiler 8.0.12"): 1}), [])), \
                 mock.patch.object(tc, "built", return_value=tc.parse("clang version 8.0.0")):
                with self.assertRaises(ConfigError):
                    kr.gate(dev, SimpleNamespace(command="tool", name="source_versions", args=["--open"]))
                with self.assertRaises(ConfigError):
                    kr.gate(dev, SimpleNamespace(command="tool", name="patch_series", args=["build", "t1"]))
                # Read-only / check / help remain open
                kr.gate(dev, SimpleNamespace(command="tool", name="patch_series", args=["check"]))
                kr.gate(dev, SimpleNamespace(command="tool", name="source_versions", args=["--help"]))
                kr.gate(dev, SimpleNamespace(command="tool", name="kernel_report", args=[]))


class RepairSafety(unittest.TestCase):
    def test_missing_header_in_build_log_does_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dev = SimpleNamespace(base=root / "base")
            donor = SimpleNamespace(path=root / "donor")
            (root / "base").mkdir()
            (root / "donor").mkdir()
            r = repair.Repairer(dev, donor)
            recipe = Recipe(stem="foo", donor="d", directory="drivers/x", sources=["foo.c"], method="make")
            log = "/nonexistent/virtual/header.h:42:5: error: something failed\n"
            self.assertEqual(r.from_log(recipe, log), [])


if __name__ == "__main__":
    unittest.main()

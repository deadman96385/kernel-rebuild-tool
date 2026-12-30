"""Tests for `kr init`, `--json` workflow output, and the `legacy` command group."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import kr                                                      # noqa: E402
from krlib import init_device                                 # noqa: E402
from krlib.config import ConfigError, Device                  # noqa: E402


class InitCommand(unittest.TestCase):
    def test_init_scaffolds_valid_device_toml_from_kernel_dump(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dump = root / "dump"
            dump.mkdir()
            (dump / "Image").write_bytes(
                b"\x00" * 32
                + b"Linux version 6.12.38-android16-5-g1234567890ab (build@host) (Android clang version 19.0.0) #1 SMP\0"
            )
            dest = root / "project" / "device.toml"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                kr.main(["-d", str(dest), "init", str(dump), "--name", "TestPhone", "--json"])
            out = json.loads(buf.getvalue())
            self.assertEqual(out["name"], "TestPhone")
            self.assertEqual(out["source_commit"], "1234567890ab")
            self.assertEqual(out["kernel_version"], "6.12")
            self.assertTrue(dest.is_file())
            dev = Device(dest)
            self.assertEqual(dev.name, "TestPhone")
            self.assertEqual(dev.arch, "arm64")
            with self.assertRaises(ConfigError):
                init_device.scaffold(dest, dump)

    def test_next_json_emits_structured_steps(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dump = root / "dump"
            dump.mkdir()
            dest = root / "device.toml"
            init_device.scaffold(dest, dump, name="Demo")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                kr.main(["-d", str(dest), "next", "--json"])
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["device"], "Demo")
            self.assertTrue(payload["steps"])
            self.assertIn("facts", payload["steps"][0]["title"])

    def test_legacy_list_prints_legacy_commands(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            kr.main(["legacy"])
        text = buf.getvalue()
        self.assertIn("recover-adc", text)
        self.assertIn("calibrate-arm", text)


if __name__ == "__main__":
    unittest.main()

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from krlib.overlay_source import convert, recover


@unittest.skipUnless(shutil.which("dtc"), "dtc required")
class OverlaySourceTests(unittest.TestCase):
    source = b'''/dts-v1/; /plugin/;
    / { model = "test"; };
    &soc {
        child: sensor { vdd = <&supply>; };
        peer { input = <3 &child>; };
    };
    &gpio { pins = <&child>; };
    '''

    def setUp(self):
        self.raw = subprocess.check_output(
            ["dtc", "-qqq", "-@", "-H", "both", "-I", "dts", "-O", "dtb"], input=self.source)

    def test_named_references_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.dtbo"
            path.write_bytes(self.raw)
            source = convert(path)
        for expected in ("&soc {", "child: sensor {", "<&supply>", " &child>", "&gpio {"):
            self.assertIn(expected, source)
        for reserved in ("fragment@", "phandle", "__fixups__", "__symbols__"):
            self.assertNotIn(reserved, source)

    def test_bad_offsets(self):
        text = subprocess.check_output(
            ["dtc", "-qqq", "-I", "dtb", "-O", "dts"], input=self.raw).decode()
        self.assertIn(":vdd:0", text)
        for off in ("-4", "1", "4"):
            with self.assertRaisesRegex(ValueError, "invalid fixup offset"):
                recover(text.replace(":vdd:0", ":vdd:" + off))

    def test_missing_symbols(self):
        with self.assertRaisesRegex(ValueError, "complete exported symbols"):
            recover("/dts-v1/;\n/ {\n};\n")

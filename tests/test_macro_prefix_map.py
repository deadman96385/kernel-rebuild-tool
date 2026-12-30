"""Support Clang releases predating -fmacro-prefix-map."""
from pathlib import Path
from types import SimpleNamespace
from tempfile import TemporaryDirectory
import unittest
from krlib.build import generate, mapped_source
from krlib.config import ConfigError
from krlib.recipes import Recipe


class MacroPrefixMap(unittest.TestCase):
    def flags(self, **settings):
        with TemporaryDirectory() as tmp:
            d = Path(tmp)
            base = d/"donor"/"driver"
            base.mkdir(parents=True)
            (base/"test.c").write_text("const char *path = __FILE__;")
            donor = SimpleNamespace(path=base.parent, name="vendor", prefix="/native/vendor")
            dev = SimpleNamespace(root=d, work=d, base=d/"kernel", build=settings,
                                  rules_for=lambda name: ([], []), expand_flag=lambda f: f)
            generate(dev, Recipe("test", "vendor", "driver", ["test.c"], "kbuild"),
                     donor, "", d/"trial")
            self.assertEqual((base/"test.c").read_bytes(), b"const char *path = __FILE__;")
            body = (d/"trial/test.c").read_bytes()
            if settings.get("source_line_paths"):
                self.assertEqual(body, b'#ifndef __GENKSYMS__\n#line 0 "/native/vendor/driver/test.c"\n#endif\nconst char *path = __FILE__;')
            else:
                self.assertEqual(body, (base/"test.c").read_bytes())
            return (d/"trial/Kbuild").read_text()

    def test_default_keeps_paths(self):
        self.assertIn("-fmacro-prefix-map=$(src)=/native/vendor/driver", self.flags())

    def test_old_compiler(self):
        self.assertNotIn("-fmacro-prefix-map=", self.flags(macro_prefix_map=False))

    def test_clang9_line_path_in_trial_only(self):
        self.flags(macro_prefix_map=False, source_line_paths=True)

    def test_conflicting_methods(self):
        with self.assertRaises(ConfigError):
            self.flags(source_line_paths=True)

    def test_unsafe_path(self):
        for source in ("relative.c", '/path/"test.c', "/test\n.c"):
            with self.assertRaises(ConfigError):
                mapped_source(b"", source)

    def test_line_one_and_genksyms_identity(self):
        import shutil
        import subprocess
        cc = shutil.which("clang") or shutil.which("cc")
        if not cc:
            self.skipTest("need a C preprocessor")
        data = mapped_source(b"__FILE__ __LINE__\n", "/native/dir/driver.c")
        for option, expected in (([], b'"/native/dir/driver.c" 1'), (["-D__GENKSYMS__"], b'"<stdin>" 4')):
            result = subprocess.check_output([cc, *option, "-E", "-P", "-x", "c", "-"], input=data)
            self.assertEqual(expected, result.strip())

"""Independent isolated-compiler controls must keep the full original module recipe."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
import unittest

from krlib import corpus_modules as cm
from krlib.config import ConfigError


class IsolatedVariantTests(unittest.TestCase):
    def test_select_complete_pinned_c_files(self):
        old, new = b"int old;\n", b"int updated;\n"
        pin = sha256(new).hexdigest()
        selection = dict(name="earlier", files={"d.c": pin})
        trial = dict(self.wrap, unit_donor=selection)
        self.assertEqual(cm.probe_parent(trial), "compiler")
        for bad in ("../d.c", "header.h", "Kbuild"):
            with self.assertRaises(ConfigError):
                cm.probe_parent(dict(self.wrap, unit_donor=dict(name="earlier", files={bad: pin})))
        donor = SimpleNamespace(name="earlier", check=Mock(), url="upstream", rev="a"*40, path=Path("repo"))
        dev = SimpleNamespace(donor=lambda name: donor)
        prefix = b'#line 1 "/root/d.c"\n'
        files = {"d.c": prefix+old, "i.h": b"unchanged"}
        info = deepcopy(self.control)
        info["files"]["d.c"] = sha256(files["d.c"]).hexdigest()
        info["diagnostics"] = {"d.c": dict(filename="/root/d.c", original_sha256=sha256(old).hexdigest())}
        with patch.object(cm, "git", return_value="100644 blob "+"1"*40+"\td.c"), \
             patch.object(cm.subprocess, "check_output", return_value=new):
            with self.assertRaises(ConfigError):
                cm.select_donor_units(dev, files, info, dict(selection, files={"d.c": "0"*64}))
            cm.select_donor_units(dev, files, info, selection)
            self.assertEqual(files, {"d.c": prefix+new, "i.h": b"unchanged"})
            self.assertEqual(info["diagnostics"]["d.c"]["original_sha256"], pin)
            self.assertEqual(info["files"]["d.c"], sha256(prefix+new).hexdigest())
            with self.assertRaises(ConfigError):
                cm.select_donor_units(dev, files, info, selection)

    def setUp(self):
        self.base = {"donor": "a", "stage": "sdk"}
        self.control = dict(compiler_from="original", recipe=self.base, compiler="launcher",
                            compiler_sha256="cc", wrapper_sha256="wrap", args=["ARCH=arm"],
                            flags=[], repeated_builds=2, revision="old", url="upstream", donor="a",
                            external_compiler={"launcher_sha256": "cc"}, compiler_units=["d.c", "e.c"],
                            sources={"drivers": ["d.c", "e.c"]}, providers=[], manifest_sha256="m",
                            files={"d.c": "one", "e.c": "two", "i.h": "header", "Kbuild": "kb"})
        self.wrap = dict(isolated_from="compiler", units="all", kernel_overflow=True)
        self.donor = dict(isolated_from="compiler", units="all", donor="b", changed_units=["d.c"])

    def variant(self, trial, **updates):
        self.assertEqual(cm.probe_parent(trial), "compiler")
        info = deepcopy(self.control)
        if "donor" in trial:
            info.update(revision="new", donor="b")
            info["files"]["d.c"] = "changed"
        info.update(updates)
        cm.isolated_variant(info, self.control, trial, self.base, "original")
        return info

    def test_separate_controls_and_combined_run(self):
        self.assertEqual(self.variant(self.wrap)["flags"], ["-fno-strict-overflow"])
        self.assertEqual(self.variant(self.donor)["flags"], [])
        combined = dict(self.donor, kernel_overflow=True)
        result = self.variant(combined)
        self.assertEqual(result["flags"], ["-fno-strict-overflow"])
        self.assertEqual(result["isolated_variant"], combined)
        self.assertEqual(result["isolated_from"], "compiler")
        self.assertEqual(self.control["files"]["d.c"], "one")
        self.assertEqual(self.control["flags"], [])

    def test_reject_ambiguous_or_unscoped_recipes(self):
        for trial in (dict(isolated_from="compiler", units="all"), dict(self.wrap, units=["d.c"]),
                      dict(self.wrap, kernel_overflow=1), dict(self.wrap, flags=["-O3"]),
                      dict(self.wrap, donor="b"), dict(self.wrap, changed_units=["d.c"]),
                      dict(self.donor, changed_units=["d.c", "d.c"]), dict(self.donor, changed_units=[]),
                      dict(self.donor, changed_units=[1]), dict(self.donor, donor="../other"),
                      dict(self.wrap, line_regions_from="compiler")):
            with self.subTest(trial=trial):
                self.assertRaises(ConfigError, cm.probe_parent, trial)

    def test_source_changes_must_be_complete_and_scoped(self):
        for key in ("Kbuild", "i.h", "e.c"):
            files = dict(self.control["files"], **{"d.c": "changed", key: "extra"})
            self.assertRaises(ConfigError, self.variant, self.donor, files=files)
        self.assertRaises(ConfigError, self.variant, self.donor, files=self.control["files"])
        self.assertRaises(ConfigError, self.variant, self.donor, revision="old")
        self.assertRaises(ConfigError, self.variant, self.wrap, revision="new")
        self.assertRaises(ConfigError, self.variant, self.wrap, files={"d.c": "one"})
        trial = dict(self.donor, changed_units=["i.h"])
        files = dict(self.control["files"], **{"i.h": "other"})
        self.assertRaises(ConfigError, self.variant, trial, files=files)

    def test_pin_sdk_and_build(self):
        for key in ("compiler", "compiler_sha256", "wrapper_sha256", "manifest_sha256",
                    "external_compiler", "compiler_units", "providers", "sources", "args",
                    "url", "flags", "donor"):
            with self.subTest(key=key):
                self.assertRaises(ConfigError, self.variant, self.wrap, **{key: "changed"})
        self.control["repeated_builds"] = 1
        self.assertRaises(ConfigError, self.variant, self.wrap)

    def test_chain_requires_an_independent_all_unit_sdk(self):
        recipes = {"original": {"donor": "a", "stage": "original"},
                   "compiler": dict(compiler_from="original", units="all", stage="sdk")}
        self.assertEqual(cm.line_control(recipes, "compiler", {"sdk": {}}), self.base)
        self.assertRaises(ConfigError, cm.line_control, recipes, "compiler", {})
        recipes["compiler"]["units"] = ["d.c"]
        self.assertRaises(ConfigError, cm.line_control, recipes, "compiler", {"sdk": {}})


class DiagnosticHeaderTests(unittest.TestCase):
    def setUp(self):
        from hashlib import sha256
        from pathlib import Path
        import subprocess
        import tempfile

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tree = Path(tmp.name)
        self.name = "include/linux/sample.h"
        self.header = self.tree/self.name
        self.header.parent.mkdir(parents=True)
        self.raw = b"#ifndef SAMPLE_H\n#define SAMPLE_H\n#endif\n"
        self.header.write_bytes(self.raw)
        for args in (["init", "-q"], ["add", self.name],
                     ["-c", "user.name=fixture", "-c", "user.email=fixture@example.com",
                      "-c", "commit.gpgSign=false", "commit", "-qm", "fixture"]):
            subprocess.run(["git", "-C", self.tree, "-c", "core.autocrlf=false", *args], check=True)
        self.digest = sha256(self.raw).hexdigest()
        self.pins = {self.name: self.digest}
        self.original = b"obj-m += driver.o\n"
        self.files = {"Kbuild": self.original}
        self.info = {"files": {"Kbuild": sha256(self.original).hexdigest()}}
        self.path = "/stock/kernel/"+self.name
        self.paths = {"mod1": {self.path}, "mod2": {self.path}}

    def apply(self):
        cm.map_headers(self.tree, self.files, self.info, self.pins, self.paths)

    def test_mapped_copy_binds_header_and_kbuild(self):
        from hashlib import sha256
        trial = dict(isolated_from="compiler", units="all", diagnostic_headers=self.pins)
        self.assertEqual(cm.probe_parent(trial), "compiler")
        self.apply()
        self.assertEqual(self.header.read_bytes(), self.raw)
        self.assertEqual(self.files["diagnostic-headers/"+self.name],
                         f'#line 1 "{self.path}"\n'.encode()+self.raw)
        self.assertEqual(self.files["Kbuild"],
                         b"NOSTDINC_FLAGS += -I$(src)/diagnostic-headers/include\n"+self.original)
        self.assertEqual(self.info["files"], {p: sha256(data).hexdigest() for p, data in self.files.items()})
        self.assertEqual(self.info["diagnostic_headers"][self.name]["modules"], ["mod1", "mod2"])
        self.assertRaises(ConfigError, self.apply)

    def test_ambiguous_or_single_stock_filename(self):
        self.paths["mod2"].add("/other/"+self.name)
        self.assertRaises(ConfigError, self.apply)
        del self.paths["mod2"]
        self.assertRaises(ConfigError, self.apply)
        self.assertEqual(self.files, {"Kbuild": self.original})

    def test_module_and_kernel_header_witness(self):
        one = {"mod1": {self.path}}
        data = b"other\0"+self.path.encode()+b"\0"
        self.paths = cm.kernel_header_witness(one, self.pins, data)
        self.apply()
        self.assertEqual(self.info["diagnostic_headers"][self.name]["modules"], ["@kernel", "mod1"])
        self.assertNotIn("@kernel", one)
        for paths, blob in ((one, b""), ({}, data), (one, data+b"/other/"+self.name.encode()),
                            ({"mod1": {"/else/"+self.name}}, data), (self.paths, data)):
            with self.assertRaises(ConfigError):
                cm.kernel_header_witness(paths, self.pins, blob)
        trial = dict(isolated_from="sdk", units="all", kernel_overflow=True, kernel_header_witness=True)
        self.assertRaises(ConfigError, cm.probe_parent, trial)
        self.assertEqual(cm.probe_parent(dict(trial, diagnostic_headers=self.pins)), "sdk")

    def test_opt_in_literal_gate(self):
        trial = dict(isolated_from="sdk", units="all", private_constants=True)
        self.assertEqual(cm.probe_parent(trial), "sdk")
        self.assertEqual(cm.probe_parent(dict(trial, paired_numbering=True)), "sdk")
        self.assertRaises(ConfigError, cm.probe_parent, dict(isolated_from="sdk", units="all",
                                                            kernel_overflow=True, paired_numbering=True))
        for value in (False, 1, "true", []):
            self.assertRaises(ConfigError, cm.probe_parent, dict(trial, private_constants=value))
            self.assertRaises(ConfigError, cm.probe_parent, dict(trial, paired_numbering=value))

    def test_changed_source_and_digest(self):
        self.header.write_bytes(b"/*changed*/\n"+self.raw)
        self.assertRaises(ConfigError, self.apply)
        self.header.write_bytes(self.raw)
        self.pins[self.name] = "0"*64
        self.assertRaises(ConfigError, self.apply)

    def test_wrong_path_or_unsupported_header(self):
        for filename in ("/stock/kernel/include/linux/other.h", "/stock/../kernel/"+self.name,
                         '/stock/bad"/'+self.name, "kernel/"+self.name, "/stock/kernel/"+self.name+".h"):
            with self.subTest(filename=filename):
                self.paths = {"mod1": {filename}, "mod2": {filename}}
                self.assertRaises(ConfigError, self.apply)
        for name in ("../include/a.h", "include//a.h", "include/a.c", "include/../a.h",
                     "drivers/a.h", "/include/a.h", "include/./a.h"):
            self.assertRaises(ConfigError, cm.header_paths, {name: self.digest})


class DisabledConfigTests(unittest.TestCase):
    config = "config/device.h"
    data = b"/* module configuration */\n#define CONFIG_FOO 1\n#define CONFIG_BAR 1\n"

    def inputs(self, data):
        from hashlib import sha256
        return {self.config: data}, {"files": {self.config: sha256(data).hexdigest()},
                                     "recipe": {"header": self.config}}

    def test_omit_only_selected_line(self):
        from hashlib import sha256
        files, info = self.inputs(self.data)
        original = info["files"][self.config]
        trial = dict(isolated_from="compiler", units="all", disabled_config=["CONFIG_FOO"])
        self.assertEqual(cm.probe_parent(trial), "compiler")
        cm.disable_config(files, info, trial["disabled_config"], b"#define CONFIG_OTHER 1\n")
        self.assertEqual(files[self.config], b"/* module configuration */\n\n#define CONFIG_BAR 1\n")
        self.assertEqual(info["files"][self.config], sha256(files[self.config]).hexdigest())
        self.assertEqual(info["disabled_config"]["original_sha256"], original)
        self.assertEqual(info["disabled_config"]["lines"], {"CONFIG_FOO": 2})

    def test_reject_unknown_or_nonboolean_definitions(self):
        for raw in (self.data+self.data, b"#define CONFIG_OTHER 1\n", b"#define CONFIG_FOO 0\n",
                    b"#define CONFIG_FOO_MODULE 1\n", b"/*\n#define CONFIG_FOO 1\n*/\n",
                    self.data+b"#undef CONFIG_FOO\n", b"#if 0\n"+self.data+b"#endif\n"):
            files, info = self.inputs(raw)
            self.assertRaises(ConfigError, cm.disable_config, files, info, ["CONFIG_FOO"], b"")
            self.assertEqual(files[self.config], raw)

    def test_kernel_config_conflict_and_tampered_header(self):
        files, info = self.inputs(self.data)
        for kernel in (b"#define CONFIG_FOO 1\n", b"#define CONFIG_FOO_MODULE 1\n"):
            self.assertRaises(ConfigError, cm.disable_config, files, info, ["CONFIG_FOO"], kernel)
        files[self.config] += b"\n"
        self.assertRaises(ConfigError, cm.disable_config, files, info, ["CONFIG_FOO"], b"")

    def test_strict_opt_in(self):
        for names in ([], "CONFIG_FOO", [1], ["CONFIG_FOO", "CONFIG_FOO"],
                      ["CONFIG_FOO_MODULE"], ["NOT_LOCAL"], ["CONFIG_FOO=1"]):
            trial = dict(isolated_from="compiler", units="all", disabled_config=names)
            self.assertRaises(ConfigError, cm.probe_parent, trial)

"""ARM lock-class keys must be owned by one private function through both address halves."""
from pathlib import Path
import subprocess
import tempfile
import unittest

from krlib import corpus_modules, corpus_profile, module_lock_keys
from krlib.config import ConfigError


class LockKeyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.owners = {(".text", "dispatch"): ["a.c", "b.c"]}
        self.owners.update({(".text", side+"_"+unit): [unit+".c"]
                            for unit in "ab" for side in ("before", "after")})

    def module(self, *, init="__mutex_init", key="__key", width="char", extra=""):
        for unit in "ab":
            meta = ('__attribute__((section(".modinfo"), used)) static const char meta[] = "name=sample";'
                    if unit == "a" else "")
            source = f"""
            {meta}
            extern int {init}(int *, const char *, {width} *);
            __attribute__((used,noinline)) int before_{unit}(void) {{return 3;}}
            __attribute__((used,noinline)) static int dispatch(int *x)
            {{
                static {width} {key};
                {extra}
                return {init}(x, "x", &{key}) + 1;
            }}
            __attribute__((used,noinline)) int after_{unit}(void) {{return 4;}}
            """
            (self.root/(unit+".c")).write_text(source)
            subprocess.run(["clang", "--target=arm-linux-gnueabihf", "-marm", "-O2", "-fno-pic",
                            "-ffreestanding", "-c", unit+".c", "-o", unit+".o"], cwd=self.root, check=True)
        subprocess.run(["arm-linux-gnueabihf-ld", "-r", "a.o", "b.o", "-o", "result.ko"],
                       cwd=self.root, check=True)
        return self.root/"result.ko"

    def check(self, path, **options):
        rows = list(corpus_profile.module_locations(path, "sample.ko"))
        report = corpus_modules.compare_rows(rows, path, path, "sample", self.owners, "probe",
                                            corpus_profile.credit, **options)
        return report, [r for r in report["functions"] if r["symbol"] == "dispatch"]

    def test_opt_in_and_unchanged_control(self):
        path = self.module()
        before, old = self.check(path)
        self.assertEqual([r["status"] for r in old], ["unresolved", "unresolved"])
        report, checked = self.check(path, private_lock_keys=True)
        self.assertEqual([r["status"] for r in checked], ["agree", "agree"])
        for fn in checked:
            label, = fn["tables"]
            proof = report["private_symbols"][label]
            self.assertEqual(proof["owner"], fn["private"])
            self.assertEqual(proof["initializer"], "__mutex_init")
            self.assertLess(proof["movw"], proof["movt"])
            self.assertLess(proof["movt"], proof["call"])
            self.assertEqual(report["tables"][label]["normalized"], "zero-filled")
        self.assertEqual(before, self.check(path)[0])

    def test_wrong_key_width_name_or_callee(self):
        for opts in (dict(width="short"), dict(key="another"), dict(init="other_init")):
            with self.subTest(opts=opts):
                _, checked = self.check(self.module(**opts), private_lock_keys=True)
                self.assertEqual([r["status"] for r in checked], ["unresolved", "unresolved"])

    def test_extra_use_rejected(self):
        path = self.module()
        references = module_lock_keys.bss_references(path)
        from unittest.mock import patch
        for sites in references.values():
            sites.append((".init.text", 4, 43))
        with patch.object(module_lock_keys, "bss_references", return_value=references):
            _, checked = self.check(path, private_lock_keys=True)
        self.assertEqual([r["status"] for r in checked], ["unresolved", "unresolved"])

    def test_overwriting_argument_or_control_flow_rejected(self):
        for word in (0xe3a02000, 0xe1a02004, 0xe28f2000, 0xeb000000, 0xe1a0f000, 0xe5a27000):
            self.assertFalse(module_lock_keys.preserves_key(word))

    def test_requires_precise_recipe(self):
        trial = dict(isolated_from="sdk", units="all", private_lock_keys=True)
        self.assertEqual(corpus_modules.probe_parent(trial), "sdk")
        for value in (1, "enabled", False, []):
            self.assertRaises(ConfigError, corpus_modules.probe_parent, dict(trial, private_lock_keys=value))

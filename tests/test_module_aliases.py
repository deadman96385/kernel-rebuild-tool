"""Compile self-contained ARM controls for module table and entry aliases."""

import tempfile
from pathlib import Path
import subprocess
import unittest
import shutil

from krlib import module_bodies as mb
from krlib import module_aliases as mp


META = 'static const char name[] __attribute__((used,section(".modinfo"))) = "name=sample";\n'
ENTRY = """
int __attribute__((section(".init.text"))) startup(void) { return 1; }
int __attribute__((section(".exit.text"))) shutdown(void) { return 2; }
extern int init_module(void) __attribute__((alias("startup")));
extern int cleanup_module(void) __attribute__((alias("shutdown")));
struct desc { int (*start)(void); int (*stop)(void); };
struct desc __this_module __attribute__((section(".gnu.linkonce.this_module"))) =
    { init_module, cleanup_module };
"""
TABLE = """
static int devices[] __attribute__((used)) = { 12, 9, 0 };
extern int __mod_i2c__devices_device_table[3] __attribute__((alias("devices")));
int *table_addr(void) { return devices; }
"""
CALLBACK = """
int first(void) { return 1; }
int other(void) { return 2; }
struct nested { int (*func)(void); int datum; };
struct edge { struct nested *state; };
const struct edge owned = { &(struct nested){first, 3} };
const struct edge zero = { &(struct nested){0, 0} };
const struct edge *get_owned(void) { return &owned; }
const struct edge *get_zero(void) { return &zero; }
"""


@unittest.skipUnless(
    all(shutil.which(cmd) for cmd in ("clang", "ld.lld", "arm-linux-gnueabihf-objcopy")), "requires ARM tools"
)
class TestAlias(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.n = 0

    def build(self, text, strip=False):
        self.n += 1
        src = self.root / f"{self.n}.c"
        out = src.with_suffix(".ko")
        cc = ["clang", "--target=arm-linux-gnueabihf", "-O2", "-marm", "-fno-pic", "-ffreestanding", "-c"]
        if "struct desc" in text:
            before, descriptor = text.split("struct desc {", 1)
            src.write_text(META + before)
            other = src.with_suffix(".mod.c")
            other.write_text(
                "extern int init_module(void),cleanup_module(void),startup(void),shutdown(void);\n"
                + "struct desc {"
                + descriptor
            )
            objects = []
            for path in [src, other]:
                obj = path.with_suffix(".o")
                subprocess.run(cc + [path, "-o", obj], check=True)
                objects.append(obj)
            subprocess.run(["ld.lld", "-r", *objects, "-o", out], check=True)
        else:
            if text.startswith("\nint first(void)") and not strip:
                text = "int extra_state=3;\n" + text
            src.write_text(META + text)
            subprocess.run(cc + [src, "-o", out], check=True)
        if strip:
            subprocess.run(["arm-linux-gnueabihf-objcopy", "--strip-debug", out], check=True)
        return out

    def registrations(self, text=ENTRY, bad_owner=False):
        old, new = self.build(ENTRY, True), self.build(text)
        a, b = mb.Index(old, "sample"), mb.Index(new, "sample")
        owners = {k: ["input.c"] for k in b.bodies}
        if bad_owner:
            owners[".init.text", "startup"] = ["other.c"]
        regs = mp.prepare_registration(a, b, old, new, owners)
        return a, b, regs

    def test_registration(self):
        a, b, regs = self.registrations()
        self.assertEqual(len(regs), 2)
        for key, meta in regs.items():
            self.assertEqual(mb.verify(a, b, key)["status"], "agree")
            self.assertNotEqual(mb.verify(a, b, (key[0], meta["alias"]))["status"], "agree")

    def test_descriptor_controls(self):
        for text in (
            ENTRY.replace("{ init_module, cleanup_module }", "{ cleanup_module, init_module }"),
            ENTRY.replace("{ init_module, cleanup_module }", "{ startup, shutdown }"),
            'extern int third(void) __attribute__((alias("startup")));' + ENTRY,
        ):
            a, b, regs = self.registrations(text)
            self.assertNotIn((".init.text", "init_module"), regs)
        self.assertNotIn((".init.text", "init_module"), self.registrations(bad_owner=True)[2])
        a, b, _ = self.registrations(ENTRY.replace("return 1;", "return 9;"))
        self.assertEqual(mb.verify(a, b, (".init.text", "init_module"))["status"], "code-diff")

    def test_device_table_controls(self):
        old = self.build(TABLE, True)
        for text in (
            TABLE,
            TABLE.replace("12,", "17,"),
            TABLE.replace("devices_device", "unrelated_device"),
            TABLE + 'extern int third[3] __attribute__((alias("devices")));',
        ):
            a = mb.Index(old, "sample")
            new = self.build(text)
            b = mb.Index(new, "sample")
            aliases, _ = mp.prepare_tables(a, b, old, new, {})
            self.assertEqual(bool(aliases), text == TABLE)
            self.assertEqual(mb.verify(a, b, (".text", "table_addr"))["status"] == "agree", text == TABLE)

    def bounded_build(self, *, change=False, other=False, alias=False, strip=False):
        objects = []
        for i, part in enumerate(("start", "middle", "stop")):
            self.n += 1
            folder = self.root / str(self.n)
            folder.mkdir()
            src = folder / f"{part}.c"
            text = META if i == 0 else ""
            # Distinguish physical order from the mixed-section symbol sequence.
            if i == 1:
                marker = "trial_marker" if not strip else "stock_marker"
                text += f"static int {marker}=1; int *get_marker(void) {{return &{marker};}}\n"
            word = i + 8 + int(i == 1 and change)
            dest = part + "_devices"
            text += f"""static const int {dest}[] __attribute__((used)) = {{{word},1,0}};
extern const int __mod_of__{dest}_device_table[3] __attribute__((alias("{dest}")));
"""
            if i < 2:
                text += f"""static const int cfg[3] __attribute__((used)) = {{{i+int(i==1 and other)},1,2}};
const int *reader_{part}(void) {{return cfg;}}
"""
            if i == 1 and alias:
                text += 'extern const int third[3] __attribute__((alias("middle_devices")));'
            src.write_text(text)
            obj = src.with_suffix(".o")
            subprocess.run(
                [
                    "clang",
                    "--target=arm-linux-gnueabihf",
                    "-O2",
                    "-marm",
                    "-fno-pic",
                    "-ffreestanding",
                    "-c",
                    src,
                    "-o",
                    obj,
                ],
                check=True,
            )
            objects.append(obj)
        out = folder / "sample.ko"
        subprocess.run(["ld.lld", "-r", *objects, "-o", out], check=True)
        if strip:
            subprocess.run(["arm-linux-gnueabihf-objcopy", "--strip-debug", out], check=True)
        return out

    def test_typed_bounds(self):
        old = self.bounded_build(strip=True)
        for option in ({}, {"alias": True}, {"change": True}, {"other": True}):
            a = mb.Index(old, "sample")
            new = self.bounded_build(**option)
            b = mb.Index(new, "sample")
            self.assertNotIn("cfg@middle.c", mp.ml.bind(a, b))
            aliases, extra = mp.prepare_tables(a, b, old, new, {})
            self.assertEqual("cfg@middle.c" in extra, not (option.get("alias") or option.get("change")))
            self.assertEqual(mb.verify(a, b, (".text", "reader_middle"))["status"] == "agree", not option)

    def test_nested_callback(self):
        old = self.build(CALLBACK, True)
        for text in (
            CALLBACK,
            CALLBACK.replace("{first,", "{other,"),
            CALLBACK.replace("first, 3", "first, 4"),
        ):
            a, b = mb.Index(old, "sample"), mb.Index(self.build(text), "sample")
            for index in (a, b):
                extra = mp.extra_literals(index)
                self.assertEqual(len(extra), 2)
                index.children.update(extra)
            tables = mb.Tables(a, b)
            target = (".rodata", 0, 0)
            self.assertEqual(bool(tables.prove(target, target)), text == CALLBACK)
            self.assertEqual(
                mb.verify(a, b, (".text", "get_owned"), tables)["status"] == "agree", text == CALLBACK
            )
            self.assertEqual(mb.verify(a, b, (".text", "get_zero"), tables)["status"], "agree")


if __name__ == "__main__":
    unittest.main()

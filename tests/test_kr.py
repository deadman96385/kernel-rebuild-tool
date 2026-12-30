#!/usr/bin/env python3
"""Offline tests. Needs pyelftools, clang and gcc-aarch64-linux-gnu."""
import ast
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib.build import edit_patch, generate, load_recipe, recipe_text  # noqa: E402
from krlib.config import Device, tomllib                        # noqa: E402
from krlib.elfmod import Module, compare                               # noqa: E402
from krlib.recipes import Recipe, Starlark, safe                       # noqa: E402
from krlib.repair import ERRORS, IN_HEADER, guards              # noqa: E402

HEAD = '''
#define INFO(n, s) static const char info##n[] __attribute__((section(".modinfo"), used)) = s
INFO(1, "name=demo"); INFO(2, "vermagic=%s");
extern int printk(const char *, ...); extern int readl(int);
'''
BASE = '''
struct s { int a, b, c; };
int first(struct s *p) { return p->b + 3; }
int second(int x) { printk("alpha"); printk("beta"); return x * 7; }
int third(void) { return readl(16); }
'''


class Compare(unittest.TestCase):
    cc = ("aarch64-linux-gnu-gcc",)

    def setUp(self):
        if not shutil.which(self.cc[0]):
            self.skipTest(self.cc[0]+" missing")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def obj(self, name, body, magic="stock"):
        src, out = Path(self.tmp.name)/f"{name}.c", Path(self.tmp.name)/f"{name}.ko"
        src.write_text(HEAD % magic + body)
        subprocess.run([*self.cc, "-O2", "-fno-pic", "-ffreestanding", "-fno-asynchronous-unwind-tables",
                        "-c", "-o", out, src], check=True)
        return out

    def check(self, changed, status, hint=None, base=BASE):
        row = compare(self.obj("a", base), self.obj("b", changed, "local"))
        self.assertEqual(row["status"], status, row["detail"])
        if hint:
            self.assertEqual(row["hint"], hint, row["detail"])
        return row

    def test_vermagic_and_string_order_do_not_count(self):
        self.check(BASE, "match")
        # Same code, but the string table is laid out differently.
        pre = 'int zero(void) { printk("%s"); return 0; }'
        self.check(pre % "beta"+BASE, "match", base=pre % "beta"+BASE)

    def test_changed_string_is_found(self):
        self.check(BASE.replace('"beta"', '"best"'), "code-diff")

    def test_changed_code(self):
        row = self.check(BASE.replace("x * 7", "x * 7 + readl(x)"), "code-diff", "SMALL-CODE")
        self.assertEqual([f["function"] for f in row["function_rows"] if f["reason"] == "bytes"], ["second"])

    def test_new_import(self):
        row = self.check(BASE.replace("readl(16)", "16"), "code-diff", "CONFIG-STUB")
        self.assertEqual(row["lost_imports"], ["readl"])

    def test_link_order(self):
        lines = BASE.strip().splitlines()
        self.check("\n".join([lines[0], *reversed(lines[1:])]), "code-diff", "LINK-ORDER")

    def test_metadata(self):
        self.check(BASE+'INFO(3, "srcversion=AA");', "meta-diff", "SRCVERSION", base=BASE+'INFO(3, "srcversion=BB");')

    def test_unknown_section_cannot_hide(self):
        self.check(BASE+'int el2(void) __attribute__((section(".hyp.text"))); int el2(void) { return 5; }', "code-diff")

    def test_warning_text(self):
        def bug(line, name="a.c", target="third", flags=1):
            return BASE+f"""asm(".pushsection .names,\\"aMS\\",%progbits,1; .popsection; .pushsection .rodata.str1.1,\\"aMS\\",%progbits,1;"
"9: .asciz \\"{name}\\"; .popsection; .pushsection __bug_table,\\"aw\\"; .long {target} - .; .long 9b - .; .short {line}, {flags}; .popsection");
"""
        self.check(bug(5), "meta-diff", "WARN-LINES", base=bug(9))
        self.check(bug(5, "x/a.c"), "meta-diff", "WARN-LINES", base=bug(5))
        self.assertEqual(self.check(bug(5), "meta-diff", base=bug(9))["debug"], "warning text")
        self.assertEqual(self.check(bug(5)+'INFO(4, "depends=x");', "meta-diff", base=bug(9))["debug"], "")
        self.check(bug(5, flags=2), "code-diff", base=bug(5))
        self.check(bug(5, target="second"), "code-diff", base=bug(5))

    def test_export_namespace_preserves_first_letter(self):
        obj = self.obj("namespace", """
const char __kstrtabns_scp_lock[] __attribute__((section("__ksymtab_strings"))) = "POWER";
const int __ksymtab_scp_lock __attribute__((section("__ksymtab_gpl"))) = 0;
""")
        self.assertEqual(Module(obj).export_info, {"scp_lock": ["EXPORT_SYMBOL_GPL", "POWER"]})

    def test_garbage(self):
        bad = Path(self.tmp.name)/"bad.ko"
        bad.write_bytes(b"nope")
        self.assertEqual(compare(self.obj("a", BASE), bad)["status"], "invalid-elf")


class CompareImmediates(Compare):
    def test_line_number(self):
        row = self.check(BASE.replace("readl(16)", "readl(19)"), "code-diff", "LINE-NUMBER")
        self.assertRegex(row["debug"], r"^\.text\+0x\w+ 16->19$")

    def test_real_changes_are_never_debug_text(self):
        for changed in (BASE.replace("x * 7", "x * 9"), BASE.replace("p->b", "p->c"), BASE.replace("beta", "best"),
                        BASE.replace("readl(16)", "readl(19)")+"int more = 1;"):
            self.assertEqual(self.check(changed, "code-diff")["debug"], "")

    def test_struct_offset(self):
        self.check(BASE.replace("int a, b, c", "int a, pad, b, c"), "code-diff", "STRUCT-LAYOUT")


class CompareArm(Compare):
    cc = ("clang", "--target=armv7a-linux-gnueabi")


class CompareClang(CompareImmediates):
    cc = ("clang", "--target=aarch64-linux-gnu")


class Bazel(unittest.TestCase):
    def rules(self, text, files=(), enabled=(), **names):
        with tempfile.TemporaryDirectory() as tmp:
            for f in files:
                (Path(tmp)/f).parent.mkdir(parents=True, exist_ok=True)
                (Path(tmp)/f).touch()
            return Starlark(Path(tmp), set(enabled), names).run(ast.parse(text))

    def test_literals_loops_and_choices(self):
        rows = self.rules('''
chips = ["mt1", "mt2"]
[ko(name = "clk-{}".format(c), srcs = ["clk.c"] + ["{}.c".format(c)]) for c in chips]
ko(name = "x", srcs = ["a.c"] if kernel in ["6.12"] else ["b.c"], deps = [":h"] + select({"//conditions:default": [":d"]}))
''', kernel="6.12")
        self.assertEqual([r["name"] for r in rows], ["clk-mt1", "clk-mt2", "x"])
        self.assertEqual(rows[1]["srcs"], ["clk.c", "mt2.c"])
        self.assertEqual((rows[2]["srcs"], rows[2]["deps"]), (["a.c"], [":h", ":d"]))

    def test_one_glob_is_sorted(self):
        row, = self.rules('ko(name="m", srcs=glob(["b*.c","a/*.c"], exclude=["b2.c"]))', ["b1.c", "b2.c", "a/z.c", "a/c.c"])
        self.assertEqual(row["srcs"], ["a/c.c", "a/z.c", "b1.c"])

    def test_nothing_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            mark = Path(tmp)/"ran"
            self.rules(f'x = open("{mark}", "w")\n__import__("os").system("touch {mark}")\nko(name="m", srcs=open("{mark}","w"))')
            self.assertFalse(mark.exists())

    def test_paths_cannot_escape(self):
        for bad in ("../x", "/etc/passwd", "a/../../b", "a b", "$(x)"):
            self.assertFalse(safe(bad), bad)


class Repair(unittest.TestCase):
    def test_guard_of_a_stub(self):
        text = """#ifndef H
#if IS_ENABLED(CONFIG_A)
int f(void);
#if defined(CONFIG_INNER)
#endif
#else
static inline int f(void) { }
#endif
#ifdef CONFIG_B
int g(void);
#endif
int plain;
#endif
"""
        self.assertEqual(guards(text, text.index("static inline")), ["-DCONFIG_A_MODULE=1"])
        self.assertEqual(guards(text, text.index("int g")), ["-DCONFIG_B=1"])
        self.assertEqual(guards(text, text.index("int plain")), [])

    def test_error_lines(self):
        log = """/d/include/soc/smi.h:126:83: error: non-void function does not return a value
/w/a.c:3:1: error: array has incomplete element type 'struct larb'
/w/a.c:4:1: error: redefinition of 'of_get'
/w/a.c:5:10: fatal error: 'x/y.h' file not found
/w/a.c:6:10: error: use of undeclared identifier 'CONFIG_N'
"""
        found = {kind: [next(g for g in m.groups() if g) for m in rx.finditer(log)] for kind, rx in ERRORS}
        self.assertEqual(found, dict(name=["CONFIG_N"], struct=["larb"], header=["x/y.h"], stub=["of_get"]))
        self.assertEqual(IN_HEADER.findall(log), [("/d/include/soc/smi.h", "126")])


class Generate(unittest.TestCase):
    def test_rules_shadow_and_shared_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp/"donor/drivers/x").mkdir(parents=True)
            (tmp/"donor/drivers/x/m.c").write_text("int a;\n")
            (tmp/"device.toml").write_text(f"""
name = "t"
work = "{tmp}/work"
[stock]
modules = "s"
[base]
src = "b"
out = "o"
arch = "arm64"
[[donor]]
name = "d"
path = "{tmp}/donor"
rev = "x"
[[rule]]
match = ["m*"]
flags = ["shadow:linux/q.h", "-DA=1"]
config = ["CONFIG_Z"]
""")
            dev, r = Device(tmp/"device.toml"), Recipe(stem="m", donor="d", directory="drivers/x", sources=["m.c"], method="make", flags=[])
            generate(dev, r, dev.donor("d"), b"", tmp/"out")
            plain = (tmp/"out/Kbuild").read_text()
            self.assertIn("-DA=1", plain)
            self.assertIn("-DCONFIG_Z_MODULE=1", plain)
            self.assertNotIn("shadow:", plain)
            self.assertIn("donor/include/linux/q.h", (tmp/"out/kr-shadow/linux/q.h").read_text())
            shared = tmp/"include/d/linux/s.h"
            shared.parent.mkdir(parents=True)
            texts = [plain]
            for body in ("1", "2"):                       # a changed header must rebuild the modules
                shared.write_text(body)
                generate(dev, r, dev.donor("d"), b"", tmp/"out")
                texts.append((tmp/"out/Kbuild").read_text())
                self.assertEqual((tmp/"work/overlay/d/linux/s.h").read_text(), body)
            self.assertEqual(len(set(texts)), 3)
            self.assertEqual(load_recipe(tomllib.loads(recipe_text(r, "", "0"))), r)


class Patch(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            for side, text in (("orig", "a\nb\nc\n"), ("tree", "a\nB\nc\n")):
                (Path(tmp)/side).mkdir()
                (Path(tmp)/side/"m.c").write_text(text)
            (Path(tmp)/"tree/m.o").write_bytes(b"\0")
            (Path(tmp)/"tree/new.h").write_text("n\n")
            (Path(tmp)/"tree/m.o.symversions").write_text("__crc_sample = 0x12345678;")
            text = edit_patch(tmp)
            subprocess.run(["patch", "-s", "-p1", "--fuzz=0"], cwd=Path(tmp)/"orig", input=text, text=True, check=True)
            self.assertEqual((Path(tmp)/"orig/m.c").read_text(), "a\nB\nc\n")
            self.assertEqual((Path(tmp)/"orig/new.h").read_text(), "n\n")
            self.assertNotIn("m.o", text)


if __name__ == "__main__":
    unittest.main()

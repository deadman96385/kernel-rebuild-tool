"""Inlined donor leads must come from unambiguous, pinned definitions."""
from hashlib import sha256
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_inline as ci
from krlib import inline_variants as variants
from krlib.config import ConfigError


class Inline(unittest.TestCase):
    code = b"static int test(int x);\n/* int test(int x) { return x; } */\nstatic int test(int x)\n{\n return x;\n}\n"

    def test_signature_only(self):
        offset = ci.declaration(self.code, "test")
        self.assertEqual(offset, self.code.rindex(b"test"))
        for data in (self.code+self.code, b"/* static int test(void) { } */\n", b"int test(int);\n",
                     b"int test(void)\n{\n#ifdef X\nreturn 1;\n#endif\nreturn 0;\n}\n"):
            self.assertIsNone(ci.declaration(data, "test"))
        self.assertIsNone(ci.declaration(self.code, "test.isra.0"))

    def test_diagnostic_evidence(self):
        expr = b'dev_dbg(chip->dev, "value=%d", x);'
        code = (b'int sensor(int x)\n{\n/* '+expr+b' */\n#if 0\n'+expr+b'\n#endif\n'
                +expr+b'\nreturn x;\n}\n')
        edited, = variants.messages(code, "sensor", {"_dev_info"}, {"value=%d"})
        self.assertEqual(edited[0], code[:code.rindex(expr)]+code[code.rindex(expr):].replace(b"dev_dbg", b"dev_info"))
        for targets, strings in ((set(), {"value=%d"}), ({"_dev_info"}, {"value=%u"})):
            self.assertFalse(list(variants.messages(code, "sensor", targets, strings)))
        code = (b'#define pr_fmt(fmt) "chip: %s: " fmt, __func__\n'
                b'int sensor(int x)\n{\npr_debug("value=%d", x);\nreturn x;\n}\n')
        edited, = variants.messages(code, "sensor", {"printk"}, {"\x013chip: %s: TAG value=%d"})
        self.assertIn(b'pr_err("TAG value=%d", x);', edited[0])
        self.assertFalse(list(variants.messages(code, "sensor", {"printk"}, {"\x013chip: %s: %x value=%d"})))

    def test_ambiguous_source_and_drift(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            units = []
            for f in ("a.c", "b.c"):
                (root/f).write_bytes(self.code)
                units.append(dict(source=f, source_sha256=sha256(self.code).hexdigest()))
            hits = ci.discover(root, units, {"test", "missing"})
            self.assertEqual(len(hits["test"]), 2)
            self.assertNotIn("missing", hits)
            (root/"b.c").write_bytes(b"changed")
            self.assertRaises(ConfigError, ci.discover, root, units, {"test"})

    def test_inline_diagnostic_path_requires_an_identical_source(self):
        from krlib.inline_paths import eligible
        row = dict(source="test.c", source_sha256="a", status="target-diff", original_emitted=False,
                   inline_sites=[{"caller": "outer"}], comparison=dict(target="b'test.c'"))
        paths = {"test.c": dict(filename="/root/test.c", original_sha256="a")}
        self.assertEqual(eligible(row, paths), "/root/test.c")
        for edit in (dict(original_emitted=True), dict(inline_sites=[]), dict(status="code-diff"),
                     dict(comparison=dict(target="b'different.c'"))):
            self.assertIsNone(eligible(dict(row, **edit), paths))
        self.assertRaises(ConfigError, eligible, dict(row, source_sha256="b"), paths)

    def test_static_scout(self):
        from krlib.scout_inline import declarator
        body = b"static void\ncb(int status)\n{\n#ifdef TRACE\nlog();\n#endif\n}\n"
        self.assertEqual(declarator(body, "cb"), body.index(b"cb"))
        self.assertEqual(declarator(b"static int *cb(void) { return 0; }", "cb"), 12)
        for case in (body * 2, b"/*"+body+b"*/", b"static int cb(void);",
                     b"static int longer_cb(void) {}", b"int cb(void) {}"):
            self.assertIsNone(declarator(case, "cb"))

    def test_only_local_include_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            tree = out/"src"
            (tree/"driver").mkdir(parents=True)
            command = out/".a.o.cmd"
            command.write_text(f"cc -I{tree}/driver -I{tree}/.. -I/elsewhere -I$(run) -DOTHER a.c\n")
            unit = dict(source="a.c", object="a.o", command_sha256=sha256(command.read_bytes()).hexdigest())
            self.assertEqual(ci.includes(tree, out, unit), ["-iquote", str(tree), "-I"+str(tree/"driver")])
            command.write_text("changed")
            self.assertRaises(ConfigError, ci.includes, tree, out, unit)

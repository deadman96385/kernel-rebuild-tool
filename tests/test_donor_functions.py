"""Donor trials must preserve the original source and compare complete functions."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import donor_functions as df
from krlib.config import ConfigError


class FunctionTrials(unittest.TestCase):
    original = b"static int f(int x)\n{\n\treturn x;\n}\n"
    other = b'static int f(int x) {\n\tlog("FAIL {"); /* FAIL } */\n\treturn x ? FAIL : 1;\n}\n'
    loop = (b"{\n\tuint8_t i = 0;\n\twhile (i++ < 30) {\n\t\tread();\n"
            b"\t\tif (ready()) {\n\t\t\tbreak;\n\t\t}\n\t\tlog(i);\n\t}\n}\n")

    def test_extract_without_touching_noncode(self):
        source = b"int f(int x);\n"+self.original+b"int g(void) { return 1; }\n"
        i, j, text = df.candidates(source, self.other, "f", {b"FAIL": b"ERR"})["direct"]
        self.assertIn(b'log("FAIL {"); /* FAIL } */', text)
        self.assertIn(b"return x ? ERR : 1;", text)
        self.assertEqual(source[j:], b"\nint g(void) { return 1; }\n")
        self.assertEqual(source[i:j], b"{\n\treturn x;\n}")
        self.assertFalse(df.candidates(source, source, "f", {}))

    def test_unsupported_definition(self):
        for raw in (self.other*2, self.other[:-2], self.other.replace(b"int x", b"long x"),
                    self.other.replace(b"log", b"#if FLAG\n#endif\nlog"),
                    self.other.replace(b"log", b"#if 0\n{\n}\n#endif\nlog"),
                    self.other.replace(b"log", b"// continued \\\nlog")):
            with self.subTest(raw=raw), self.assertRaises(ConfigError):
                df.candidates(self.original, raw, "f", {})
        old = self.original.replace(b"return", b"#if 0\n\tdebug();\n#endif\n\treturn")
        self.assertIn("direct", df.candidates(old, self.other, "f", {}))

    def test_retry_only_after_the_early_break(self):
        result = df.retry_variant(self.loop)
        self.assertEqual(result, self.loop.replace(b"i++ <", b"i <").replace(b"log", b"i++;\n\t\tlog"))
        for old, new in ((b"read()", b"read(i)"), (b"read()", b"continue"),
                         (b"break", b"return"), (b"log(i);", b"break;"),
                         (b"i = 0", b"i = 1"), (b"\n}\n", b"\n\tobserve(i);\n}\n")):
            self.assertIsNone(df.retry_variant(self.loop.replace(old, new)))

    def test_readback_only_retries_a_complete_mismatch_test(self):
        raw = (b"void poll(void)\n{\n\tu8 data[2];\n\tu8 want[2];\n\tu8 i = 0;\n\tdo {\n"
               b"\t\tread(data);\n\t\ti++;\n\t} while ((data[1] != want[1] || data[0] != want[0])"
               b" && i < LIMIT);\n}\n")
        files = {"a.c": raw, "a.h": b"#define LIMIT 5\n"}
        spec = dict(file="a.c", donor="chip", path="other.c", limits={"LIMIT": "a.h"},
                    accept={"poll": "retry_readback"})
        df.prepare(files, [spec], lambda *args: raw)
        self.assertIn(b"u8 i = 1;\n\n\tfor (;; i++)", files["a.c"])
        self.assertIn(b"data[1] == want[1] &&\n\t\t\tdata[0] == want[0]", files["a.c"])
        self.assertIn(b"if (i >= LIMIT)\n\t\t\tbreak;", files["a.c"])
        for old, new in ((b"read(data)", b"read(data, i)"), (b"read(data)", b"goto fail"),
                         (b"i = 0", b"i = 1"), (b"u8 i", b"int i"), (b"want[1]", b"want[0]"),
                         (b"want[0]", b"data[0]"), (b"u8 want", b"u32 want"),
                         (b" || ", b" && "), (b"i < LIMIT", b"i < UNKNOWN"),
                         (b"i++;", b"if (stop) break;\n\t\ti++;")):
            with self.subTest(old=old):
                self.assertFalse(df.candidates(raw.replace(old, new), None, "poll", {}, {b"LIMIT": 5}))

    def test_ordered_command_bytes_require_the_declared_width_and_exact_shifts(self):
        raw = (b"void writecmd(u32 val, u8 *dst, int len) {\n switch (len) {\n"
               b" case 1: dst[0] = val; break;\n"
               b" case 2: dst[0] = val % 0x100; dst[1] = (val >> 8) % 0x100; break;\n"
               b" case 4: dst[0] = val; dst[1] = (val >> 8) % 0x100; dst[2] = (val >> 16) % 0x100;"
               b" dst[3] = val / 0x1000000; break;\n default: warn(len);\n }\n}\n")
        _, _, stores = df.candidates(raw, None, "writecmd", {})["ordered_bytes"]
        self.assertEqual(stores.count(b"WRITE_ONCE("), 7)
        self.assertIn(b"WRITE_ONCE(dst[3], val / 0x1000000);", stores)
        self.assertIn(b"default: warn(len);", stores)
        for old, new in ((b">> 16", b">> 8"), (b"u32", b"s32"), (b"dst[3]", b"dst[2]"),
                         (b"warn(len)", b"warn(dst)"), (b"case 2", b"case 3"),
                         (b"0x1000000", b"0x10000"), (b"switch (len)", b"switch (val)")):
            self.assertFalse(df.candidates(raw.replace(old, new), None, "writecmd", {}))

    def test_retry_after_read_tracks_early_success_and_exhaustion(self):
        data = (b"static void poll(void)\n{\n\tuint8_t tries = 0;\n\tdo {\n\t\tread(data);\n"
                b'\t\tLOG("tries=%d", tries);\n\t\ttries++;\n\t} while ((data[1] != 1\n'
                b"\t\t|| data[0] != 0xec) && tries < LIMIT);\n}\n")
        files = {"a.c": data, "a.h": b"#define LIMIT 5\n"}
        spec = dict(file="a.c", local=True, limits={"LIMIT": "a.h"}, accept={"poll": "read_first"})
        df.prepare(files, [spec], None)
        self.assertIn(b"uint8_t attempt = 1;", files["a.c"])
        self.assertIn(b'LOG("tries=%d", attempt - 1);', files["a.c"])
        self.assertIn(b"pending = data[1] != 1 || data[0] != 0xec;", files["a.c"])
        self.assertIn(b"attempt++ < LIMIT && pending", files["a.c"])
        for bad in (b"#define LIMIT 0\n", b"#define LIMIT 256\n", b"#define LIMIT 5\n"*2):
            with self.assertRaises(ConfigError):
                df.prepare({"a.c": data, "a.h": bad}, [spec], None)
        for bad in (data.replace(b"read(data)", b"read(data, tries)"),
                    data.replace(b"tries++;", b"continue;"),
                    data.replace(b"data[0]", b"read_next()"),
                    data.replace(b"tries < LIMIT", b"tries <= LIMIT")):
            with self.assertRaises(ConfigError):
                df.prepare({"a.c": bad, "a.h": files["a.h"]}, [spec], None)

    def test_prepare_and_constant_evidence(self):
        donor = {"alt.c": self.other, "alt.h": b"#define FAIL -1\n"}
        files = {"a.c": self.original, "a.h": b"#define ERR -1\n"}
        rule = dict(file="a.c", donor="other", path="alt.c", accept={"f": "direct"},
                    constants=[{"path": "alt.h", "header": "a.h", "from": "FAIL", "to": "ERR"}])
        def read(key, path):
            self.assertEqual(key, "other")
            return donor[path]
        original, _ = df.prepare(files, [rule], read)
        self.assertEqual(original["a.c"], self.original)
        self.assertIn(b"return x ? ERR : 1;", files["a.c"])
        for bad in (dict(rule, accept={"f": "after_break"}), dict(rule, file="alt.c")):
            with self.assertRaises(ConfigError):
                df.prepare(original.copy(), [bad], read)
        for header in (b"#define FAIL -2\n", b"#define FAIL (-1)\n", b"#define FAIL -1\n"*2):
            donor["alt.h"] = header
            with self.assertRaises(ConfigError):
                df.prepare(original.copy(), [rule], read)

    def test_member_translation_only_for_typed_fields(self):
        row = {"path": "other.h", "header": "base.h", "from": "pen", "to": "stylus", "record": "state"}
        spec = dict(donor="other", members=[row])
        header = b"struct state {\n\tstruct input_dev *stylus;\n};\n"
        other = header.replace(b"stylus", b"pen")
        def aliases(data):
            return df.aliases(spec, {"base.h": header}, lambda key, path: data)
        mapping = aliases(other)
        source = self.other.replace(b"return x", b"s->pen = get(); return x")
        body = df.candidates(self.original, source, "f", mapping)["direct"][2]
        self.assertIn(b"s->stylus = get()", body)
        with self.assertRaises(ConfigError):
            df.candidates(self.original, source.replace(b"s->pen", b"pen"), "f", mapping)
        for invalid in (other.replace(b"input_dev", b"file"), other*2,
                        other.replace(b"*pen", b"*other"), other.replace(b"*pen", b"pen")):
            with self.assertRaises(ConfigError):
                aliases(invalid)

    def test_standalone_and_combined_targets_must_agree(self):
        row = dict(status="agree", size=24, checked_targets=["callback"])
        final = dict(stock_sha256="img", functions={"f": dict(status="agree", sources=["a.c"])},
                     units={"a.c": dict(functions={"f": row}, tables={})})
        before = deepcopy(final)
        before["functions"]["f"]["status"] = "size-diff"
        choices = {"f": ("a.c", "direct")}
        def check(variant, selection=choices):
            trials = {"a.c": {"f": dict(variants={"direct": dict(comparison=variant)})}}
            return df.verify_choices(before, final, selection, trials)
        self.assertEqual(check(row), ["f"])
        for bad in (dict(row, status="code-diff"), dict(row, checked_targets=["other"]), dict(row, size=20)):
            with self.assertRaises(ConfigError):
                check(bad)
        with self.assertRaises(ConfigError):
            check(row, {})

    def test_inline_caller_requires_complete_combined_body(self):
        good = dict(status="agree", size=80, checked_targets=["send"])
        final = dict(stock_sha256="img", functions={n: dict(status="agree", sources=["a.c"]) for n in ("f", "g")},
                     units={"a.c": dict(functions={"f": good, "g": good}, tables={})})
        before = deepcopy(final)
        for fn in before["functions"].values():
            fn["status"] = "size-diff"
        variant = dict(comparison=good, inline_callers={"g": good})
        trials = {"a.c": {"f": dict(variants={"read_first": variant})}}
        selected = {"f": ("a.c", "read_first")}
        self.assertEqual(df.verify_choices(before, final, selected, trials), ["f", "g"])
        for bad in ({}, {"g": dict(good, status="size-diff")}, {"g": dict(good, checked_targets=["recv"])}):
            variant["inline_callers"] = bad
            with self.assertRaises(ConfigError):
                df.verify_choices(before, final, selected, trials)

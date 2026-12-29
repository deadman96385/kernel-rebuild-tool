"""Synthetic and negative controls for partial built-in C source trials."""
from copy import deepcopy
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import link_audit, source_trial as trial
from krlib.config import ConfigError


class SourceTrial(unittest.TestCase):
    def test_source_controls(self):
        for path in ("foo.bin", "../p.c", "/root/a.c", "-Dflag.h", "a//b.c", "x/../b.c"):
            with self.assertRaises(ConfigError):
                trial.source_path(path)
        a = b"/* old */\nstatic int probe(int a) { return a; }\n"
        b = b"/* new */\nstatic int probe(int b) { return b; }\n"
        self.assertEqual(trial.splice(a, b, "static int probe("), a[:10]+b[10:])
        for original, other in ((a+a, b), (a, b+b), (a, b"")):
            with self.assertRaises(ConfigError):
                trial.splice(original, other, "static int probe(")
        header = b"#define FLAG   0\n"
        self.assertEqual(trial.switches(header, {"FLAG": 1}), b"#define FLAG   1\n")
        for src, value in ((header*2, 0), (header, 2), (b"#define FLAG (0)", 1), (header, True)):
            with self.assertRaises(ConfigError):
                trial.switches(src, {"FLAG": value})

    def test_line_leads_remain_mismatches(self):
        row = dict(status="code-diff", different_words=1, word_offsets=[0], checked_targets=["printk", "%d"])
        source = b"void run(void) {\n    EXIT();\n}\n"
        code = struct.pack("<I", 0xe3002002)
        for word in (0xe3003004, 0xe3402004, 0xe3a02004):
            trial.line_hint(row, struct.pack("<I", word), code, source, {b"EXIT"})
            self.assertNotIn("source_line_lead", row)
        stock = struct.pack("<I", 0xe3002036)
        trial.line_hint(row, stock, code, source, set())
        self.assertNotIn("source_line_lead", row)
        trial.line_hint(row, stock, code, source, {b"EXIT"})
        self.assertEqual(row["source_line_lead"]["delta"], 52)
        self.assertEqual(row["status"], "code-diff")
        self.assertEqual(trial.line_clusters({"a.c": dict(functions={"f": row, "g": row})})[0]["functions"], ["f", "g"])

    def test_stock_coverage_and_regression(self):
        table = [(0, "t", "ts_probe"), (4, "t", "helper"), (8, "t", "ts_read"),
                 (12, "t", "ts_end"), (16, "t", "helper"), (20, "D", "state")]
        spans = trial.extended_selection(bytes(24), table, ["ts_*"], [["ts_probe", "ts_end"]])
        with self.assertRaises(ConfigError):
            trial.extended_selection(bytes(24), table, ["ts_*"], [["helper", "ts_end"]])
        unit = dict(functions={"ts_probe": dict(status="agree"), "ts_read": dict(status="agree")}, tables={})
        units = {"a.c": unit, "b.c": dict(functions={"ts_read": dict(status="agree")}, tables={})}
        rows = trial.coverage(spans, units)
        self.assertEqual({n: r["status"] for n, r in rows.items()},
                         dict(ts_probe="agree", helper="ambiguous", ts_read="ambiguous-source", ts_end="missing-source"))
        old = dict(functions=rows, units=units, stock_sha256="ref", patterns=["ts_*"])
        for name in ("ts_end", "ts_probe"):
            new = deepcopy(old)
            del new["functions"][name]
            with self.assertRaises(ConfigError):
                trial.preserve(old, new)
        new = deepcopy(old)
        new["units"]["a.c"]["functions"]["ts_read"]["status"] = "size-diff"
        with self.assertRaises(ConfigError):
            trial.preserve(old, new)

    def test_inline_evidence_is_scoped_to_the_containing_unit(self):
        rows = dict(probe=dict(status="agree", sources=["a.c"]))
        text = "x.h:23:5: remark: get_data inlined into probe with (cost=1) [-Rpass=inline]\n"
        sites = trial.inline_sites({"a.c": text, "b.c": text}, rows)
        self.assertEqual([s["enclosing_status"] for s in sites], ["agree", "unattributed"])
        self.assertNotIn("get_data", rows)

    def test_bss_reference_proof(self):
        source = b"""static volatile int state[4];
int sample(void) { return state[0]; }
"""
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp)/"sample.o"
            subprocess.run(["clang", "--target=armv7a-linux-gnueabi", "-marm", "-O2", "-fno-pic", "-xc",
                            "-", "-c", "-o", obj], check=True, input=source)
            code = struct.pack("<IIII", 0xe3010020, 0xe3400000, 0xe5900000, 0xe12fff1e)
            def result(length=16, kind="b", alias=False, data=code, check=True):
                table = [(0, "t", "sample"), (16, "r", "const"), (32, kind, "state")]
                if alias:
                    table.append((32, "b", "alias"))
                table.append((32+length, "b", "end"))
                addresses = {n: {0x1000+i} for i, _, n in table}
                report = link_audit.imported_functions(data, 0x1000, addresses, table, {"s.c": obj}, check_bss=check)
                return report["s.c"]["functions"]["sample"]["status"]
            self.assertEqual(result(), "agree")
            self.assertEqual(result(check=False), "unresolved")
            for args in (dict(length=12), dict(kind="d"), dict(alias=True)):
                self.assertEqual(result(**args), "unresolved")
            self.assertEqual(result(data=bytes([0x24])+code[1:]), "target-diff")

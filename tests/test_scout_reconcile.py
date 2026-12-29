"""Keep source hypotheses, verified callers and historical evidence separate."""
from hashlib import sha256
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_delta, corpus_modules, scout_fields, scout_reconcile, source_global, source_revision
from krlib.config import ConfigError


class Replay(unittest.TestCase):
    @unittest.skipUnless(os.getenv("KR_RM330_REVISIONS"), "optional paired driver builds")
    def test_driver_variants(self):
        from krlib.config import Device
        dev = Device(os.environ["KR_RM330_REVISIONS"])
        report = source_revision.run(dev, "ft-complete", check=True)
        self.assertEqual(report["changes"]["gained"], ["start_test_ft7131"])
        self.assertEqual(report["changes"]["original"], 123)
        self.assertEqual(report["table_counts"]["agree"], 44)
        body = report["units"]["focaltech_test/chip_test.c"]["functions"]["start_test_ft7131"]
        self.assertEqual((body["size"], len(body["checked_targets"])), (6168, 299))
        self.assertEqual(body["original"]["status"], "unresolved")
        self.assertEqual(body["global_call"]["calls"], [460, 2084, 3532, 3620, 5976])
        self.assertEqual(body["global_call"]["stock_offset"], 9864232)
        self.assertEqual(report["functions"]["show_data"]["status"], "ambiguous")
        report = source_revision.run(dev, "rtl-switch", check=True)
        delta = report["section_calls"]["changes"]
        self.assertEqual((delta["original"], delta["alternate"], delta["lost"]), (79, 86, []))
        proof = report["section_calls"]["current"]["r8153_init"]
        self.assertEqual((proof["size"], len(proof["calls"])), (5248, 19))
        self.assertEqual(proof["literals"][0]["size"], 16)
        self.assertEqual(report["functions"]["r8153b_hw_phy_cfg"]["status"], "size-diff")
        self.assertEqual(scout_fields.run(dev, "exfat-05", "prima_events", True)["sizes"], {140: 90, 148: 17})
        families = scout_fields.run(dev, "exfat-05", "prima_wrappers", True)["sizes"]
        self.assertEqual(families, {140: 90, 144: 3, 148: 17, 176: 9, 180: 1, 184: 6, 188: 1, 192: 7})
        hx = source_revision.run(dev, "hx-dsram", check=True)
        self.assertEqual((hx["counts"]["agree"], hx["table_counts"]["agree"]), (117, 13))
        self.assertEqual(len(hx["initializers"]["_hx83112_init"]["callbacks"]), 6)
        for name, size, targets in (("himax_mcu_get_DSRAM_data", 724, 13), ("himax_parse_dt", 436, 19)):
            source, = hx["functions"][name]["sources"]
            fn = hx["units"][source]["functions"][name]
            self.assertEqual((fn["status"], fn["size"], len(fn["checked_targets"])), ("agree", size, targets))
        stylus = source_revision.run(dev, "hx-stylus", check=True)
        self.assertEqual((stylus["counts"]["agree"], stylus["table_counts"]["agree"]), (123, 14))
        self.assertEqual(stylus["consumers"], sorted(hx["units"]))
        kept = {n for n, row in hx["functions"].items() if row["status"] == "agree"}
        now = {n for n, row in stylus["functions"].items() if row["status"] == "agree"}
        self.assertEqual(kept-now, set())
        self.assertEqual(now-kept, {"himax_chip_common_suspend", "himax_chip_common_resume",
                                   "himax_report_data_init", "himax_report_data_deinit",
                                   "himax_parse_report_points", "himax_report_data"})
        unit = stylus["units"]["himax_common.c"]
        reader = unit["functions"]["himax_report_data"]
        self.assertEqual((reader["size"], len(reader["checked_targets"])), (1684, 55))
        self.assertEqual(unit["tables"]["p_stylus_num"]["status"], "extent-diff")
        self.assertNotEqual(stylus["functions"]["himax_ts_operation"]["status"], "agree")
        self.assertEqual(stylus["data_tail"]["comparisons"], 8)

    def test_edited_header_scope(self):
        deps = {"common.h": {"a.c", "b.c"}, "extra.h": {"b.c"}}
        expected = {"common.h": ["a.c", "b.c"], "extra.h": ["b.c"]}
        self.assertEqual(source_revision.consumers(deps, expected), {"a.c", "b.c"})
        for bad in ({}, dict(expected, **{"extra.h": []}), {"common.h": ["a.c", "b.c"]},
                    {"common.h": ["a.c"], "extra.h": ["b.c"]}):
            with self.assertRaises(ConfigError):
                source_revision.consumers(deps, bad)
        with self.assertRaises(ConfigError):
            source_revision.consumers({"unused.h": set()}, {"unused.h": []})

    def test_public_definition(self):
        table = [(16, "t", "name"), (40, "T", "name")]
        self.assertEqual(source_global.target(table, "name"), 40)
        for extra in [(40, "t", "alias"), (16, "t", "name"), (80, "T", "name"), (60, "D", "name")]:
            with self.assertRaises(ConfigError):
                source_global.target(table+[extra], "name")
        with self.assertRaises(ConfigError):
            source_global.target(table[:1], "name")

    def test_external_bl_only(self):
        code = bytes.fromhex("000000eb")
        def run(kind=28, binding="external", addend=-8, data=code):
            return source_global.calls((data, {(0, kind): ((binding, "name", addend),)}), "name")
        self.assertEqual(run(), [0])
        for bad in (dict(kind=29), dict(binding="function"), dict(addend=0), dict(data=b""),
                    dict(data=bytes.fromhex("000000fb")), dict(data=bytes.fromhex("000000ea"))):
            with self.assertRaises(ConfigError):
                run(**bad)

    def test_flags_stay_local(self):
        tc = {"flags": ["-O2"]}
        scoped = source_revision.branch_weights(tc, ["a.c"], {"a.c": 2})
        self.assertEqual(scoped["unit_flags"], {"a.c": ["-mllvm", "-likely-branch-weight=2"]})
        self.assertNotIn("unit_flags", tc)
        for weights in ({}, {"b.c": 2}, {"a.c": True}, {"a.c": 0}, {"a.c": "2 -O0"}):
            with self.assertRaises(ConfigError):
                source_revision.branch_weights(tc, ["a.c"], weights)

    def test_family(self):
        src = ("int request(void *p)\n{\n    x.type = CMD;\n    x.data = (void *)p;\n"
               "    x.size = sizeof(*p);\n    return post(&x);\n}\n")
        swap = lambda data: scout_fields.swap(data, ["request"], ["type", "data", "size"])
        self.assertIn("    x.data = (void *)p;\n    x.type = CMD;\n", swap(src))
        for bad in (src+src, src.replace("CMD", "next()"), src.replace("x.data", "other.data"),
                    src.replace("    x.data", "    consume(x);\n    x.data"), src.replace("x.size", "x.len")):
            with self.assertRaises(ConfigError):
                swap(bad)

    def test_schedule_scoped_to_reviewed_patch(self):
        patch = b"--- a/a.c\n+++ b/a.c\n@@ -1 +1 @@\n-old\n+new\n"
        src = {"a.c": b"old\n", "b.c": b"other\n"}
        cfg = dict(revision_from="base", patch_sha256=sha256(patch).hexdigest(), units=["a.c"], source_order=True)
        info = dict(revision="r", sources={"mod": list(src)}, files={k: sha256(v).hexdigest() for k,v in src.items()},
                    manifest_sha256="pin", args=["ARCH=arm"], flags=[], compiler_sha256="cc", wrapper_sha256="w")
        control = info.copy()
        self.assertEqual(corpus_modules.probe_parent(cfg), "base")
        corpus_modules.revise(src, info, control, cfg, patch)
        self.assertEqual(info["args"], ["ARCH=arm", "CFLAGS_a.o=-mllvm -pre-RA-sched=source"])
        self.assertEqual(control["args"], ["ARCH=arm"])
        self.assertEqual(src, {"a.c": b"new\n", "b.c": b"other\n"})
        with self.assertRaises(ConfigError):
            corpus_modules.probe_parent(dict(cfg, source_order="-O3"))

    def test_queue_replay(self):
        row = dict(scope="builtin", image="kernel", section="kallsyms", offset="4", size="16", symbol="f",
                   aliases="", status="open", evidence="", source="")
        key = tuple(row[k] for k in corpus_delta.IDENTITY[:4])
        pending = dict(row, prior="open", review="candidate")
        verified = dict(row, status="object-verified", evidence="trial", source="f.c")
        run = lambda after, items: scout_reconcile.reconcile({key: row}, {key: after}, items)
        self.assertEqual(run(verified, [pending])["builtin"], 1)
        hold = dict(pending, review="export hold")
        self.assertEqual(run(row, [hold])["held"], 1)
        self.assertEqual(run(verified, [hold])["independent"], 1)
        for bad, items in ((row, [pending]), (verified, [pending]*2), (dict(verified, aliases="other"), [pending]),
                           (verified, [dict(pending, size="8")]), (dict(verified, status="isolated-verified"), [pending])):
            with self.assertRaises(ConfigError):
                run(bad, items)

    def test_probe_ranking_only(self):
        baseline = dict(build={"repeated_builds": 2}, comparisons={"a": {"functions": ["f"]}}, trial="m")
        record = dict(functions=["f"], primary=False, added=1, trial="m")
        result = dict(repeated_builds=2, comparisons={"a": record})
        scout_reconcile.module_replay(baseline, result)
        record["functions"] = []
        with self.assertRaises(ConfigError):
            scout_reconcile.module_replay(baseline, result)

    def test_historical_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dev = SimpleNamespace(reports=root/"reports", work=root/"work")
            live, _ = corpus_delta.basis(dev, "run")
            snap, dest = corpus_delta.basis(dev, "run", "baseline")
            self.assertNotEqual(live, snap)
            self.assertEqual(dest, live/"scouts/baseline")
            live.mkdir(parents=True)
            path = live/"input"
            path.write_bytes(b"original")
            meta = dict(reports={"input": sha256(path.read_bytes()).hexdigest()})
            def record(check):
                return corpus_delta.attachment(dev, "run", "baseline", meta, "input", check)
            with self.assertRaises(ConfigError):
                record(True)
            saved = record(False)
            path.write_bytes(b"different")
            self.assertEqual(record(True).read_bytes(), b"original")
            saved.write_bytes(b"changed")
            with self.assertRaises(ConfigError):
                record(False)

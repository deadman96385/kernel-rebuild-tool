"""Validate compiler comparison reporting without invoking a toolchain."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import compiler_regressions as cr
from krlib.config import ConfigError


def location(offset, symbol, status):
    return dict(scope="builtin", image="kernel", section="kallsyms", offset=offset, size=4,
                symbol=symbol, aliases="", status=status, object_status="agree/agree",
                evidence="kbuild", source="driver.c")


class RegressionReport(unittest.TestCase):
    def setUp(self):
        # Both copies of 'open_fn' must remain distinct.
        self.base = {0: location(0, "was", "linked-verified"), 4: location(4, "open_fn", "open"),
                     8: location(8, "open_fn", "object-verified"), 12: location(12, "other", "linked-verified")}
        self.parent = {0: self.base[0]}
        self.delta = [
            dict(offset=p, size=4, symbol=self.base[p]["symbol"], checkpoint=self.base[p]["status"],
                 change=change, source="driver.c", passing="trial" if p else "", missing="" if p else "trial")
            for p, change in zip(self.base, ("parent loss", "new", "upgrade", "already covered"))]
        self.meta = dict(parent_verified=1, trials={"trial": dict(parent_gains=3, parent_losses=1,
                         new=1, verified=3)}, distinct_new=1, overlap={"trial": 1})
        self.obj = dict(source="driver.c", functions="4", verified="1", remaining="3",
                        source_sha256="before", object_sha256="obj", command_sha256="cmd")
        self.manifest = dict(stock_sha256="s", revision="r", seed_sha256="seed",
                             artifacts={".config": "cfg", "vmlinux": "v"}, flags=[], compiler="cc",
                             compiler_sha256="cc-hash", wrapper_sha256="wrapper", edits={})

    def compare(self):
        return cr.changes(self.base, self.parent, "trial", self.delta, self.meta)

    def test_single_build_and_cumulative_are_distinct(self):
        gains, losses, fresh = self.compare()
        self.assertEqual(set(gains), {4, 8, 12})
        self.assertEqual(set(losses), {0})
        self.assertEqual(fresh, {4})
        row, = cr.source_rows("trial", {"driver.c": self.obj}, self.parent, self.base, gains,
                              losses, self.manifest, self.manifest)
        self.assertEqual([row[k] for k in ("gains", "losses", "net", "new", "covered",
                                          "upgrade", "checkpoint_retained")], [3, 1, 2, 1, 1, 1, 1])
        self.assertEqual(row["loss_symbols"], "was@0")
        self.assertEqual(self.base[0]["status"], "linked-verified")

    def test_scout_identity_classification_and_totals_are_mandatory(self):
        for i, field, value in ((1, "symbol", "other"), (1, "size", 8), (0, "source", "other.c"),
                                (1, "source", "a|b"), (0, "missing", ""), (1, "passing", "other"),
                                (1, "change", "upgrade"), (2, "checkpoint", "open"), (3, "offset", 20)):
            with self.subTest(field=field), self.assertRaises(ConfigError):
                self.delta[i][field], old = value, self.delta[i][field]
                try:
                    self.compare()
                finally:
                    self.delta[i][field] = old
        self.delta.append(self.delta[0])
        with self.assertRaises(ConfigError):
            self.compare()
        self.delta.pop()
        self.meta["trials"]["trial"]["verified"] += 1
        with self.assertRaises(ConfigError):
            self.compare()

    def test_compare_trials_cannot_attribute_header_effects(self):
        trial = dict(self.manifest, edits={"driver.h": "h", "driver.c": "a"},
                     source_delta={"generated": {"driver.c": "a", "driver.h": "h"}})
        result = cr.difference({0: "old.c"}, {4: "driver.c", 8: "same_dir.c"}, self.manifest, trial)
        self.assertEqual((result["gains"], result["losses"], result["gains_in_changed_files"]), (2, 1, 1))
        self.assertEqual(result["changed_edits"], ["driver.c", "driver.h"])
        self.assertEqual(result["changed_inputs"], [])
        with self.assertRaises(ConfigError):
            cr.provenance(self.manifest, dict(trial, revision="different"))

    def test_parent_counts_owner_and_location(self):
        prior = [dict(r, status="open" if p else "linked-verified") for p, r in self.base.items()]
        before = deepcopy(self.base)
        verified, _ = cr.baseline(self.base, prior, [self.obj])
        self.assertEqual(verified, self.parent)
        self.assertEqual(before, self.base)
        for invalid in ([], [self.obj, self.obj], [dict(self.obj, verified=2)]):
            with self.assertRaises(ConfigError):
                cr.baseline(self.base, prior, invalid)
        with self.assertRaises(ConfigError):
            cr.baseline(self.base, prior[:-1], [self.obj])

    def test_pinned_report_replays_and_rejects_edits(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            dev = SimpleNamespace(work=root, reports=root/"reports", name="dev")
            report = dev.reports/"corpus/run"
            scout = report/"scouts/checkpoint/parent"
            output = root/"output"

            def write(path, value):
                data = (json.dumps(value) if isinstance(value, dict) else value).encode()
                path.parent.mkdir(exist_ok=True, parents=True)
                path.write_bytes(data)
                return sha256(data).hexdigest()

            meta = dict(self.meta, primary="run", parent="parent", checkpoint="checkpoint",
                        checkpoint_sha256=sha256(b"summary").hexdigest())
            inputs = {}
            for name in ("parent", "trial"):
                inputs[name+"/linked.json"] = write(root/"linked"/name/"linked.json", self.manifest)
                inputs[name+"/vmlinux"] = "v"
            ctrl = dict(compiler_sha256="cc-hash", flags=[], matching_exports=7)
            meta["inputs"] = {"trial": dict(ctrl, pins=inputs)}
            prior = [dict(r, status="open" if p else "linked-verified") for p, r in self.base.items()]
            reports = {"functions.tsv": "checkpoint-hash"}
            for name, rows in (("objects-parent.tsv", [self.obj]), ("functions-parent.tsv", prior)):
                reports[name] = write(report/name, cr.cp.tsv(rows, list(rows[0])))
            pins = {}
            tsv = scout/"trial.tsv"
            for file, data in ((tsv, cr.cp.tsv(self.delta, list(self.delta[0]))), (scout/"trial.json", meta)):
                pins[file.relative_to(dev.reports).as_posix()] = write(file, data)
            write(scout.parent/"queue.json", dict(checkpoint="checkpoint", summary=meta["checkpoint_sha256"],
                                                  inputs=pins))
            summary = dict(device="dev", run="run", stock_sha256="s", reports=reports, inputs=inputs,
                           linked_controls=[dict(ctrl, run="parent", verified=1)])
            args = dev, "run", "checkpoint", "parent", ["trial"], output
            with patch.object(cr.corpus_delta, "read", return_value=({"summary.json": b"summary"},
                                                                      summary, self.base)):
                result = cr.run(*args)
                self.assertEqual(result["projected_builtin"], 4)
                self.assertEqual(cr.run(*args, check=True), result)
                for name in ("json", "tsv", "md"):
                    self.assertTrue((output/("compiler-regressions."+name)).is_file())
                md = output/"compiler-regressions.md"
                md.write_bytes(b"stale")
                with self.assertRaisesRegex(ConfigError, "stale corpus"):
                    cr.run(*args, check=True)
                self.assertEqual(md.read_bytes(), b"stale")
                for file in (tsv, scout/"trial.json", report/"functions-parent.tsv",
                             report/"objects-parent.tsv", root/"linked/trial/linked.json"):
                    old = file.read_bytes()
                    file.write_bytes(b"unreviewed")
                    with self.assertRaisesRegex(ConfigError, "changed report or manifest"):
                        cr.run(*args)
                    file.write_bytes(old)


if __name__ == "__main__":
    unittest.main()

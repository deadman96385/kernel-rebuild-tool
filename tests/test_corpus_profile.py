"""Deterministic function census and conservative evidence accounting."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_profile as profile
from krlib.config import ConfigError


def image(symbols, data=None):
    return profile.Image(data or bytes(4*len(symbols)),
                         (0xc0008000, [(i*4, "t", n) for i, n in enumerate(symbols)]))


class Census(unittest.TestCase):
    def test_controls_merge_in_configured_order_and_credit_a_site_once(self):
        dev = SimpleNamespace(raw={"corpus": {"linked_controls": {"base": ["z", "a"]}}})
        names = profile.control_names(dev, "base")
        self.assertEqual(names, ["z", "a"])
        primary = image(["callback", "end"])
        control = image(["callback", "end"])
        control.rows[0]["object_status"] = "agree/agree"
        profile.credit(control.rows[0], "linked-verified", "probe.c", "kbuild")
        def result():
            return dict(compiler_sha256="cc", flags=[]), 1, {}, control.rows, [], [], {}, {}
        _, details, _ = profile.control_runs(dev, "base", primary, [], [], {}, {},
                                              {n: result for n in names})
        self.assertEqual([d["added"] for d in details], [1, 0])
        self.assertEqual(primary.rows[0]["linked_gain"], "z")
        self.assertEqual(primary.rows[0]["evidence"], "a/kbuild|z/kbuild")
        for bad in (["base"], ["z", "z"]):
            dev.raw["corpus"]["linked_controls"]["base"] = bad
            self.assertRaises(ConfigError, profile.control_names, dev, "base")
        for bad in (0, -1, True, 9, "2"):
            dev.raw["corpus"]["workers"] = bad
            self.assertRaisesRegex(ConfigError, "workers", profile.run, dev, "base")

    def test_only_one_diagnostic_literal_may_change(self):
        from krlib.corpus_diagnostics import changed_filename
        paths = {(b"/tree/a.h", b"/stock/a.h"): "a.h", (b"/tree/b.h", b"/stock/b.h"): "b.h"}

        def sample(first, second=b"/tree/b.h", code=b"code"):
            return code, {(0, 43): (("string", first),), (4, 44): (("string", first),),
                          (8, 43): (("string", second),), (12, 44): (("string", second),)}

        old = sample(b"/tree/a.h")
        self.assertEqual(changed_filename(old, sample(b"/stock/a.h"), paths), "a.h")
        for other in (old, sample(b"/stock/a.h", b"/stock/b.h"), sample(b"/stock/a.h", code=b"new"),
                      sample(b"/unknown/a.h"), (b"code", {}), (b"code", {**old[1], (0, 43): ()})):
            self.assertIsNone(changed_filename(old, other, paths))

    def test_filename_probe_requires_reviewed_command_and_private_output(self):
        from krlib.corpus_diagnostics import arguments
        raw = (b"cmd_a/b.o := kr-trial-cc -Wp,-MD,a/.b.o.d -O2 -DKBUILD_BASENAME='\"b\"' "
               b"-c -o a/.tmp_b.o /tree/a/b.c\n")
        source, obj = Path("/tree/a/b.c"), Path("a/b.o")
        pin = sha256(raw).hexdigest()
        self.assertEqual(arguments(raw, pin, source, obj), ["-iquote", "/tree/a", "-O2", '-DKBUILD_BASENAME="b"'])
        self.assertRaises(ConfigError, arguments, raw.replace(b"-O2", b"-Os"), pin, source, obj)
        for old in (b"a/.b.o.d", b".tmp_b.o", b"/tree/a/b.c", b"kr-trial-cc"):
            changed = raw.replace(old, b"unexpected")
            self.assertRaises(ConfigError, arguments, changed, sha256(changed).hexdigest(), source, obj)

    def test_control_must_preserve_build_identity_and_exports(self):
        info = dict(stock_sha256="stock", revision="rev", seed_sha256="seed", artifacts={".config": "cfg"})
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            first, other = Path(a), Path(b)
            rows = ["0x1\tx\tvmlinux\tEXPORT_SYMBOL\n", "0x2\ty\tvmlinux\tEXPORT_SYMBOL\n"]
            (first/"Module.symvers").write_text("".join(rows))
            path = other/"Module.symvers"
            path.write_text("".join(reversed(rows)))
            self.assertEqual(profile.check_control(first, other, info, info), 2)
            for key in info:
                changed = {key: {".config": "different"} if key == "artifacts" else "different"}
                self.assertRaises(ConfigError, profile.check_control, first, other, info, {**info, **changed})
            for text in (rows[0], "".join(rows).replace("0x2", "0x3"), "".join(rows+[rows[0]]),
                         "".join(rows).replace("EXPORT_SYMBOL", "EXPORT_SYMBOL_GPL")):
                path.write_text(text)
                with self.assertRaisesRegex(ConfigError, "exports differ"):
                    profile.check_control(first, other, info, info)

    def test_linked_control_union_preserves_original_verdict(self):
        baseline = image(["old", "new", "shared", "partial", "end"]).rows
        trial = {p: dict(r) for p, r in baseline.items()}
        for rows, offsets in ((baseline, [0, 8]), (trial, [4, 8, 12])):
            for offset in offsets:
                rows[offset]["object_status"] = "agree/agree"
                profile.credit(rows[offset], "linked-verified", "probe.c", "kbuild")
        profile.credit(baseline[12], "object-verified", "isolated.c", "object")
        baseline[4]["object_status"] = "target-diff/agree"
        stats = profile.combine(baseline, trial, "other")
        self.assertEqual(stats, dict(verified=3, added=1, primary_only=1, control_only=2, strengthened=1))
        self.assertEqual(baseline[4]["object_status"], "target-diff/agree")
        self.assertEqual(baseline[4]["linked_gain"], "other")
        self.assertEqual(baseline[8]["evidence"], "kbuild|other/kbuild")
        self.assertNotIn("linked_gain", baseline[12])
        self.assertEqual(baseline[0]["evidence"], "kbuild")
        self.assertEqual(profile.counts(list(baseline.values()))["verified"], 4)

    def test_linked_control_rejects_incomplete_evidence(self):
        for field, value in (("object_status", "agree/unresolved"), ("source", ""),
                             ("size", 8), ("symbol", "unrelated"), ("evidence", "name-only")):
            baseline = image(["read", "end"]).rows
            other = {p: dict(r) for p, r in baseline.items()}
            other[0].update(status="linked-verified", source="read.c", evidence="kbuild",
                            object_status="agree/agree")
            other[0][field] = value
            self.assertRaises(ConfigError, profile.combine, baseline, other, "control")

    def test_aliases_ambiguity_and_final_unbounded(self):
        im = profile.Image(bytes(20), (100, [(0, "t", "bar"), (0, "t", "alias"), (0, "D", "data"),
                                             (4, "t", "local"), (8, "t", "local"), (12, "T", "end")]))
        rows = list(im.rows.values())
        self.assertEqual([r["size"] for r in rows], [4, 4, 4, 0])
        self.assertEqual(profile.counts(rows)["status"], {"ambiguous": 3, "unbounded": 1})
        self.assertEqual(profile.counts(rows)["aliases"], 1)
        self.assertRaises(ConfigError, profile.credit, rows[0], "linked-verified", "x.c", "alias")
        span = dict(offset=8, size=4, sha256=sha256(bytes(4)).hexdigest())
        match = im.validate("local", span)
        profile.credit(match, "object-verified", "x.c", "trial")
        self.assertEqual([r["status"] for r in rows][1:3], ["ambiguous", "object-verified"])
        self.assertRaises(ConfigError, im.validate, "bar", span)
        self.assertRaises(ConfigError, im.validate, "local", dict(span, sha256="wrong"))

    def test_body_evidence_beats_name_and_raw_span(self):
        symbols = ["a", "b", "c", "d", "e", "end"]
        im = image(symbols)
        donor = image(symbols, bytes(4)+b"abcd"+bytes(16))
        profile.similarities(im, donor)
        obj = ("drivers/test.c", (bytes(4), {}))
        bad = ("drivers/other.c", (bytes(4), {(0, 999): [("external", "callee", 0)]}))
        profile.compare_objects(im, donor, {"a": [obj], "b": [obj], "c": [obj, obj], "d": [bad]})
        rows = list(im.rows.values())
        self.assertEqual([r["status"] for r in rows], ["linked-verified", *(["open"]*4), "unbounded"])
        self.assertEqual(rows[1]["object_status"], "agree/code-diff")
        self.assertEqual(rows[2]["object_status"], "ambiguous")
        self.assertEqual(rows[3]["object_status"], "unresolved/unresolved")
        self.assertEqual(rows[4]["donor"], "identical")
        profile.credit(rows[0], "isolated-verified", "generated.c", "helper")
        profile.credit(rows[0], "object-verified", "trial.c", "other")
        self.assertEqual(profile.counts(rows)["verified"], 1)
        self.assertEqual(rows[0]["source"], "drivers/test.c")
        self.assertEqual(rows[0]["evidence"], "helper|kbuild|other")

    def test_whole_units_include_unmapped_and_duplicate_candidates(self):
        im = image(["one", "two", "last"])
        units = [dict(source=s) for s in ("a.c", "b.c", "c.c", "empty.c")]
        a, b, c = [(s, (bytes(4), {})) for s in ("a.c", "b.c", "c.c")]
        candidates = {"one": [a], "two": [b], "absent": [b], "repeated": [c, c]}
        profile.compare_objects(im, image(["one", "two", "last"]), candidates)
        hit = profile.summarize_units(im, candidates, units)
        self.assertEqual([r["source"] for r in hit], ["a.c"])
        self.assertEqual([r["remaining"] for r in units], [0, 1, 2, 0])
        self.assertEqual(units[-1]["review"], "no functions")

    def test_init_data_anchors_affect_ranking_only(self):
        names = ["_einittext", "sensor_exit", "__arch_info_begin", "__pv_table_end", "__event_trace",
                 "__setup_start", "__initcall_start", "__initcall_sensor", "__initcall_end",
                 "__initramfs_size", "other"]
        im = image(names)
        profile.similarities(im, image(["different"]))
        before = profile.counts(list(im.rows.values()))
        self.assertTrue(profile.classify_metadata(im))
        rows = list(im.rows.values())
        self.assertEqual(profile.counts(rows), before)
        self.assertEqual(profile.gaps(rows)[0]["remaining"], 2)
        self.assertEqual(im.rows[4]["section"], "kallsyms")
        self.assertEqual(im.rows[16]["section"], "likely-init-data")
        self.assertIsNone(profile.classify_metadata(image(names[1:])))
        self.assertIsNone(profile.classify_metadata(image(names[::-1])))
        self.assertIsNone(profile.classify_metadata(image(names+["__initcall_start"])))

    def test_module_sections_and_stock_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            module = root/"test.ko"
            subprocess.run(["clang", "--target=arm-linux-gnueabihf", "-c", "-x", "c", "-ffunction-sections",
                            "-o", str(module), "-"], check=True, input=(
                                b"int fn(void) {return 2;}\nint alt(void) __attribute__((alias(\"fn\")));\n"
                                b"int second(void){return 3;}\n"))
            dev = SimpleNamespace(stock=root, reports=root)
            (root/"modules.tsv").write_text("file\tsha256\ntest.ko\t"+profile.build.digest(module)+"\n")
            rows = list(profile.module_rows(dev, {}))
            self.assertEqual(len(rows), 2)
            self.assertEqual(profile.counts(rows)["aliases"], 1)
            self.assertEqual(len({r["section"] for r in rows}), 2)
            self.assertEqual({r["offset"] for r in rows}, {0})
            module.write_bytes(b"changed")
            with self.assertRaises(ConfigError):
                list(profile.module_rows(dev, {}))

    def test_different_gains_cannot_replace_an_agreement(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            rows = list(image(["one", "two", "last"]).rows.values())
            profile.credit(rows[0], "object-verified", "file.c", "source")
            raw = profile.tsv(rows, profile.FIELDS)
            report = dict(stock_sha256="stock", inputs={"modules.tsv": "mods"},
                          reports={"functions.tsv": sha256(raw.encode()).hexdigest()})
            profile.save(folder, {"functions.tsv": raw, "summary.json": json.dumps(report)}, False)
            profile.credit(rows[1], "linked-verified", "two.c", "kbuild")
            for status in ("open", "isolated-verified"):
                rows[0]["status"] = status
                self.assertRaises(ConfigError, profile.preserve, folder, report, rows)
            rows[0]["status"] = "linked-verified"
            profile.preserve(folder, report, rows)
            self.assertRaises(ConfigError, profile.preserve, folder, dict(report, stock_sha256="changed"), rows)
            rows[0]["offset"] += 4
            self.assertRaises(ConfigError, profile.preserve, folder, report, rows)

    def test_archive_and_replay_bindings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dev = SimpleNamespace(work=root)
            profile.save(root, {"source.c": "C\n"}, False)
            archive = dict(archive=tmp, artifacts={"source.c": profile.build.digest(root/"source.c")},
                           repeated_builds=2)
            profile.validate_trial(dev, archive)
            profile.save(root, {"source.c": "C\n"}, True)
            self.assertRaises(ConfigError, profile.save, root, {"source.c": "Q\n"}, True)
            self.assertEqual((root/"source.c").read_text(), "C\n")
            (root/"source.c").write_text("different")
            self.assertRaises(ConfigError, profile.validate_trial, dev, archive)


if __name__ == "__main__":
    unittest.main()

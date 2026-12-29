"""The local and branch proofs must both survive an independent split build."""
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import local_branches as lb
from krlib.config import ConfigError


def words(*items):
    return struct.pack("<"+"I"*len(items), *items)


def branch(high, dest, off):
    return high << 24 | (((dest-off-8)//4) & 0xffffff)


def image(dest, pointer, high=0xeb, n=4):
    at = 8
    data = words(0xe3000000 | pointer, 0xe3400000, branch(high, dest, at),
                 branch(0xea, 40, 12))+bytes(40)
    symbols = [(0, "t", "caller"), (16, "t", "gap"), (dest, "t", "callee"),
               (dest+n, "t", "gap2"), (40, "t", "same"), (44, "D", "end")]
    return lb.cp.Image(data, (0, symbols))


def fixture(high=0xeb, kind=28):
    images = image(32, 48, high), image(24, 52, high)
    local = ("__trace_printk_fmt", 0, 12)
    refs = {(0, 43): (local,), (4, 44): (local,)}
    raw = words(0xe3000000, 0xe3400000, branch(high, 24, 8), branch(0xea, 40, 12)), refs
    fresh = (words(0xe3000000, 0xe3400000, high << 24, 0xea000000),
             {**refs, (8, kind): (("function", "callee", -8),), (12, 29): (("function", "same", -8),)})
    entries = dict(caller=(0, 16), callee=(24, 4), same=(40, 4))
    tag = ([0], {0: {"$a"}})
    maps = {".text."+n: tag for n in entries}
    functions = {(sec, sec[6:]): [(0, entries[sec[6:]][1])] for sec in maps}
    sections = {sec: (bytes(entries[sec[6:]][1]), {}) for sec in maps}
    sections[".text.caller"] = fresh
    split = SimpleNamespace(functions=functions, sections=sections,
                            bodies=lambda: {(".text.caller", "caller"): fresh})
    return dict(name="caller", body=raw, fresh=fresh, changed=[(8, "callee")], entries=entries,
                images=images, split=split, mapping=tag, maps=maps)


class LocalBranches(unittest.TestCase):
    def test_split_callback_needs_both_exact_entries_and_each_half(self):
        def case():
            kwargs = fixture()
            del kwargs["changed"]
            for key, ref in [("body", (".text", 0, 24)), ("fresh", (".text.callee", 0, 0))]:
                for p, k in ((0, 43), (4, 44)):
                    kwargs[key][1][p, k] = (ref,)
            return kwargs
        original, split, sites = lb.split_callbacks(**case())
        self.assertEqual([r["kind"] for r in sites], [43, 44])
        self.assertEqual(split[1][4, 44], original[1][4, 44])
        self.assertEqual(split[1][0, 43], (("external", "callee", 0),))
        for ref in ((".text.same", 0, 0), (".text.callee", 0, 4), (".text.callee", 1, 0)):
            kwargs = case()
            kwargs["fresh"][1][4, 44] = (ref,)
            with self.assertRaises(ConfigError):
                lb.split_callbacks(**kwargs)
        kwargs = case()
        kwargs["split"].functions[".text.callee", "alias"] = [(0, 4)]
        with self.assertRaises(ConfigError):
            lb.split_callbacks(**kwargs)
        kwargs = case()
        kwargs["images"][0].bases["callee"] = ("t", 8)
        with self.assertRaises(ConfigError):
            lb.split_callbacks(**kwargs)

    def test_bad_inventory_rejected_before_commands(self):
        with self.assertRaises(ConfigError):
            lb.probe(None, "trial", "bad", None, "", [], linked_pin="unused")

    def test_filter_is_not_a_verdict(self):
        left, right = fixture()["images"]
        self.assertTrue(lb.possible((left, right), "caller", 16))
        self.assertFalse(lb.possible((left, left), "caller", 16))
        self.assertFalse(lb.possible((left, right), "caller", 12))
        self.assertFalse(lb.possible((left, image(24, 52, n=8)), "caller", 16))
        left.data = words(0xe1a00000)+left.data[4:]
        self.assertFalse(lb.possible((left, right), "caller", 16))

    def test_all_predicates_link_bits_and_relocation_kinds(self):
        for condition in range(15):
            for link in (0, 1):
                high = condition << 4 | 10 | link
                kind = 28 if high == 0xeb else 29
                calls = lb.complete(**fixture(high, kind))
                self.assertEqual([c["target"] for c in calls], ["callee", "same"])
                self.assertEqual(calls[0]["condition"], condition)
                self.assertEqual(calls[0]["link"], bool(link))
                self.assertFalse(lb.complete(**fixture(high, 57-kind)))
        for high in (0xfa, 0xfb, 0xe1):
            self.assertFalse(lb.complete(**fixture(high, 29)))

    def test_reject_changed_and_unchanged_call_drift(self):
        for pos, mask in ((11, 16), (11, 1), (15, 1)):
            case = fixture()
            data = bytearray(case["fresh"][0])
            data[pos] ^= mask
            case["fresh"] = bytes(data), case["fresh"][1]
            self.assertFalse(lb.complete(**case))
        for target in (("function", "callee", -8), ("function", "same", 0), ("external", "same", -8)):
            case = fixture()
            case["fresh"][1][12, 29] = (target,)
            self.assertFalse(lb.complete(**case))
        for data in (dict(changed=[]), dict(changed=[(12, "same")]),
                     dict(mapping=([0], {0: {"$d"}})),
                     dict(images=(image(32, 48, n=8), image(24, 52))),
                     dict(images=(image(32, 48), image(24, 52, high=0xea)))):
            self.assertFalse(lb.complete(**{**fixture(), **data}))

    def test_split_entry_extent_mapping_and_original_relocations(self):
        case = fixture()
        case["maps"][".text.same"] = ([0], {0: {"$t"}})
        self.assertFalse(lb.complete(**case))
        case = fixture()
        case["split"].functions[".text.callee", "callee"] = [(0, 8)]
        self.assertFalse(lb.complete(**case))
        case = fixture()
        del case["fresh"][1][4, 44]
        self.assertFalse(lb.complete(**case))
        case = fixture()
        case["images"][0].addresses["callee"].add(8)
        self.assertFalse(lb.complete(**case))

    def test_independent_bindings_and_two_complete_comparisons(self):
        case = fixture()
        images = case["images"]
        local, = case["body"][1][0, 43]
        label = "private"
        locations = {"stock": {label: {48}}, "linked": {label: {52}}}
        resolved = {local: (label, 4)}, locations, {}
        with (patch.object(lb.kernel_trial, "layout", return_value={local: ("trace", 4)}),
              patch.object(lb.corpus_locals, "resolve", return_value=resolved) as resolver,
              patch.object(lb, "Module", return_value=case["split"]),
              patch.object(lb, "mappings", return_value=case["maps"])):
            before, maps = lb.bind("original", {"caller": case["body"]}, images, {}, {})
            body, evidence = before["caller"]
            self.assertEqual(images[1].compare("caller", body, maps[1]), "agree")
            self.assertNotEqual(images[1].compare("caller", body, maps[0]), "agree")
            self.assertNotIn(label, images[0].addresses)
            verdict = lb.driver.compare_body(images[0].data, 0, images[0].spans["caller"], body, maps[0])
            self.assertEqual(verdict["word_offsets"], [8])
            prepared = case["entries"], case["mapping"], {"caller": (body, evidence, verdict, case["changed"])}
            passed = lb.verify("split", prepared, images, {}, {})
            self.assertEqual(passed["caller"]["changed"], [8])
            self.assertEqual(len(passed["caller"]["calls"]), 2)
            self.assertEqual([c.args[0] for c in resolver.call_args_list], ["original", "split"])
            resolver.return_value = {}, locations, {}
            self.assertFalse(lb.verify("split", prepared, images, {}, {}))
            resolver.return_value = resolved
            locations["linked"][label] = {48}
            self.assertFalse(lb.verify("split", prepared, images, {}, {}))


    def test_changed_rebuild_never_reaches_verifier(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root/"tmp").mkdir()
            (root/"out/kernel").mkdir(parents=True)
            (root/"out/kernel/.x.o.cmd").write_bytes(b"cmd")
            dev = SimpleNamespace(work=root)
            unit = dict(object="x.o", source="x.c", object_sha256="obj", source_sha256="src",
                        command_sha256="cmd")
            outputs = iter([b"first", b"different"])

            def build(argv, **kwargs):
                self.assertIn("-ffunction-sections", argv)
                dest = Path(argv[-2])
                self.assertTrue(dest.is_relative_to(root/"tmp"))
                self.assertFalse(dest.exists())
                dest.write_bytes(next(outputs))
                return SimpleNamespace(returncode=0, stderr=b"")

            with (patch.object(lb.cp, "checked_file"), patch.object(lb, "plan", return_value=True),
                  patch.object(lb.corpus_diagnostics, "arguments", return_value=[]),
                  patch.object(lb.subprocess, "run", side_effect=build) as cc,
                  patch.object(lb, "verify") as verifier):
                with self.assertRaisesRegex(ConfigError, "split build changed"):
                    lb.attempt(dev, root, {"compiler": "cc"}, (), unit, ["caller"], {}, {})
                self.assertEqual(cc.call_count, 2)
                verifier.assert_not_called()
            self.assertFalse(list((root/"tmp").iterdir()))

    def test_snapshot_is_read_only_and_check_rejects_tampering(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            report = root/"reports/corpus/main"
            report.mkdir(parents=True)
            objects = report/"objects-trial.tsv"
            objects.write_bytes(b"reviewed inventory")
            pin = lb.build.digest(objects)
            image = root/"stock"
            image.write_bytes(b"stock")
            dev = SimpleNamespace(work=root, reports=root/"reports", stock_kernel=image, name="d",
                                  raw={"corpus": {"branch_trials": {"main": {"trial": pin}}}})
            row = dict(scope="builtin", image="kernel", section="kallsyms", offset="0", size="16",
                       symbol="caller", aliases="", status="open", object_status="code-diff/agree")
            before = {0: row.copy(), 16: dict(row, offset="16", status="linked-verified")}
            trial = report/"functions-trial.tsv"
            trial.write_text(lb.cp.tsv([row, dict(row, offset="16"), dict(row, symbol="other")], list(row)))
            summary = dict(device="d", run="main", linked_controls=[{"run": "trial"}],
                           stock_sha256=lb.build.digest(image), inputs={"trial/linked.json": "linked"},
                           reports={objects.name: pin, trial.name: lb.build.digest(trial)})
            snapshot = {"summary.json": b"snapshot"}, summary, before
            with (patch.object(lb.corpus_delta, "read", return_value=snapshot),
                  patch.object(lb.stock, "kernel_bytes"), patch.object(lb.cp, "Image"),
                  patch.object(lb, "probe", return_value=dict(units={}, agreements={})) as replay):
                args = dev, "main", "point", "trial"
                self.assertEqual(lb.run(*args)["candidates"], 1)
                self.assertEqual(replay.call_args.args[-1], [row])
                self.assertEqual(before[0], row)
                dest = report/"scouts/point/local-branches-trial.json"
                lb.run(*args, check=True)
                dest.write_bytes(b"stale")
                with self.assertRaisesRegex(ConfigError, "stale corpus report"):
                    lb.run(*args, check=True)
                self.assertEqual(dest.read_bytes(), b"stale")
                objects.write_bytes(b"changed")
                with self.assertRaisesRegex(ConfigError, "changed input"):
                    lb.run(*args)


if __name__ == "__main__":
    unittest.main()

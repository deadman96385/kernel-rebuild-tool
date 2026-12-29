"""Private ARM functions, data and source ownership after FILE symbols are stripped."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_modules, corpus_profile, module_bodies, module_locals


class PrivateModules(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.stock = self.build("stock", stripped=True)

    def build(self, folder, *, stripped=False, changed=False, different=False, reverse=False):
        directory = self.root/folder
        directory.mkdir()
        objects = []
        for name, number in (("left", 5), ("right", 32)):
            src = directory/(name+".c")
            obj = src.with_suffix(".o")
            text = ('static const char meta[] __attribute__((used,section(".modinfo"))) = "name=sample";'
                    if name == "left" else "")
            src.write_text(text + f"""
            static int __attribute__((used)) head_{name}(void) {{ return 9; }}
            static int begin_{name} __attribute__((used)) = 1;
            static volatile int state = {number+int(changed and name=="right")};
            static int read_state(void) {{ return state + {int(different and name=="right")}; }}
            static int end_{name} __attribute__((used)) = 2;
            int (*ops_{name})(void) = read_state;
            int (*get_{name}(void))(void) {{ return read_state; }}
            int *anchor_{name}(void) {{ return &begin_{name}; }}
            """)
            subprocess.run(["clang", "--target=arm-linux-gnueabihf", "-O2", "-marm", "-fno-pic",
                            "-ffreestanding", "-c", src, "-o", obj], check=True)
            objects.append(obj)
        path = directory/"sample.ko"
        if reverse:
            objects.reverse()
        subprocess.run(["ld.lld", "-r", *objects, "-o", path], check=True)
        if stripped:
            subprocess.run(["arm-linux-gnueabihf-objcopy", "--strip-debug", path], check=True)
        return path

    def compare(self, path, sources=("src/left.c", "src/right.c")):
        rows = list(corpus_profile.module_locations(self.stock, "sample.ko"))
        owners = {(".text", "read_state"): list(sources)}
        report = corpus_modules.compare_rows(rows, self.stock, path, "sample", owners, "fixture",
                                             corpus_profile.credit)
        return report, [r for r in rows if r["symbol"] == "read_state"]

    def test_file_records_only_needed_in_rebuild(self):
        a = module_bodies.Index(self.stock, "sample")
        self.assertFalse(a.locals.files)
        report, rows = self.compare(self.build("ok"))
        self.assertEqual([r["source"] for r in rows], ["src/left.c", "src/right.c"])
        self.assertEqual([r["status"] for r in rows], ["object-verified"]*2)
        self.assertEqual(set(report["tables"]), {"state@left.c", "state@right.c"})
        self.assertNotEqual(report["tables"]["state@left.c"]["normalized"],
                            report["tables"]["state@right.c"]["normalized"])
        self.assertEqual(report["private_symbols"]["read_state@right.c"]["occurrence"], 2)

    def test_section_order_proof_requires_both_isolated_endpoints(self):
        # Place a function between the data symbols in only one ELF symbol table.
        # The physical order of the initialized objects is independent of that move.
        a = module_bodies.Index(self.stock, "sample")
        b = module_bodies.Index(self.build("section"), "sample")
        def move(index, name, before):
            rows = index.locals.rows
            item = next(r for r in rows if r.name == name)
            rows.remove(item)
            rows.insert(next(i for i, r in enumerate(rows) if r.name == before), item)
        move(a, "head_left", "end_left")
        move(b, "head_left", "begin_left")
        def proofs():
            return [proof for x, y, proof in module_locals.pairs(a, b)
                    if y.name == "state" and y.unit == "left.c"]
        result, = proofs()
        self.assertEqual(result["order"], "section")
        self.assertTrue(all(r[1] == ".data" for r in result["interval"]))
        for index, name in [(a, result["before"]), (b, result["after"])]:
            item = next(r for r in index.locals.rows if r.name == name)
            index.locals.starts[item.section, item.start] += 1
            self.assertFalse(proofs())
            index.locals.starts[item.section, item.start] -= 1

    def test_reject_changed_data_or_code_without_losing_other_body(self):
        for flag in ("changed", "different"):
            with self.subTest(change=flag):
                report, rows = self.compare(self.build(flag, **{flag: True}))
                self.assertEqual(rows[0]["status"], "object-verified")
                self.assertFalse(rows[1]["status"].endswith("-verified"))
                other, = [r for r in report["functions"] if r.get("private") == "read_state@right.c"]
                self.assertNotEqual(other["status"], "agree")

    def test_reject_reordered_units_or_nonunique_inputs(self):
        for folder, kwargs in (("reverse", dict(reverse=True)), ("stripped", dict(stripped=True))):
            report, rows = self.compare(self.build(folder, **kwargs))
            self.assertFalse(report["private_symbols"])
            self.assertTrue(all(r["status"] == "ambiguous" for r in rows))
        _, rows = self.compare(self.build("repeated"), ["a/right.c", "b/right.c"])
        self.assertTrue(all(r["status"] == "ambiguous" for r in rows))

    def test_broken_anchor_and_changed_relocation(self):
        from dataclasses import replace
        a = module_bodies.Index(self.stock, "sample")
        b = module_bodies.Index(self.build("trial"), "sample")
        i = next(i for i, r in enumerate(b.locals.rows) if r.name == "head_left")
        b.locals.rows[i] = replace(b.locals.rows[i], size=12, section=".init.text")
        bindings = module_locals.bind(a, b)
        self.assertNotIn("read_state@left.c", bindings)
        key = ".text", "read_state@right.c"
        self.assertEqual(module_bodies.verify(a, b, key)["status"], "agree")
        site = next(k for k in b.addresses if k[1] == bindings[key[1]]["trial"])
        del b.addresses[site]
        self.assertEqual(module_bodies.verify(a, b, key)["status"], "unresolved")

    def test_later_trial_can_resolve_an_ambiguous_primary(self):
        confirmed, rows = self.compare(self.build("resolved"))
        unbound, raw = self.compare(self.build("unknown", stripped=True))
        original = [dict(r) for r in raw]
        for comparison in (unbound, confirmed):
            comparison["module"]["status"] = "code-diff"
        unbound["counts"]["agree"] = 4
        corpus_modules.merge_trials(original, [("control", unbound, raw), ("alternate", confirmed, rows)],
                                    corpus_profile.credit)
        self.assertTrue(unbound["primary"])
        self.assertEqual(confirmed["added"], 2)
        self.assertEqual([r["source"] for r in original], ["src/left.c", "src/right.c"])

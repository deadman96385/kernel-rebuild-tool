from collections import Counter
import importlib.util
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest import mock

from krlib import source_versions
from krlib.source_versions import minus, naming, owners, run, scan, score, tokens
from krlib.file_versions import Bench, beside, collect, contents, grafts, history, related
from krlib.config import ConfigError
from tests.test_arm64_aligned import RET, adrp, kernel, ldr, words

CAPSTONE = importlib.util.find_spec("capstone") is not None


class Score(unittest.TestCase):
    base = {"f": Counter(a=2, b=1), "g": Counter(c=1)}

    def result(self, version, want):
        rows, total = score(self.base, version, want)
        return {n: r[0] for n, r in rows.items()}, total

    def test_every_verdict(self):
        want = {"f": {"b": -1, "x": 1}, "g": {}}
        for version, state, total in ((dict(self.base, f=Counter(a=2, x=1)), "explained", 0),
                                      (dict(self.base, f=Counter(a=2)), "closer", 1),
                                      (self.base, "no effect", 2),
                                      (dict(self.base, f=Counter(a=3, b=1)), "wrong", 3)):
            with self.subTest(state):
                self.assertEqual(self.result(version, want), ({"f": state}, total))

    def test_a_change_of_a_matching_function_counts_against_a_version(self):
        states, total = self.result({"f": Counter(a=2, x=1), "g": Counter(d=1)}, {"f": {"b": -1, "x": 1}, "g": {}})
        self.assertEqual((states, total), ({"f": "explained", "g": "breaks"}, 2))

    def test_an_inlined_function_is_never_explained(self):
        self.assertEqual(self.result({"g": self.base["g"]}, {"f": {"b": -1}, "g": {}}), ({"f": "gone"}, 1))

    def test_minus_keeps_both_directions(self):
        self.assertEqual(minus(Counter(a=2, b=1), Counter(b=3, c=1)), {"a": 2, "b": -2, "c": -1})

    def test_names(self):
        self.assertEqual(naming(b"a text", {"near"}, 5), "'a text'")
        self.assertEqual(naming(None, {"probe.12.cfi"}, 0), "probe")
        self.assertEqual(naming(None, {"far"}, 4096), "unnamed")


@unittest.skipUnless(CAPSTONE, "needs capstone")
class Tokens(unittest.TestCase):
    def test_registers_and_addresses_do_not_count(self):
        a = tokens(words(adrp(8, 0, 0x5000), ldr(9, 8, 16), RET), {})
        b = tokens(words(adrp(3, 0, 0x9000), ldr(4, 3, 16), RET), {})
        self.assertEqual(a, b)
        self.assertNotEqual(a, tokens(words(adrp(8, 0, 0x5000), ldr(9, 8, 24), RET), {}))

    def test_references_use_their_name(self):
        self.assertEqual(tokens(words(0x94000001), {0: "helper"}), {"bl <helper>": 1})

    def test_right_version_wins(self):
        """Stock reads another field. Only the version that makes the same change to its object explains it."""
        def built(field):
            return {"caller": tokens(words(ldr(9, 8, field), RET), {})}
        objects = {b"now": built(16), b"right": built(24), b"other": built(32), b"bad": "unknown type"}
        with TemporaryDirectory() as folder:
            Path(folder, "a.c").write_bytes(b"now")
            dev = SimpleNamespace(arch="arm64", base=Path(folder), out=Path(folder))
            bench = SimpleNamespace(original=Path(folder, "a.c"), judge=lambda v: (v[0], objects[v[1]]))
            with mock.patch.object(source_versions, "Bench", return_value=bench), \
                    mock.patch.object(source_versions.kernel_image, "pair", return_value=(kernel(field=24), kernel(shift=0x40))):
                want, _, start, results = run(dev, "a.c", [(n.decode(), n, None) for n in objects])
        self.assertEqual((list(want), start), (["caller"], 2))
        self.assertEqual({label: total for label, _, total in results}, {"now": 2, "right": 0, "other": 2, "bad": "unknown type"})
        self.assertEqual(results[1][1]["caller"][0], "explained")


class Graft(unittest.TestCase):
    ours = (b"#include <a.h>\nstatic int probe(int a);\n\nEXPORT(x)\n\nstatic int probe(int a,\n\t\t int b)\n{\n\tif (a) {\n\t\treturn 1;\n\t}\n"
            b"\treturn b;\n}\n\nint other(void)\n{\n\treturn probe(1, 2);\n}\n")

    def test_only_the_named_function_is_replaced(self):
        new = self.ours.replace(b"return b;", b"return 7;").replace(b"probe(1, 2)", b"probe(3, 4)")
        found = grafts(self.ours, [("v2", new, None), ("same", self.ours, None), ("v1", new, None)], ["probe", "missing"])
        self.assertEqual(grafts(self.ours, [("v3", self.ours.replace(b"return b;", b"return 7;"), None)], ["probe"]), [])
        self.assertEqual(found, [("v2 [only probe]", self.ours.replace(b"return b;", b"return 7;"), None)])

    def test_separate_changes_are_also_tried_alone(self):
        body = b"int f(void)\n{\n"+b"".join(b"\tstep(%d);\n" % n for n in range(20))+b"}\n"
        new = body.replace(b"step(2)", b"two()").replace(b"\tstep(15);\n", b"")
        found = grafts(body, [("v", new+b"int more;\n", None)], ["f"])
        self.assertEqual([label for label, _, _ in found], ["v [only f]", "v [only f, change 1 of 2]", "v [only f, change 2 of 2]"])
        self.assertEqual([text for _, text, _ in found],
                         [new, body.replace(b"step(2)", b"two()"), body.replace(b"\tstep(15);\n", b"")])

    def test_a_changed_head_is_taken_too(self):
        new = self.ours.replace(b"static int probe(int a,\n\t\t int b)", b"int probe(int a, int b)")
        (_, text, _), = grafts(self.ours, [("v", new+b"int more;\n", None)], ["probe"])
        self.assertEqual(text, new)


class Open(unittest.TestCase):
    def test_every_open_function_gets_one_row(self):
        names = ("fixed", "same", "moved", "chance", "order", "asm", "twice", "lonely", "broken")
        owner = {"fixed": ["d/a.o"], "same": ["d/a.o"], "moved": ["d/a.o"], "chance": ["d/a.o"], "order": ["d/a.o"], "asm": ["d/entry.o"],
                 "twice": ["d/a.o", "d/b.o"], "lonely": ["d/b.o"], "broken": ["d/c.o"]}
        good = ("v1", {"fixed": ("explained", 2, 0), "same": ("no effect", 1, 1)}, 1)
        chance = ("v2", {"chance": ("explained", 2, 0)}, 9)
        worse = ("v0", {"fixed": ("explained", 2, 0), "same": ("no effect", 1, 1), "x": ("breaks", 0, 5)}, 6)

        def judge(dev, source, *_, **__):
            if source == "d/c.c":
                raise ConfigError("the current file does not build")
            return {"fixed": {"a": 2}, "same": {"b": 1}, "chance": {"c": 2}}, {"fixed": ["helper"], "same": [], "chance": []}, 5, [
                worse, good, chance, ("old", {}, "no member x"), ("older", {}, "no member x")]
        with TemporaryDirectory() as folder:
            for name in ("a.c", "b.c", "c.c", "entry.S"):
                Path(folder, "d").mkdir(exist_ok=True)
                Path(folder, "d", name).touch()
            Path(folder, "arm64-functions.tsv").write_text(
                "symbol\tstatus\n"+"".join(f"{n}\tdifferent\n" for n in names)+"done\tsame\n")
            Path(folder, "arm64-patterns.tsv").write_text(
                "pattern\tnames\tdetail\nlines\tfixed moved chance\t23 too many\nnumber\tsame\tother\n")
            dev = SimpleNamespace(arch="arm64", base=Path(folder), out=Path(folder), reports=Path(folder))
            with mock.patch.object(source_versions, "owners", return_value=owner), \
                    mock.patch.object(source_versions, "run", judge), \
                    mock.patch.object(source_versions, "collect", lambda _, source, limit: ([] if source == "d/b.c" else [1]*4, 0)):
                rows = {r["function"]: r for r in scan(dev, ["repo"], report=lambda _: None)}
        self.assertEqual({n: r["result"] for n, r in rows.items()}, dict(
            fixed="explained", same="no effect", moved="line numbers", chance="line numbers", order="only registers or order", asm="assembly or unknown",
            twice="name in several files", lonely="no other version", broken="failed"))
        self.assertEqual((rows["fixed"]["version"], rows["fixed"]["total"], rows["fixed"]["helpers"]), ("v1", 1, "helper"))
        self.assertEqual((rows["same"]["failed"], rows["same"]["note"]), (2, "no member x"))
        self.assertNotIn("version", rows["same"])
        self.assertEqual(rows["moved"]["note"], "23 too many")

    def test_owners_are_read_again_only_after_a_new_build(self):
        listing = ("built-in.o:drivers/a.o: 0000 T probe\nbuilt-in.o:drivers/a.o: 0000 t helper.12.cfi\n"
                   "built-in.o:drivers/b.o: 0000 t helper\nbuilt-in.o:drivers/b.o:      U probe\n"
                   "built-in.o:drivers/b.o: 0000 d table\n")
        with TemporaryDirectory() as folder:
            Path(folder, "built-in.o").write_bytes(b"1")
            dev = SimpleNamespace(arch="arm64", out=Path(folder), reports=Path(folder, "reports"), environment=lambda: {"PATH": "/bin"})
            with mock.patch.object(source_versions.shutil, "which", return_value="/bin/llvm-nm"), \
                    mock.patch.object(source_versions.subprocess, "run", return_value=SimpleNamespace(stdout=listing)) as nm:
                found = owners(dev)
                self.assertEqual((dict(found), owners(dev)), (
                    {"probe": ["drivers/a.o"], "helper": ["drivers/a.o", "drivers/b.o"]}, found))
                self.assertEqual(nm.call_count, 1)
                Path(folder, "built-in.o").write_bytes(b"22")
                owners(dev)
                self.assertEqual(nm.call_count, 2)


@unittest.skipUnless(shutil.which("git"), "needs git")
class History(unittest.TestCase):
    def test_versions_are_distinct_and_newest_first(self):
        with TemporaryDirectory() as folder:
            def git(*args):
                subprocess.run(["git", "-C", folder, "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                               check=True, capture_output=True)
            git("init", "-q")
            Path(folder, "d").mkdir()
            Path(folder, "d/a.h").write_bytes(b"int h;\n")
            for text in (b"one", b"two", b"one", b"three"):
                Path(folder, "d/a.c").write_bytes(text)
                git("add", ".")
                git("commit", "-q", "-m", "set "+text.decode())
            found = history(folder, [], "d/a.c")
            self.assertEqual([label.split(" ", 2)[2] for label, _, _ in found], ["set three", "set one", "set two"])
            self.assertEqual(len(history(folder, ["--all"], "d/a.c", limit=2)), 2)
            self.assertEqual(beside(folder, found[0][2], "d/a.c"), [("a.h", b"int h;\n")])
            with self.assertRaises(ConfigError):
                history(folder, ["nosuchrev"], "d/a.c")
            # Another vendor keeps the file in another folder.
            versions, lost = collect([folder], "drivers/a.c", limit=2)
            self.assertEqual(([v[1] for v in versions], lost), ([b"three", b"one"], 0))
            self.assertTrue(versions[0][0].startswith("d/a.c "))
            self.assertEqual(versions[0][2][0](), [("a.h", b"int h;\n")])
            self.assertEqual(collect([folder], "none.c"), ([], 0))
            with self.assertRaises(ConfigError):
                contents(folder, "HEAD", ["d/a.h", "d/none.h"])
            # A version is named after its own commit, not after the merge that brought it in.
            git("checkout", "-q", "-b", "side", "HEAD~1")
            Path(folder, "d/a.c").write_bytes(b"side")
            git("commit", "-q", "-am", "set side")
            git("checkout", "-q", "-")
            git("merge", "-q", "-s", "ours", "--no-commit", "side")
            Path(folder, "d/a.c").write_bytes(b"side")
            git("commit", "-q", "-am", "merge side")
            self.assertEqual(history(folder, [], "d/a.c")[0][0].split(" ", 2)[2], "set side")
            git("symbolic-ref", "HEAD", "refs/heads/none")
            # Git leaves out "three", which the merge threw away.
            self.assertEqual([v[1] for v in collect([folder+"@--all"], "drivers/a.c")[0]], [b"side", b"one", b"two"])
            self.assertEqual(collect([folder+"@--all"], "none.c"), ([], 0))
            git("symbolic-ref", "HEAD", "refs/heads/side")
            git("reset", "-q", "--hard")
            # Headers in include/ belong to the file when they carry its name or that of its folder.
            for name in ("linux/a.h", "trace/events/d.h", "linux/big_a.h", "linux/abc.h", "linux/a.txt"):
                Path(folder, "include", name).parent.mkdir(parents=True, exist_ok=True)
                Path(folder, "include", name).write_bytes(b"x")
            git("add", ".")
            git("commit", "-q", "-m", "headers")
            self.assertEqual([n for n, _ in related(folder, "HEAD", "d/a.c")], ["a.h"])
            self.assertEqual([n for n, _ in related(folder, "HEAD", "drivers/big/abc.c")],
                             ["include/linux/abc.h", "include/linux/big_a.h"])


@unittest.skipUnless(shutil.which("gcc"), "needs gcc")
class Compile(unittest.TestCase):
    def test_versions_use_our_headers_first_and_leave_no_files(self):
        with TemporaryDirectory() as folder:
            tree, out, work = (Path(folder, n) for n in ("tree", "out", "work"))
            for p in (tree/"d", out/"d", work):
                p.mkdir(parents=True)
            source = tree/"d/a.c"
            source.write_text('#include "a.h"\nint v = OURS;\n')
            (tree/"d/a.h").write_text("#define OURS 1\n")
            (out/"d/.a.o.cmd").write_text(f"cmd_d/a.o := gcc -Wp,-MD,d/.a.o.d -c -o d/a.o {source}\n\nsource\n")
            bench = Bench([tree], out, "d/a.c", {"PATH": "/usr/bin:/bin"}, work)
            read = lambda obj: obj.read_bytes()[:4]
            own = [lambda: [("a.h", b"#define THEIRS 2\n")]]
            self.assertEqual(bench.attempt(("x", source.read_bytes(), own), read), ("x", b"\x7fELF"))
            theirs = b'#include "a.h"\nint v = THEIRS;\n'
            self.assertEqual(bench.attempt(("x", theirs, own), read), ("x [own headers]", b"\x7fELF"))
            # The third try also replaces headers in include/, before those of the kernel.
            shared = b'#include "a.h"\n#include <linux/a.h>\nint v = THEIRS+MORE;\n'
            more = own+[lambda: own[0]()+[("include/linux/a.h", b"#define MORE 1\n")]]
            self.assertEqual(bench.attempt(("x", shared, more), read), ("x [own headers and include]", b"\x7fELF"))
            # A header that a partial clone lacks ends the tries, not the scan.
            self.assertIn("THEIRS", bench.attempt(("x", theirs, [mock.Mock(side_effect=ConfigError("gone"))]), read)[1])
            label, error = bench.attempt(("x", theirs, None), read)
            self.assertIn("THEIRS", error)
            self.assertIn("NEITHER", bench.attempt(("x", b"int v = NEITHER;", own), read)[1])
            self.assertEqual(sorted(p.name for p in Path(folder).rglob("*") if p.is_file()), [".a.o.cmd", "a.c", "a.h"])


if __name__ == "__main__":
    unittest.main()

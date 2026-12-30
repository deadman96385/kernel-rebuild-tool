from collections import Counter
import importlib.util
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest import mock

from krlib import arm64_versions
from krlib.arm64_versions import beside, history, minus, naming, run, score, tokens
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
            dev = SimpleNamespace(base=Path(folder), out=Path(folder))
            bench = SimpleNamespace(build=lambda label, text, headers=(): objects[text])
            with mock.patch.object(arm64_versions, "Bench", return_value=bench), \
                    mock.patch.object(arm64_versions.arm64_image, "pair", return_value=(kernel(field=24), kernel(shift=0x40))):
                want, _, start, results = run(dev, "a.c", [(n.decode(), n, None) for n in objects])
        self.assertEqual((list(want), start), (["caller"], 2))
        self.assertEqual({label: total for label, _, total in results}, {"now": 2, "right": 0, "other": 2, "bad": "unknown type"})
        self.assertEqual(results[1][1]["caller"][0], "explained")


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


if __name__ == "__main__":
    unittest.main()

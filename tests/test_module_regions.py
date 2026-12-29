"""Diagnostic line regions are hypotheses, bounded by independent witnesses."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import module_regions as regions
from krlib.config import ConfigError


def witness(symbol, *pairs):
    values = [dict(offset=4*i, trial=n, stock=n+d) for i, (n, d) in enumerate(pairs)]
    return dict(symbol=symbol, values=values)


def source():
    return b"".join(b"void "+name+b"(void) {\n log(HERE(x));\n}\n"
                    for name in (b"fixed", b"early", b"a", b"b", b"middle", b"c", b"d", b"end"))


def witnesses():
    return [witness("a", (8, -1)), witness("b", (11, -1)),
            witness("c", (17, 2)), witness("d", (20, 2))]


class ModuleRegions(unittest.TestCase):
    def test_region_transitions_and_line_restoration(self):
        prefix = b'#line 1 "/build/kernel/audio.c"\n'
        rows = witnesses()+[witness("inline", (5, -1), (17, 2))]
        for start in (prefix, b""):
            data = start+source()
            fresh, proof = regions.infer(data, rows, {2, 14, 23, 91}, {b"HERE"}, bool(start))
            self.assertTrue(fresh.startswith(start))
            self.assertEqual(proof["protected"], [2, 14, 23])
            self.assertEqual([(v["start"], v["end"], v["delta"]) for v in proof["regions"]],
                             [(4, 13, -1), (16, 22, 2)])
            self.assertEqual(proof["mixed"], rows[-1:])
            markers = [line for line in fresh[len(start):].splitlines() if line.startswith(b"#line")]
            self.assertEqual(markers, [b"#line 3", b"#line 13", b"#line 18", b"#line 22"])
            self.assertEqual(b"".join(line for line in fresh[len(start):].splitlines(True)
                                      if not line.startswith(b"#line")), source())

    def test_protected_lines_and_unsupported_claims(self):
        a, b, c, d = witnesses()
        for group in ([a], [a, a], [a, witness("a", (11, -1))], [a, witness("b", (8, -1))],
                      [a, b, witness("c", (8, 2)), d], [a, b, witness("inline", (5, -1), (17, 2))],
                      [witness("invalid", (8, -8)), witness("zero", (11, -8))]):
            self.assertFalse(regions.infer(source(), group, set(), {b"HERE"}))
        self.assertFalse(regions.infer(source(), witnesses(), {8}, {b"HERE"}))
        self.assertFalse(regions.infer(source(), witnesses(), set(), set()))
        self.assertFalse(regions.infer(source(), witnesses(), set(), {b"HERE"}, mapped=True))

    def test_mask_comments_continuations_and_directives(self):
        header = b'#define HERE(x) "fmt" \\\n x, __LINE__\n/* #define BAD(x) __LINE__ */\n'
        names = regions.macros({"a.h": header, "other.c": b"#define OTHER(x) __LINE__"})
        self.assertEqual(names, {b"HERE"})
        data = b'/* HERE(x); */\n"__LINE__";\nlog(HERE(x),\n x);\nlog(__LINE__);\n'
        self.assertEqual(regions.diagnostics(regions.donor_functions.mask(data), names), {3, 4, 5})
        for tail in (b"#line 4\n", b"# 12\n", b"#if X\n", b"#endif\n",
                     b"#if __LINE__\n#endif\n"):
            self.assertFalse(regions.infer(source()+tail, witnesses(), set(), names))
        data = b"#if X\n"+source()+b"#endif\n#define X \\\n}\n"
        self.assertFalse(regions.boundaries(data, regions.donor_functions.mask(data)))

    def test_mixed_site_cannot_use_a_literal_pool(self):
        def body(x, y, marks=()):
            return SimpleNamespace(bodies={"key": (struct.pack("<II", 0xe3000000+x, 0xe3000000+y), {})},
                                   instructions=lambda key: marks)
        a, b = body(4, 19), body(5, 17)
        self.assertEqual(regions.module_lines.classify(a, b, "key")[0], "mixed-literals")
        self.assertEqual(regions.mixed(a, b, "key"), witness("inline", (5, -1), (17, 2))["values"])
        for marks in ([(0, "data")], None):
            self.assertFalse(regions.mixed(a, body(5, 17, marks), "key"))

    def test_probe_pins_inputs_and_does_not_mutate_control(self):
        files = {"audio.c": source(), "log.h": b"#define HERE(x) x, __LINE__\n"}
        src = "audio.c"
        digests = {k: sha256(v).hexdigest() for k, v in files.items()}
        info = dict(revision="r", compiler_sha256="cc", sources={"test": [src]}, flags=[], files=digests)
        rows = [dict(section=".text", symbol=n, sources=[src], status="code-diff") for n in ("a", "b")]
        rows.append(dict(section=".text", symbol="fixed", sources=[src], status="agree"))

        def index(numbers):
            bodies = {(".text", r["symbol"]): (struct.pack("<I", 0xe3000000+n)+bytes(4),
                      {(4, 43): (("string", b"line %d"),)}) for r, n in zip(rows, numbers)}
            return SimpleNamespace(bodies=bodies, instructions=lambda key: ())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            digest = sha256(b"pinned").hexdigest()
            (root/"test.ko").write_bytes(b"pinned")
            result = dict(stem="test", stock_sha256=digest, trial_sha256=digest, functions=rows)
            control = dict(info, archive=tmp, comparisons={"test.ko": result})
            old = deepcopy(control)
            dev = SimpleNamespace(stock=root)
            with patch.object(regions.module_bodies, "Index", side_effect=[index([7, 10, 2]), index([8, 11, 2])]):
                regions.probe(dev, files, info, control)
            self.assertEqual(control, old)
            self.assertEqual(info["line_probes"][src]["protected"], [2])
            self.assertEqual(info["files"][src], sha256(files[src]).hexdigest())
            self.assertIn(b"#line 6\n", files[src])
            with self.assertRaises(ConfigError):
                regions.probe(dev, files, info, control)
            with self.assertRaises(ConfigError):
                regions.probe(dev, files, old, control)
            (root/"test.ko").write_bytes(b"stale")
            with self.assertRaises(ConfigError):
                regions.probe(dev, dict(files, **{src: source()}), old, control)


if __name__ == "__main__":
    unittest.main()

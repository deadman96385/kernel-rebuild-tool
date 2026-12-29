"""Line inference is build input only. Reject ambiguous evidence."""
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_modules, module_lines
from krlib.config import ConfigError


def sample(name, line, delta):
    return dict(symbol=name, values=[dict(stock=line+delta, trial=line, offset=12)])


class LineTests(unittest.TestCase):
    def test_classification_is_limited_to_plain_a32_immediates(self):
        def body(word, maps=(), refs=None):
            return SimpleNamespace(bodies={"k": (struct.pack("<I", word), refs or {})},
                                   instructions=lambda k: maps)

        stock = body(0xe3012002)
        self.assertEqual(module_lines.classify(stock, body(0xe3a02a01), "k"),
                         ("uniform-literals", [dict(stock=4098, trial=4096, offset=0)]))
        for other in (body(0x13012001), body(0xe3013001), body(0xe3012001, [(0, "data")]),
                      body(0xe3012001, refs={(0, 43): ()}), body(0xe3012001, None)):
            self.assertFalse(module_lines.classify(stock, other, "k")[1])
        self.assertIsNone(module_lines.literal(0xe301f002))
        a, b = body(0), body(0)
        a.bodies["k"] = struct.pack("<II", 0xe3012002, 0xe3012003), {}
        b.bodies["k"] = struct.pack("<II", 0xe3012003, 0xe3012002), {}
        self.assertEqual(module_lines.classify(a, b, "k"), ("same-word-multiset", []))

    def test_consensus_excludes_separate_regions_and_rejects_overlap(self):
        a, b, c = sample("a", 120, 2), sample("b", 130, 2), sample("c", 90, -1)
        self.assertEqual(module_lines.consensus([c, a, b]), [a, b])
        self.assertFalse(module_lines.consensus([a, c]))
        self.assertFalse(module_lines.consensus([a, b, sample("d", 122, 1)]))

    def test_one_directive_before_the_first_include(self):
        src = b"/* header */\n#include <x.h>\nint a;\nint b;\n"
        prefix = b'#line 1 "/path/source.c"\n'
        a, b = sample("a", 3, -1), sample("b", 4, -1)
        for mapped, data in [(False, src), (True, prefix+src)]:
            result = module_lines.directive(data, [a, b], mapped)
            self.assertEqual(result, (data.index(b"#include"), 2, -1))
        for rows in ([a], [a, a], [a, sample("b", 3, -1)], [a, sample("b", 5, -1)],
                     [a, sample("b", 4, 1)], [sample("a", 3, -2), sample("b", 4, -2)]):
            self.assertIsNone(module_lines.directive(src, rows, False))
        for data in [src+b"#line 12\n", b"#ifdef FLAG\n"+src, prefix+src]:
            self.assertIsNone(module_lines.directive(data, [a, b], False))

    def test_full_compiler_line_control(self):
        sdk = dict(compiler_from="base", stage="sdk", units="all")
        recipes = dict(base=dict(donor="trial"), alternate=sdk)
        get = corpus_modules.line_control
        self.assertEqual(get(recipes, "alternate", {"sdk": {}}), dict(donor="trial", stage="sdk"))
        for bad in [dict(sdk, units=["one.c"]), dict(sdk, stage="other"),
                    dict(sdk, compiler_from="alternate"), dict(line_offsets_from="base")]:
            with self.assertRaises(ConfigError):
                get(dict(recipes, alternate=bad), "alternate", {"sdk": {}})

    def test_config_keeps_probes_independent(self):
        self.assertEqual(corpus_modules.probe_parent(dict(line_offsets_from="base")), "base")
        self.assertEqual(corpus_modules.probe_parent(dict(line_regions_from="base")), "base")
        self.assertRaises(ConfigError, corpus_modules.probe_parent,
                          dict(line_offsets_from="base", line_regions_from="base"))
        self.assertEqual(corpus_modules.probe_parent(dict(compiler_from="base", stage="group_init")), "base")
        from krlib.linked import GROUP_FLAGS
        from krlib.linked import SELECT_FLAGS
        args = ["base", *GROUP_FLAGS]
        sources = {"mod": ["one.c", "dir/two.c", "dir/three.c", "alt/three.c"]}
        self.assertEqual(corpus_modules.scope_flags(sources, ["dir/two.c"], args, ["base"]),
                         ["CFLAGS_two.o="+" ".join(GROUP_FLAGS)])
        self.assertEqual(corpus_modules.scope_flags(sources, ["one.c"], list(SELECT_FLAGS), []),
                         ["CFLAGS_one.o=-mllvm -keep-power-select"])
        from krlib.linked import RELEASE_FLAGS
        opts = list(SELECT_FLAGS + RELEASE_FLAGS)
        self.assertEqual(corpus_modules.scope_flags(sources, ["one.c"], opts, []),
                         ["CFLAGS_one.o=-mllvm -keep-power-select -mllvm -sched-store-release"])
        self.assertRaises(ConfigError, corpus_modules.scope_flags, sources, ["one.c"], list(RELEASE_FLAGS), [])
        for selected in ([], ["missing.c"], ["dir/three.c"], ["one.c", "one.c"]):
            self.assertRaises(ConfigError, corpus_modules.scope_flags, sources, selected, args, ["base"])
        self.assertRaises(ConfigError, corpus_modules.scope_flags, sources, ["one.c"], args+["-w"], ["base"])
        self.assertRaises(ConfigError, corpus_modules.probe_parent,
                          dict(compiler_from="base", stage="group_init", header="file.h"))
        self.assertIsNone(corpus_modules.probe_parent(dict(donor="sample")))
        self.assertRaises(ConfigError, corpus_modules.probe_parent,
                          dict(line_offsets_from="base", emit_missing_from="base"))

"""Line evidence must be source-backed and independent of relocation layout."""
from types import SimpleNamespace
import struct
import unittest

from krlib import diagnostic_sites as diag
from krlib.config import ConfigError


PREAMBLE = (b'#ifdef __GENKSYMS__\n#define KR_DIAGNOSTIC_UNIT __BASE_FILE__\n#else\n'
            b'#define KR_DIAGNOSTIC_UNIT "/build/kernel/device.c"\n#endif\n#line 1 KR_DIAGNOSTIC_UNIT\n')


def words(*values):
    return struct.pack("<"+"I"*len(values), *values)


def movw(line):
    return 0xe3001000 | (line & 4095) | ((line & 0xf000) << 4)


class LineSources(unittest.TestCase):
    def test_logical_source_and_invocation_boundaries(self):
        code = b"""#define binder_lock(p) _binder_lock(p, __LINE__)
binder_lock(proc);
WARN((flags & MASK),
     "state=%d", flags);
if (WARN_ON_ONCE(!arg)) return;
pr_err("failed at %s:%d",
       __func__, __LINE__);
"""
        sites = diag.source_sites(PREAMBLE+code)
        self.assertEqual(sites, diag.source_sites(code.decode()))
        self.assertEqual(sites[2]["macro"], "binder_lock")
        self.assertEqual(sites[4], dict(macro="WARN", line=4, start=3, end=5))
        self.assertEqual(sites[5]["macro"], "WARN_ON_ONCE")
        self.assertEqual(sites[7], dict(macro="pr_err", line=7, start=6, end=8))
        self.assertNotIn(6, sites)
        self.assertRaises(ConfigError, diag.source_sites, b'#line 5 "other.c"\n'+code)
        self.assertRaises(ConfigError, diag.source_sites, PREAMBLE.replace(b"#line 1", b"#line 2")+code)

    def test_header_macro_requires_direct_line_and_balanced_invocation(self):
        header = (b'#define IPAERR(fmt, args...) \\\n'
                  b' do { pr_err(fmt, __LINE__, ##args); } while (0)\n'
                  b'#define MDSS_XLOG(...) mdss_xlog(__func__, __LINE__, __VA_ARGS__)\n')
        code = (b'IPAERR("bad",\n  nested(1, 2),\n  x);\n'
                b'MDSS_XLOG(ctrl->ndx, term);\nIPAERR("unfinished",\n')
        self.assertFalse(diag.source_sites(code))
        sites = diag.source_sites(code, {"device.h": header})
        self.assertEqual(set(sites), {1, 3, 4})
        self.assertEqual(sites[3]["macro"], "IPAERR")
        self.assertEqual(sites[4]["macro"], "MDSS_XLOG")
        self.assertFalse(diag.source_sites(code, [header, header]))

    def test_excludes_comments_strings_definitions_and_unrelated_lines(self):
        code = b"""/* WARN_ON(1); */
#define LOG(x) printk("__LINE__")
LOG(arg);
char *p = "WARN_ON(arg)";
int n = __LINE__;
pr_err("__LINE__");
WARN_ON(1); WARN_ON(0);
#define NOTE(n) log(n, __LINE__)
#undef NOTE
NOTE(x);
#if 0
WARN_ON(a);
#ifdef TRACE
WARN_ON(b);
#endif
#endif
"""
        self.assertEqual(diag.source_sites(code), {})


class LineWords(unittest.TestCase):
    def inspect(self, original, stock, offsets, *, refs=None, marks=None, holdout=False, symbol="fn"):
        code = words(*original)
        module = SimpleNamespace(machine="EM_ARM", functions={(".text", symbol): [(8, len(code))]},
                                 sections={".text": (bytes(8)+code, refs or {})})
        sites = diag.source_sites(b"\n"*250+b"WARN_ON(a);\nWARN_ON(b);\nWARN_ON(c);\n")
        return diag.inspect(module, symbol, words(*stock), offsets, sites,
                            marks=marks or ([0], {0: {"$a"}}), holdout=holdout)

    def test_mov_movw_both_directions_and_rotated_immediate(self):
        result = self.inspect([0xe3a010fb, movw(252), movw(253)], [movw(255), 0xe3a01c01, movw(257)], [0, 4, 8])
        self.assertEqual(result["status"], "candidate")
        self.assertEqual([(s["operation"], s["stock_operation"], s["delta"]) for s in result["changed"]],
                         [("mov", "movw", 4), ("movw", "mov", 4), ("movw", "movw", 4)])
        self.assertEqual(diag._move(movw(5912)), (14, 1, "movw", 5912))
        self.assertEqual(diag._move(movw(5912) & 0x0fffffff), (0, 1, "movw", 5912))

    def test_reject_non_line_instruction_register_flags_condition_and_type(self):
        for donor, stock in ((movw(4), movw(6)), (movw(251), movw(253) ^ 0x1000),
                             (movw(251), movw(253) ^ 0x10000000), (0xe3b010fb, 0xe3b010fd),
                             (0xe3a0fffb, 0xe3a0fffd), (0xe3a0d0fb, 0xe3a0d0fd),
                             (0xe28010fb, 0xe28010fd), (movw(251), 0xe3a010fb)):
            with self.subTest(donor=hex(donor), stock=hex(stock)):
                self.assertEqual(self.inspect([donor], [stock], [0])["status"], "rejected")

    def test_mapping_relocations_and_incomplete_offsets(self):
        pair = [movw(251)], [movw(253)]
        for regions in ({8: {"$d"}}, {8: {"$t"}}, {8: {"$a", "$d"}}, {8: {"$a"}, 10: {"$d"}}, {12: {"$a"}}):
            self.assertEqual(self.inspect(*pair, [0], marks=(sorted(regions), regions))["status"], "rejected")
        for pos in (7, 8, 9):
            self.assertEqual(self.inspect(*pair, [0], refs={(pos, 43): (1,)})["status"], "rejected")
        for offsets in ([], [-4], [0, 0], [2], [4]):
            self.assertEqual(self.inspect(*pair, offsets)["status"], "rejected")
        self.assertEqual(self.inspect(*pair, [], refs={(8, 43): (1,)})["unchanged"], [])

    def test_half_open_ranges_holdouts_and_unchanged_conflict(self):
        a = self.inspect([movw(251), movw(251)], [movw(253), movw(253)], [0, 4], symbol="a")
        b = self.inspect([movw(252)], [movw(254)], [0], symbol="b")
        c = self.inspect([movw(253)], [movw(255)], [0], symbol="c", holdout=True)
        stable = diag.assess([c, b, a], 251, 254, 2)
        self.assertEqual(stable, diag.assess([a, b, c], 251, 254, 2))
        self.assertEqual(stable["status"], "supported")
        self.assertEqual(stable["distinct_lines"], 2)
        self.assertEqual(len(stable["holdouts"]), 1)
        self.assertEqual(diag.assess([a, c], 251, 254, 2)["status"], "single-site")
        self.assertEqual(diag.assess([c], 251, 254, 2)["status"], "unsupported")
        unchanged = self.inspect([movw(251)], [movw(251)], [], symbol="keep")
        self.assertEqual(diag.assess([a, b, unchanged], 251, 253, 2)["status"], "conflict")
        self.assertEqual(diag.assess([a, b, unchanged], 252, 253, 2)["status"], "single-site")
        self.assertEqual(diag.assess([a, b], 251, 253, -2)["status"], "conflict")
        a["changed"][0]["start"] = 250
        self.assertEqual(diag.assess([a, b], 251, 253, 2)["status"], "conflict")
        self.assertRaises(ConfigError, diag.assess, [a], 251, 254, 0)

"""Negative controls for source adaptation, layout drift and BSS linking."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import source_port as port, state_anchor, state_link
from krlib.config import ConfigError


def words(*values):
    return struct.pack("<"+"I"*len(values), *values)


class SourcePort(unittest.TestCase):
    def test_case_boundaries_and_header(self):
        old = b"case BUS:\n    old();\n    break;\ncase NEXT:\n    tail();\n"
        new = old.replace(b"old()", b"spi()").replace(b"tail()", b"other()")
        expected = old.replace(b"old()", b"spi()")
        self.assertEqual(port.port_cases(old*2, new*2, "BUS", ["NEXT"]*2), expected*2)
        for wrong in (new+new, new.replace(b"NEXT", b"END"), new.replace(b"spi();", b"}"),
                      new.replace(b"spi();", b"#else")):
            with self.assertRaises(ConfigError):
                port.port_cases(old, wrong, "BUS", ["NEXT"])
        a, b = b"int start(int x);\n", b"int transfer(int x);\n"
        self.assertEqual(port.prototype(a, b, "transfer", "start"), b+a)
        with self.assertRaises(ConfigError):
            port.prototype(a, b+b, "transfer", "start")
        anchor = "    dev->support = ENABLE;"
        source = b"one\n"+anchor.encode()+b"\n"
        self.assertEqual(port.assignment_tail(source, source+b"two", anchor), source+b"two")
        with self.assertRaises(ConfigError):
            port.assignment_tail(source, source*2, anchor)

    def test_fields(self):
        header = b"struct sample {\n    int x;\n    int count;\n    int extra;\n};\n"
        self.assertEqual(port.trim_fields(header, "sample", ["extra"]), header.replace(b"    int extra;\n", b""))
        for names in ([], ["x", "extra"], ["count", "count"], ["missing"]):
            with self.assertRaises(ConfigError):
                port.trim_fields(header, "sample", names)
        for other in (header*2, header.replace(b"int extra", b"int *extra")):
            with self.assertRaises(ConfigError):
                port.trim_fields(other, "sample", ["extra"])
        dump = "    0 | struct sample\n  0 |   int x\n  4 |   int count\n   | [sizeof=8, align=4]\n"
        result = port.parse_layout(dump, "sample")
        self.assertEqual(result["fields"], {"x": 0, "count": 4})
        self.assertTrue(result["all_int"])
        self.assertFalse(port.parse_layout(dump.replace("int x", "char x"), "sample")["all_int"])

    def test_count_witness_cannot_cross_branches_or_clobbers(self):
        # mov r0,#3 / add r2,r7,#16 / str r0,[r7,#4]
        def find(*middle):
            return port.count_stores(words(0xe3a00003, 0xe2872010, *middle, 0xe5870004), 4, 16)
        self.assertEqual(find()[0]["count"], 3)
        for inst in (0xeb000000, 0xe1a00003, 0xe3a07000, 0x13a01000):
            self.assertFalse(find(inst))
        records = dict(sample=dict(fields={"count": 4, "data": 16}), alt=dict(size=12, all_int=True))
        cfg = dict(container="sample", count_field="count", union="data", initializer="init", alternatives=["alt"])
        rows = dict(init=dict(stock=dict(offset=0, size=12)))
        with self.assertRaisesRegex(ConfigError, "array counts"):
            port.verify_layout(cfg, records, records, words(0xe3a00004, 0xe2872010, 0xe5870004), rows)

    def test_displacement_evidence_has_strict_opcodes(self):
        row = dict(status="code-diff", different_words=1)
        before = words(0xe5910004)
        for after in (0xe5910008, 0xe5810008, 0xe5920008, 0xe5d10008):
            changes = port.offset_changes(row, before, words(after), {})
            self.assertEqual(bool(changes), after == 0xe5910008)
        self.assertFalse(port.offset_changes(row, before, words(0xe5910008), {(0, 43): ()}))
        self.assertEqual(row["status"], "code-diff")


class StateLink(unittest.TestCase):
    def test_adjacent_object_bounds(self):
        inputs = {"a": (4, 1, [(0, "flag", 1)]), "b": (4, 1, [(0, "key", 1)])}
        combined = 4, 13, [(0, "flag", 1), (4, "key", 1), (8, "pointer", 4), (12, "local", 1)]
        neighbor = 4, 5, [(0, "pointer", 4), (4, "local", 1)]
        table = [(off, "b", name) for off, name, _ in combined[2]]+[(16, "b", "next")]
        def measure(t=table, obj=combined, adj=neighbor):
            return state_link.placement(inputs, obj, t, 0x8000, neighbor=adj)
        records = measure()
        self.assertEqual(set(records), {"flag", "key"})
        self.assertEqual(records["key"]["alignment_gap"], 3)
        for bad in (table[:2]+[(8, "d", "pointer")]+table[3:],
                    table[:3]+[(13, "b", "local")]+table[4:],
                    table+[(24, "b", "pointer")], table[:-1]):
            with self.assertRaises(ConfigError):
                measure(t=bad)
        for adj in (None, (1, 5, neighbor[2]), (4, 5, [(0, "pointer", 4), (4, "other", 1)])):
            with self.assertRaises(ConfigError):
                measure(adj=adj)

    def test_dead_argument_proof(self):
        # Address 0x1234 in r2 followed by a direct call from 0x1010 to 0x1018.
        body = [0xe3012234, 0xe2800010, 0xe3402000, 0xe5843004, 0xeb000000]
        killed = [0xe3a01001, 0xe3a02000, 0xe12fff1e]
        def trace(seq=body, dest=killed, arg=2, target=0x1018):
            return state_anchor.unused_argument(words(*seq), 0x1000, [0, 8, 16], 0x1234, arg,
                                                target, words(*dest))
        self.assertEqual(trace(), 4)
        for pos, inst in ((0, 0xe3012235), (1, 0xe3a02000), (2, 0xe3402001),
                          (3, 0xe5842004), (3, 0xe5923000), (4, 0x1b000000), (4, 0xeb000001)):
            with self.assertRaises(ConfigError):
                trace(seq=body[:pos]+[inst]+body[pos+1:])
        for inst in (0xe5921000, 0xe1a01002, 0xe12fff1e, 0x13a02000):
            with self.assertRaises(ConfigError):
                trace(dest=[inst]+killed)
        with self.assertRaises(ConfigError):
            trace(seq=body+[0xeafffffb])
        with self.assertRaises(ConfigError):
            trace(arg=1)

    def test_whole_section_and_aliases(self):
        inputs = {"a": (1, 1, [(0, "flag", 1)]), "b": (4, 4, [(0, "counter", 4)])}
        combined = 4, 8, [(0, "flag", 1), (4, "counter", 4)]
        table = [(0, "b", "flag"), (4, "B", "counter"), (8, "b", "other")]
        rows = state_link.placement(inputs, combined, table, 0x8000)
        self.assertEqual(rows["flag"]["alignment_gap"], 3)
        for bad in (table+[(9, "b", "flag")], table[:1]+[(0, "b", "alias")]+table[1:],
                    table[:2]+[(9, "b", "other")], table[:1]+[(4, "r", "counter")]+table[2:]):
            with self.assertRaises(ConfigError):
                state_link.placement(inputs, combined, bad, 0x8000)
        with self.assertRaises(ConfigError):
            state_link.placement(inputs, (4, 8, [(0, "flag", 2), (4, "counter", 4)]), table, 0x8000)

    def test_access_width_and_call_target(self):
        # movw r0,#0x2000 / mov r1,#26 / movt r0,#0 / bl +0
        zero = [0xe3020000, 0xe3a0101a, 0xe3400000, 0xeb000000]
        def check(code, size):
            return state_link.accesses(words(*code), 0x1000, dict(init=dict(offset=0, size=4*len(code))),
                                       {"__memzero": {0x1014}},
                                       dict(item=dict(address=0x2000, size=size, alignment_gap=2)))
        self.assertEqual(check(zero, 26)["item"][0]["kind"], "zero")
        for i in range(4):
            bad = zero.copy()
            bad[i] ^= 1
            with self.assertRaises(ConfigError):
                check(bad, 26)
        byte = [0xe3020000, 0xe3400000, 0xe5d01000, 0xe3020000, 0xe3400000, 0xe5c01000]
        self.assertEqual(len(check(byte, 1)["item"]), 2)
        with self.assertRaises(ConfigError):
            check(byte[:-1]+[0xe5801000], 1)

    def test_both_objects_must_match(self):
        units = {"a.c": dict(functions=dict(init=dict(status="unresolved")))}
        evidence = dict(flag=[dict(kind="zero", function="init")])
        linked = dict(init=dict(comparison=dict(status="agree"), states=["flag"]))
        separate = deepcopy(linked)
        separate["init"]["comparison"]["status"] = "target-diff"
        with self.assertRaises(ConfigError):
            state_link.reconcile(linked, separate, units, evidence)
        self.assertEqual(units["a.c"]["functions"]["init"]["status"], "unresolved")
        state_link.reconcile(linked, linked, units, evidence)
        row = units["a.c"]["functions"]["init"]
        self.assertEqual(row["status"], "agree")
        self.assertEqual(row["original"]["status"], "unresolved")

"""Synthetic A32 default tracepoints. No kernel build, binaries or device required."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_profile, trace_descriptors as td
from krlib.config import ConfigError


KEY, STRING, CELL = (td.DESC, 0, 20), (td.NAMES, 0, 1), (td.PTRS, 0, 4)
LABEL = "__tracepoint_lamp"
SOURCE = "drivers/test/lamp.c"
ROW = dict(scope="builtin", image="kernel", section="kallsyms", symbol="lamp_update",
           aliases="", offset="0", size="12", source=SOURCE, status="open",
           object_status="unresolved/unresolved")
CODE = struct.pack("<III", 0xe3001000, 0xe3401000, 0xe12fff1e)


def fixture():
    entries = {KEY: (LABEL, 20), STRING: ("__tpstrtab_lamp", 5), CELL: ("__tracepoint_ptr_lamp", 4)}
    sections = {td.DESC: (bytearray(40), {(20, 2): (STRING,)}),
                td.NAMES: (bytearray(b"\0lamp\0"), {}),
                td.PTRS: (bytearray(8), {(4, 2): (KEY,)})}
    body = CODE, {(0, 43): (KEY,), (4, 44): (KEY,)}
    mod = SimpleNamespace(sections=sections, bodies=lambda: {(".text", ROW["symbol"]): body})
    return mod, entries, body


def image(control=False, mutate=None):
    # The two images use different base addresses, offsets and pointer table kinds.
    origin, delta, kind = (0xd0240000, 16, "D") if control else (0xc0008000, 0, "R")
    data = bytearray(192)
    table = [(0, "T", ROW["symbol"]), (12, "t", "after_call"), (24, kind, td.START),
             (28, kind.lower(), "__tracepoint_ptr_lamp"), (32, kind, td.STOP),
             (40, kind.lower(), "__tpstrtab_lamp"), (45, kind.lower(), "after_string"),
             (64, "D", LABEL), (84, "D", "after_desc")]
    table = [(pos+delta, k, n) for pos, k, n in table]
    data[40+delta:45+delta] = b"lamp\0"
    target = origin+64+delta
    struct.pack_into("<I", data, 28+delta, target)
    struct.pack_into("<I", data, 64+delta, origin+40+delta)
    data[delta:delta+12] = CODE
    for pos, imm in ((0, target & 65535), (4, target >> 16)):
        word, = struct.unpack_from("<I", data, pos+delta)
        struct.pack_into("<I", data, pos+delta, word | (imm & 4095) | (imm >> 12) << 16)
    if mutate:
        mutate(data, table)
    return td.Index(data, origin, sorted(table))


class Descriptors(unittest.TestCase):
    def setUp(self):
        self.mod, self.entries, self.body = fixture()
        self.pair = image(), image(True)

    def proof(self):
        return td.proof(self.mod, self.entries, KEY, self.pair)

    def compare(self, row=ROW):
        return td.compare(row, self.body, self.mod, self.entries, self.pair)

    def test_complete_graph_and_caller(self):
        before = deepcopy(self.body)
        verdict, result = self.compare()
        self.assertEqual(verdict, "agree")
        self.assertEqual(result["stock"]["checked_targets"], [LABEL])
        self.assertEqual(result["linked"]["checked_targets"], [LABEL])
        self.assertEqual(result["descriptors"][0]["stock"], dict(descriptor=64, cell=28, string=40))
        self.assertEqual(result["linked_offset"], 16)
        self.assertEqual(result["descriptors"][0]["linked"], dict(descriptor=80, cell=44, string=56))
        self.assertEqual(before, self.body)

    def test_every_graph_byte_in_both_images(self):
        for which in range(2):
            for pos in (*range(28, 32), *range(40, 45), *range(64, 84)):
                with self.subTest(which=which, pos=pos):
                    self.pair[which].data[pos+16*which] ^= 1
                    self.assertIsNone(self.proof())
                    self.pair[which].data[pos+16*which] ^= 1

    def test_ambiguous_symbol_extent_or_wrong_case(self):
        for alias in ((28, "r", "alias"), (65, "D", "inside"), (120, "D", LABEL),
                      (122, "R", td.STOP), (123, "R", td.START), (44, "r", "short")):
            with self.subTest(alias=alias):
                self.pair = image(mutate=lambda data, table: table.append(alias)), image(True)
                self.assertIsNone(self.proof())
        for index, replaced in ((2, (26, "R", td.START)), (4, (28, "R", td.STOP)),
                                (4, (36, "D", td.STOP)), (7, (64, "d", LABEL)),
                                (3, (28, "R", "__tracepoint_ptr_lamp")),
                                (2, (16, "R", "no_table"))):
            with self.subTest(replaced=replaced):
                self.pair = image(mutate=lambda d, t: t.__setitem__(index, replaced)), image(True)
                self.assertIsNone(self.proof())
        self.pair = (image(),)
        self.assertIsNone(self.proof())

    def test_unsupported_object_forms(self):
        for sec, pos in ((td.NAMES, 5), (td.DESC, 20), (td.DESC, 28), (td.PTRS, 6)):
            self.mod.sections[sec][0][pos] ^= 1
            self.assertIsNone(self.proof())
            self.mod.sections[sec][0][pos] ^= 1
        for sec, key, value in ((td.DESC, (20, 2), (STRING, STRING)), (td.DESC, (20, 2), (CELL,)),
                                (td.DESC, (19, 2), (STRING,)), (td.DESC, (28, 2), (KEY,)),
                                (td.PTRS, (4, 2), ((td.DESC, 0, 24),)), (td.NAMES, (1, 2), (KEY,))):
            with self.subTest(sec=sec, key=key):
                self.mod = fixture()[0]
                self.mod.sections[sec][1][key] = value
                self.assertIsNone(self.proof())

    def test_wrong_object_identity(self):
        for loc, value in ((KEY, (LABEL, 16)), (STRING, ("__tpstrtab_lamp", 4)),
                           (CELL, ("__tracepoint_ptr_other", 4)), (KEY, ("__tracepoint_1", 20)),
                           ((td.DESC, 0, 16), ("overlap", 8)), ((td.DESC, 0, 0), (LABEL, 20))):
            self.entries = fixture()[1]
            self.entries[loc] = value
            self.assertIsNone(self.proof())
        for key in (CELL, KEY, STRING):
            self.entries = fixture()[1]
            self.entries.pop(key)
            self.assertIsNone(self.proof())

    def test_unproven_callers(self):
        self.assertEqual(self.compare(dict(ROW, offset=4))[0], "wrong-stock-site")
        for side in range(2):
            for pos, reason in ((0, "target-diff"), (8, "code-diff")):
                self.pair[side].data[pos+side*16] ^= 1
                verdict, result = self.compare()
                self.assertEqual(verdict.split("/")[side], reason)
                self.assertIsNone(result)
                self.pair[side].data[pos+side*16] ^= 1
        for refs in ({(0, 43): (KEY,)}, {(0, 43): (KEY, KEY)}, {(4, 43): (KEY,), (0, 44): (KEY,)},
                     {(0, 43): (KEY,), (4, 44): ((td.DESC, 0, 24),)}, {(0, 2): (KEY,)},
                     {(0, 43): (KEY,), (4, 44): (KEY,), (8, 2): ((".data", 0, 0),)}):
            self.body = CODE, refs
            self.assertIsNone(self.compare()[1])

    def test_selection_preserves_credit_and_rejects_conflicts(self):
        site = tuple(ROW[k] for k in td.corpus_delta.IDENTITY[:4])
        rows = {site: ROW}
        self.assertEqual(td.candidates(rows, [ROW], ()), {SOURCE: [ROW]})
        self.assertFalse(td.candidates(rows, [ROW], ["other.c"]))
        self.assertFalse(td.candidates({site: dict(ROW, status="linked-verified")}, [ROW], ()))
        self.assertFalse(td.candidates(rows, [dict(ROW, aliases="alias")], ()))
        self.assertFalse(td.candidates(rows, [dict(ROW, status="ambiguous")], ()))
        with self.assertRaises(ConfigError):
            td.candidates(rows, [ROW, ROW], ())
        with self.assertRaises(ConfigError):
            td.candidates(rows, [dict(ROW, symbol="other")], ())


class MixedTargets(unittest.TestCase):
    def setUp(self):
        self.key = (".data", 0, 0)
        self.row = dict(ROW, size=20)
        self.mod, self.entries, original = fixture()
        self.body = (original[0][:8]+struct.pack("<III", 0xe3002000, 0xe3402000, 0xe12fff1e),
                     {**original[1], (8, 43): (self.key,), (12, 44): (self.key,)})
        self.local = {self.key: ("switches", 4)}
        self.bases = self.local.copy()
        self.private = {"stock": {}, "linked": {}}

        def mixed(control):
            def populate(data, table):
                delta = 16 if control else 0
                origin = 0xd0240000 if control else 0xc0008000
                table[1] = delta+20, "t", "after_call"
                table.extend([(delta+104, "d", "switches"), (delta+108, "d", "after_data")])
                address = origin+delta+104
                for at, imm in ((8, address & 65535), (12, address >> 16)):
                    word, = struct.unpack_from("<I", self.body[0], at)
                    struct.pack_into("<I", data, delta+at, word | (imm & 4095) | (imm >> 12) << 16)
                data[delta+16:delta+20] = self.body[0][-4:]
            return image(control, mutate=populate)

        self.images = [mixed(False), mixed(True)]

    def check(self):
        ordinary = self.local, (self.bases, self.private, {self.key: dict(region=".data")})
        return td.compare_mixed(self.row, self.body, self.mod, self.entries, self.images, ordinary)

    def test_requires_two_independent_kinds_of_proof(self):
        original = td.compare(self.row, self.body, self.mod, self.entries, self.images)
        self.assertIsNone(original[1])
        status, evidence = self.check()
        self.assertEqual(status, "agree")
        self.assertEqual(evidence["locals"][0]["stock"], 0xc0008000+104)
        self.assertEqual(evidence["locals"][0]["linked"], 0xd0240000+120)
        self.assertEqual(evidence["stock"]["checked_targets"], [LABEL, "switches"])
        self.assertEqual(evidence["linked"]["checked_targets"], [LABEL, "switches"])
        self.assertEqual(original, td.compare(self.row, self.body, self.mod, self.entries, self.images))
        self.bases.clear()
        self.assertEqual(self.check(), ("no-ordinary-binding", None))

    def test_local_proofs_cannot_replace_descriptor(self):
        self.bases[KEY] = LABEL, 20
        self.local[KEY] = LABEL, 20
        self.assertEqual(self.check(), ("invalid-local", None))
        self.bases.pop(KEY)
        self.mod.sections[td.DESC][0][28] ^= 1
        self.assertEqual(self.check(), ("unsupported-descriptor", None))

    def test_reject_local_target_changes_in_each_image(self):
        for side in range(2):
            im = self.images[side]
            for at in (8, 12, 16):
                im.data[at+16*side] ^= 1
                self.assertIsNone(self.check()[1])
                im.data[at+16*side] ^= 1
        self.bases[self.key] = "switches", 8
        self.assertEqual(self.check(), ("invalid-local", None))

    def test_private_binding_does_not_leak_or_shadow(self):
        token = "\0local:switches"
        self.bases[self.key] = token, 4
        self.private["stock"][token] = {0xc0008000+104}
        self.assertIsNone(self.check()[1])
        self.private["linked"][token] = {0xd0240000+120}
        self.private["linked"][LABEL] = {0}
        self.assertEqual(self.check()[0], "agree")
        self.assertNotIn(token, self.images[0].addresses)
        self.assertNotIn(token, self.images[1].addresses)
        self.private["stock"][token].add(5)
        self.assertIsNone(self.check()[1])
        self.body[1][16, 28] = (("external", token, -8),)
        self.assertEqual(self.check(), ("shadowed-external", None))

    def test_no_plain_trace_caller_credit(self):
        self.body = fixture()[2]
        self.assertEqual(self.check(), ("no-ordinary-binding", None))


class TypedCaller(unittest.TestCase):
    def setUp(self):
        self.images, self.pairs = [], []
        self.name = ROW["symbol"]
        for delta in (0, 4):
            origin, data = 0x10000, bytes(32)
            symbols = [(delta, "t", self.name), (delta+12, "t", "next"), (40, "B", "__bss_start"),
                       (48+delta, "b", self.name), (52+delta, "b", "after"), (64, "B", "__bss_stop")]
            self.images.append(td.Index(data, origin, symbols))
            self.pairs.append(corpus_profile.Image(data, (origin, symbols)))
        self.layout = td.corpus_owners.Layout()
        self.layout.files.update(["lamp.c", "other.c"])
        self.layout.add("other.c", self.name, ".bss", 0x10000+52, 4, 1)
        self.layout.functions["lamp.c", self.name] = [(".text", 0x10004, 12)]
        self.layout.starts[".text", 0x10004] = 1
        self.entries = {(".text", 0, 32): (self.name, 12)}
        self.claims = td.corpus_owners.Claims()
        self.claims.files["lamp.c"] = 1
        self.claims[".text", 0, 32] = "lamp.c", self.name, 12

    def typed(self):
        return td.typed_caller(ROW, self.images, self.pairs, self.layout, {}, self.entries, self.claims)

    def test_type_scope_does_not_resolve_relocations(self):
        views, proof = self.typed()
        self.assertEqual(proof["stock"], dict(text=0x10000, bss=0x10030))
        self.assertEqual(views[0].sites[self.name], (0, "t", 12))
        self.assertNotIn(self.name, self.images[0].sites)
        self.assertEqual(views[0].addresses[self.name], {0x10000, 0x10030})
        self.layout.files["other.c"] += 1
        self.assertIsNone(self.typed())

    def test_reject_shadow_text_and_wrong_object(self):
        self.pairs[0].repeated_sites[self.name, 0x10030] = "t", 4
        self.assertIsNone(self.typed())
        self.pairs[0].repeated_sites[self.name, 0x10030] = "b", 4
        self.layout.starts[".text", 0x10004] += 1
        self.assertIsNone(self.typed())
        self.layout.starts[".text", 0x10004] -= 1
        self.layout.owners["other.c", self.name] = [(".bss", 0x10030, 4)]
        self.assertIsNone(self.typed())


class Replay(unittest.TestCase):
    def test_pins_both_sides_without_writing(self):
        mod, entries, _ = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dev = SimpleNamespace(work=root, reports=root, stock_kernel=root/"stock", arch="arm", name="test")
            trial, base = root/"linked/control", root/"corpus/start"
            out = trial/"out/kernel"

            def put(path, data):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
                return sha256(data).hexdigest()

            units = [dict(source=SOURCE, object="lamp.o", object_sha256=put(out/"lamp.o", b"object"),
                          command_sha256=put(out/".lamp.o.cmd", b"cmd"),
                          source_sha256=put(trial/"tree"/SOURCE, b"source"))]
            image_name = "arch/arm/boot/Image"
            artifacts = {"vmlinux": put(out/"vmlinux", b"elf"), image_name: put(out/image_name, b"linked")}
            manifest = dict(stock_sha256=put(dev.stock_kernel, b"stock"), artifacts=artifacts)
            inputs = {"control/linked.json": put(trial/"linked.json", json.dumps(manifest).encode()),
                      "control/vmlinux": artifacts["vmlinux"]}
            reports = {name: put(base/name, corpus_profile.tsv(data).encode())
                       for name, data in (("functions.tsv", [ROW]), ("functions-control.tsv", [ROW]),
                                          ("objects-control.tsv", units))}
            summary = dict(device="test", run="start", inputs=inputs, reports=reports,
                           overall=dict(verified=0, total=1), stock_sha256=manifest["stock_sha256"])
            put(base/"summary.json", json.dumps(summary).encode())
            before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
            pair = image(), image(True)
            with patch.object(td, "Module", return_value=mod), patch.object(td, "layout", return_value=entries), \
                    patch.object(td.stock, "kernel_bytes", return_value=b"stock"), \
                    patch.object(td.builtins, "symbol_table", return_value=(0, [])), \
                    patch.object(td, "Index", side_effect=lambda data, *_: pair[data == b"linked"]):
                result = td.replay(dev, "start", "control")
                self.assertEqual(result["verdicts"], {"agree": 1})
                self.assertEqual(before, {p: p.read_bytes() for p in root.rglob("*") if p.is_file()})
                for path, data in before.items():
                    if path.name == "summary.json":
                        continue
                    with self.subTest(path=path):
                        path.write_bytes(data+b"!")
                        with self.assertRaises(ConfigError):
                            td.replay(dev, "start", "control")
                        path.write_bytes(data)


if __name__ == "__main__":
    unittest.main()

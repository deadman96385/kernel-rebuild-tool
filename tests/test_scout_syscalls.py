"""Synthetic alias and reference checks, independent of any device or compiler."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import scout_syscalls as scout
from krlib.config import ConfigError

NAME, ALIAS = "SyS_lamp", "sys_lamp"
ROW = dict(scope="builtin", image="kernel", section="kallsyms", offset="0", size="8",
           symbol=NAME, aliases=ALIAS, status="ambiguous", object_status="ambiguous", source="")
PAIR = dict(symbol=NAME, alias=ALIAS, size=8, source="test/lamp.c", input_offset=16, slots=[1])
OWNER = dict(input_offset=16, size=8, weak_fallback=[])
KEY = (".data", 0, 12)
BASE = 0x10000


def image(code, delta=0):
    table = [(delta, "T", NAME), (delta, "T", ALIAS), (delta+8, "T", "next"),
             (32+2*delta, "T", "SyS_light"), (32+2*delta, "T", "sys_light"),
             (40+2*delta, "T", "last")]
    data = bytearray(128)
    data[delta:delta+len(code)] = code
    return scout.cp.Image(data, (BASE+delta, table))


def pair(code):
    images = (image(code), image(code, 8))
    return images, dict(PAIR, stock=images[0].spans[NAME], linked=images[1].spans[NAME])


class Aliases(unittest.TestCase):
    def test_exactly_one_pending_address(self):
        rows = {tuple(ROW[k] for k in scout.corpus_delta.IDENTITY[:4]): ROW}
        self.assertEqual(scout.pending(rows, [ROW]), {NAME: ROW})
        self.assertFalse(scout.pending(rows, [dict(ROW, aliases=ALIAS+"|third")]))
        self.assertFalse(scout.pending(rows, [dict(ROW, status="linked-verified")]))
        with self.assertRaises(ConfigError):
            scout.pending(rows, [ROW, ROW])
        with self.assertRaises(ConfigError):
            scout.pending(rows, [dict(ROW, size="12")])
        rows[next(iter(rows))] = dict(ROW, status="object-verified")
        self.assertFalse(scout.pending(rows, [ROW]))

    def test_scope_precedes_validation(self):
        unit = dict(source="test/lamp.c")
        verdicts = {}
        self.assertFalse(scout.select({NAME: OWNER}, unit, ["other.c"], [], verdicts))
        self.assertEqual(verdicts[NAME], "outside-source-selection")
        self.assertFalse(scout.select({NAME: OWNER}, unit, [], [NAME], verdicts))
        self.assertEqual(verdicts[NAME], "excluded-symbol")
        self.assertEqual(scout.select({NAME: OWNER}, unit, [], [], {}), {NAME: OWNER})

    def test_fallback_definition(self):
        text = "cond_syscall(sys_lamp);\n"
        weak = (34, 0, 1, 0, 8)
        ni = {"sys_ni_syscall": [(18, 0, 1, 0, 8)]}
        self.assertTrue(scout.weak_default(ALIAS, weak, ni, text))
        for bad in ((18, 0, 1, 0, 8), (34, 0, 1, 4, 8), (34, 0, 1, 0, 4), (34, 0, 2, 0, 8)):
            self.assertFalse(scout.weak_default(ALIAS, bad, ni, text))
        self.assertFalse(scout.weak_default(ALIAS, weak, {}, text))
        self.assertFalse(scout.weak_default(ALIAS, weak, ni, text*2))

    def test_conflicting_owners_and_digest(self):
        strong = (18, 0, 1, 16, 8)
        local = {NAME: [strong], ALIAS: [strong]}
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            units = []
            for obj in ("lamp", "other"):
                (folder/(obj+".o")).write_bytes(obj.encode())
                units.append(dict(object=obj+".o", source=obj+".c", object_sha256=sha256(obj.encode()).hexdigest()))

            def check(other):
                with patch.object(scout, "definitions", side_effect=[local, other]):
                    return scout.owners(units, folder, folder, {NAME: ROW})

            self.assertEqual(check({}), {0: {NAME: OWNER}})
            self.assertFalse(check(local))
            self.assertFalse(check({ALIAS: [(34, 0, 1, 0, 8)]}))
            units[1]["source"] = "lamp.c"
            self.assertFalse(check({}))
            (folder/"other.o").write_bytes(b"changed")
            with self.assertRaises(ConfigError):
                check({})

    def test_pair_requires_identical_references_and_spans(self):
        images, proof = pair(bytes(8))
        body = bytes(8), {}
        bodies = {(".text", NAME): body, (".text", ALIAS): body}
        self.assertEqual(scout.paired_body(ROW, proof, OWNER, bodies, images), body)
        for key, value in (("input_offset", 12), ("slots", []), ("stock", dict(proof["stock"], offset=8)),
                           ("linked", dict(proof["linked"], sha256="bad")), ("alias", "other")):
            self.assertIsNone(scout.paired_body(ROW, dict(proof, **{key: value}), OWNER, bodies, images))
        bodies[".text", ALIAS] = bytes(8), {(0, 43): (KEY,)}
        self.assertIsNone(scout.paired_body(ROW, proof, OWNER, bodies, images))
        self.assertEqual(images[0].compare(NAME, body), "ambiguous")

    def test_direct_requires_both_images(self):
        body = bytes(8), {}
        images, proof = pair(body[0])
        self.assertEqual(scout.verify(body, proof, images)[0], "direct")
        for i in range(2):
            images[i].data[i*8] = 1
            self.assertIsNone(scout.verify(body, proof, images)[1])
            images[i].data[i*8] = 0

    def test_private_bindings_are_independent_and_local(self):
        code = struct.pack("<II", 0xe3000000, 0xe3400000)
        body = code, {(0, 43): (KEY,), (4, 44): (KEY,)}
        left = image(struct.pack("<II", 0xe300000c, 0xe3400001))
        right = image(struct.pack("<II", 0xe3000014, 0xe3400001), 8)
        proof = dict(PAIR, stock=left.spans[NAME], linked=right.spans[NAME])
        private_name = "\0scope:lamp"
        private = {"stock": {private_name: {BASE+12}}, "linked": {private_name: {BASE+20}}}
        original = deepcopy((left.addresses, right.addresses))

        def verify():
            return scout.verify(body, proof, (left, right), entries={KEY: ("lamp", 4)},
                                bindings=({KEY: (private_name, 4)}, private, {}))

        verdict, evidence = verify()
        self.assertEqual(verdict, "locals")
        self.assertEqual(evidence["initial"]["stock"]["status"], "unresolved")
        self.assertEqual(evidence["resolved"]["linked"]["status"], "agree")
        self.assertEqual(original, (left.addresses, right.addresses))
        private["linked"][private_name] = {BASE+12}
        self.assertIsNone(verify()[1])
        private["linked"][private_name] = {BASE+20, BASE+12}
        self.assertIsNone(verify()[1])
        private["linked"].clear()
        self.assertIsNone(verify()[1])

    def test_same_object_call_requires_prior_proof_and_exact_relocation(self):
        left = image(struct.pack("<II", 0xea000006, 0))
        right = image(struct.pack("<II", 0xea000008, 0), 8)
        proof = dict(PAIR, stock=left.spans[NAME], linked=right.spans[NAME])
        name = "SyS_light"
        target = dict(symbol=name, source=PAIR["source"], input_offset=48, size=8,
                      stock=left.spans[name], linked=right.spans[name])
        body = struct.pack("<II", 0xea000000, 0), {(0, 29): ((".text", 0, 40),)}
        record = 29, name, 48, 8

        def follow(row=record, callee=target):
            return scout.follow(body, proof, (left, right), {16: row}, {name: callee})

        self.assertEqual(follow()["calls"][0]["target"], name)
        self.assertIsNone(follow(callee=None))
        self.assertIsNone(follow(callee=dict(target, source="another.c")))
        self.assertIsNone(follow(callee=dict(target, symbol=NAME)))
        for item in ((28, name, 48, 8), (29, name, 44, 8), (29, "sys_light", 48, 8), (29, name, 48, 4)):
            self.assertIsNone(follow(item))
        right.data[8] ^= 1
        self.assertIsNone(follow())


if __name__ == "__main__":
    unittest.main()

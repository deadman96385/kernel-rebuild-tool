"""Small independent controls for source migration and A32 callback evidence."""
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
from krlib import callback_stores as cb, source_adapt as ad, source_trial
from krlib.config import ConfigError, Donor


def words(*values):
    return struct.pack("<"+"I"*len(values), *values)


class Adapt(unittest.TestCase):
    rule = dict(names=["send"], order=[0, 2, 1], last=["false", "0"])
    delta = b"--- a/a.c\n+++ b/a.c\n@@ -1,2 +1,2 @@\n top\n-old\n+new\n"

    def test_backport_requires_the_pinned_failure_and_patch(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root/"port.patch").write_bytes(self.delta)
            cfg = dict(patch="port.patch", sha256=sha256(self.delta).hexdigest(), errors=["old API"])
            files = {"a.c": b"top\nold\n"}
            dev = SimpleNamespace(root=root)
            with patch.object(source_trial, "compile_sources") as compile_one:
                for failure in [None, ConfigError("a.c:2:4: error: different")]:
                    compile_one.side_effect = failure
                    with self.assertRaises(ConfigError):
                        source_trial.compatibility(dev, cfg, root, files, {})
                compile_one.side_effect = ConfigError("a.c:2:4: error: old API")
                with self.assertRaises(ConfigError):
                    source_trial.compatibility(dev, dict(cfg, sha256="wrong"), root, files, {})
                result = source_trial.compatibility(dev, cfg, root, files, {})
                self.assertEqual(result["errors"], cfg["errors"])
                self.assertEqual(files["a.c"], b"top\nnew\n")

    def test_calls(self):
        keep = b'// send(a,b,c,d)\n/* send( */ "send(a,b,c,d)"\nresend(a,b,c,flag);\n'
        src = b'p->send(cmd, sizeof(buf), get(i, "x,y"), false);'
        self.assertEqual(ad.migrate(keep+src, self.rule),
                         (keep+b'p->send(cmd, get(i, "x,y"), sizeof(buf));', {"send": 1}))

    def test_unreviewed_calls(self):
        for call in (b"send(x,y,z,flag)", b"send(x,y,z,1)", b"send(x,y,z,0", b"send(x,/*y*/,z,0)",
                     b"send(x,y,z,0,0)", b"send(x,y,send(x,y,z,0),0)", b"send(x,y,z],0)"):
            with self.assertRaises(ConfigError):
                ad.migrate(call, self.rule)
        for bad in ([1, 1, 0], [0, 1, 3], [0, True, 2]):
            with self.assertRaises(ConfigError):
                ad.migrate(b"send(x,y,z,0)", dict(self.rule, order=bad))

    def test_graft(self):
        args = dict(first="one", until="two", take_first="three", take_until="four")
        self.assertEqual(ad.graft(b"one\ntwo\n", b"three\nfour\n", args), b"three\ntwo\n")
        for bad in (b"one\none\ntwo\n", b"two\none\n", b"one\n"):
            with self.assertRaises(ConfigError):
                ad.graft(bad, b"three\nfour\n", args)

    def test_exact_patch(self):
        files = {"a.c": b"top\nold\n"}
        ad.apply_delta(files, self.delta)
        self.assertEqual(files["a.c"], b"top\nnew\n")
        for bad in (self.delta, self.delta.replace(b"a.c", b"../a.c"), self.delta[:-5],
                    self.delta.replace(b"+1,2", b"+2,2"), b""):
            with self.assertRaises(ConfigError):
                ad.apply_delta(dict(files), bad)

    def test_pins_and_call_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            dev = SimpleNamespace(root=Path(tmp), expand_path=lambda p: Path(tmp))
            (dev.root/"edit.patch").write_bytes(self.delta)
            cfg = dict(patch="edit.patch", sha256="wrong")
            with self.assertRaisesRegex(ConfigError, "digest"):
                ad.adapt(dev, cfg, {}, None)
            cfg.update(sha256=sha256(self.delta).hexdigest(), migrate=[
                dict(self.rule, counts={"a.c": {"send": 1}})])
            with self.assertRaisesRegex(ConfigError, "counts"):
                ad.adapt(dev, cfg, {"a.c": b"top\nold\n"}, None)
            donor = Donor(dev, dict(name="src", path=".", rev="abc"))
            with patch("krlib.config.git", return_value="def"), self.assertRaisesRegex(ConfigError, "pinned"):
                donor.check()

    def test_control(self):
        one = dict(stock_sha256="abc", functions={"a": dict(status="agree"), "b": dict(status="open")},
                   units={"unit": dict(tables={"t": dict(size=4, status="agree", checked_targets=["a"])})})
        two = deepcopy(one)
        two["units"]["other"] = two["units"].pop("unit")
        two["functions"]["b"]["status"] = "agree"
        self.assertEqual(ad.improvements(one, two), ["b"])
        for bad in (dict(two, stock_sha256="other"), dict(two, functions={}), dict(two, units={})):
            with self.assertRaises(ConfigError):
                ad.improvements(one, bad)
        two["units"]["other"]["tables"]["t"]["checked_targets"] = ["b"]
        with self.assertRaises(ConfigError):
            ad.improvements(one, two)

    def test_field_access(self):
        code = words(0xe5910004, 0xe59d0004, 0xe59f0004, 0xe5b10004, 0xe7910002)
        self.assertTrue(ad.witness(code, 0, "ldr", 4))
        for pos in (1, 4, 8, 12, 16, 20):
            self.assertFalse(ad.witness(code, pos, "ldr", 4))
        self.assertFalse(ad.witness(code, 0, "ldr", 8))
        self.assertFalse(ad.witness(code, 0, "str", 4))

    def test_keep_previous_bindings(self):
        previous = dict(bindings={"ops": dict(slots={"start": dict(offset=4, target="init")})})
        for bad in ({}, dict(bindings={"ops": dict(slots={"start": dict(offset=4, target="stop")})})):
            with self.assertRaisesRegex(ConfigError, "callback"):
                source_trial.preserve(previous, bad)

    def test_partial_link_pins_and_unit_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            tool = Path(tmp)/"linker"
            tool.write_bytes(b"test")
            cfg = dict(linker=str(tool), sha256="wrong", units=["a.c", "b.c"])
            with self.assertRaisesRegex(ConfigError, "digest"):
                source_trial.partial_link(cfg, {}, {}, {})
            cfg["sha256"] = sha256(b"test").hexdigest()
            objs = {"a.c": None, "b.c": None}
            for order in (["a.c"], ["a.c", "b.c", "b.c"], ["a.c", "extra.c"]):
                with self.assertRaisesRegex(ConfigError, "every source"):
                    source_trial.partial_link(dict(cfg, units=order), objs, objs, {})


class Assignments(unittest.TestCase):
    # MOVW/MOVT pairs for r0 and r1 interleaved, followed by a single table store.
    prefix = (0xe3000010, 0xe3001020, 0xe3400001, 0xe3401002)

    def decode(self, tail, refs=None):
        code = words(*self.prefix, *tail)
        def resolve(addr):
            return {0x10010: ("base", 0), 0x20020: ("function", "start")}[addr]
        return cb.stores(code, [0, len(code)], 12, resolve, refs)

    def test_stores(self):
        for instructions in [(0xe5801004,), (0xe9800002,), (0xe2802004, 0xe8820002)]:
            self.assertEqual(self.decode(instructions), {4: ("start", 12+4*len(instructions))})
        reloc = {(0, 43): (0x10010,), (4, 43): (0x20020,), (8, 44): (0x10010,), (12, 44): (0x20020,)}
        self.assertEqual(self.decode([0xe5801004], reloc), {4: ("start", 16)})
        reloc[12, 44] = (0x10010,)
        with self.assertRaises(ConfigError):
            self.decode([0xe5801004], reloc)

    def test_refuse_unknown_control_flow_and_registers(self):
        for tail in [(0x15801004,), (0xe5801004,)*2, (0xe580100c,), (0xe5801001,), (0xe5802004,),
                     (0xe5801004, 0xea000000), (0xe5a01004,), (0xe3a01000, 0xe5801004)]:
            with self.assertRaises(ConfigError):
                self.decode(tail)

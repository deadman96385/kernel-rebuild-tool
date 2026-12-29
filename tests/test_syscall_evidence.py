import copy
from hashlib import sha256
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_profile as cp, syscall_evidence as se, scout_queue
from krlib.config import ConfigError


class SyscallEvidence(unittest.TestCase):
    def setUp(self):
        self.data = b"01234567"
        self.entry = cp.location("builtin", "kernel", "kallsyms", 4, 4, ["SyS_x", "sys_x"], set())
        self.entry.update(object_status="ambiguous")
        self.image = SimpleNamespace(origin=0x8000, rows={4: self.entry}, data=self.data,
                                     addresses={n: {0x8004} for n in ("SyS_x", "sys_x")})
        self.image.validate = lambda n, span: cp.Image.validate(self.image, n, span)
        self.base = {("builtin", "kernel", "kallsyms", "4"): self.entry}
        self.span = dict(offset=4, size=4, sha256=sha256(self.data[4:]).hexdigest())
        self.calls = {"SyS_x": dict(**self.span, source="a.c", slot=0, alias="sys_x")}
        record = dict(symbol="SyS_x", alias="sys_x", slots=[0], stock=self.span, linked=self.span,
                      source="a.c", arity=1, line=10, size=4, unit=dict(source_sha256="pin", object="a.o"),
                      method="direct", checks=dict(initial={
                          side: dict(status="agree", size=4) for side in ("stock", "linked")}))
        self.reports = [dict(control=tag, run="r", checkpoint="c", sources=["a.c"], excluded_symbols=[],
                             inputs=dict(summary="summary", stock="stock", inventory="inventory",
                                         manifest=tag, vmlinux=tag, image=tag),
                             registration=dict(count=2, names=["sys_x", "sys_y"], stock="table"),
                             agreements=1, matches=[copy.deepcopy(record)]) for tag in ("a", "b")]

    def test_two_controls_one_site(self):
        self.assertEqual(list(se.paired(self.reports)), ["SyS_x"])
        self.assertEqual(len(se.queue(self.base, self.calls, "proof")), 1)
        with self.assertRaises(ConfigError):
            scout_queue.join(self.base, [self.entry])
        with self.assertRaises(ConfigError):
            cp.credit(self.entry, "linked-verified", "a.c", "unknown")
        previous = self.entry.copy()
        se.merge(self.image, self.calls, "proof")
        self.assertEqual(self.entry, dict(previous, status="linked-verified", source="a.c", evidence="proof"))
        with self.assertRaises(ConfigError):
            se.merge(self.image, self.calls, "proof")

    def test_control_drift(self):
        for key, bad in (("alias", "sys_y"), ("size", 8), ("slots", [1]), ("arity", 2),
                         ("source", "b.c"), ("line", 11), ("unit", dict(source_sha256="diff", object="a.o")),
                         ("stock", dict(self.span, sha256="bad"))):
            reports = copy.deepcopy(self.reports)
            reports[0]["matches"][0][key] = bad
            with self.subTest(key=key), self.assertRaises(ConfigError):
                se.paired(reports)
        for side in ("stock", "linked"):
            reports = copy.deepcopy(self.reports)
            reports[1]["matches"][0]["checks"]["initial"][side]["status"] = "unresolved"
            with self.assertRaises(ConfigError):
                se.paired(reports)
        with self.assertRaises(ConfigError):
            se.paired([self.reports[0]]*2)
        self.reports[0]["matches"] *= 2
        with self.assertRaises(ConfigError):
            se.paired(self.reports)

    def test_stock_identity(self):
        saved = self.entry.copy()
        for key, bad in (("aliases", "sys_x|third"), ("offset", 8), ("size", 8),
                         ("section", "text"), ("source", "b.c"), ("scope", "module")):
            self.entry[key] = bad
            with self.subTest(key=key), self.assertRaises(ConfigError):
                se.merge(self.image, self.calls, "proof")
            self.entry.update(saved)
        self.image.addresses["SyS_x"].add(0x800c)
        with self.assertRaises(ConfigError):
            se.merge(self.image, self.calls, "proof")
        self.image.addresses["SyS_x"].remove(0x800c)
        self.image.data = b"01234568"
        with self.assertRaises(ConfigError):
            se.merge(self.image, self.calls, "proof")
        self.assertEqual(saved, self.entry)

    def test_selection(self):
        self.assertEqual(se.selection("--source a.c --exclude-symbol x"), dict(sources=["a.c"], exclude=["x"]))
        for bad in ("", "--all yes", "--source", "--source a.c --source a.c", "--exclude-symbol x"):
            with self.assertRaises(ConfigError):
                se.selection(bad)

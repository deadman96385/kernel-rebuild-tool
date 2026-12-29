from copy import deepcopy
import unittest

from krlib import bundle_evidence as be
from krlib.config import ConfigError


class PairedStandalone(unittest.TestCase):
    def test_pair_requires_independent_outputs_and_stock_abi(self):
        files = {k: "same" for k in (be.bundle_audit.KERNEL, be.bundle_audit.PAYLOAD,
                 be.bundle_audit.ARCHIVE, "vmlinux", ".config", "Module.symvers", "certs/signing_key.x509")}
        kernel = dict(abi=dict(identical=True), exports=dict(stock=1, matching=1, candidate=1),
                      initramfs=dict(equal=True))
        run = dict(artifacts=files, kernel=kernel)
        audit = dict(repeat=dict(delivery_differences=[]), runs=dict(a=run, b=deepcopy(run)))
        be.verify_pair(audit, ["a", "b"])
        with self.assertRaises(ConfigError):
            be.verify_pair(audit, ["a", "a"])
        for label in files:
            changed = deepcopy(audit)
            changed["runs"]["b"]["artifacts"][label] = "new"
            with self.assertRaises(ConfigError):
                be.verify_pair(changed, ["a", "b"])
        audit["repeat"]["delivery_differences"].append("module")
        with self.assertRaises(ConfigError):
            be.verify_pair(audit, ["a", "b"])
        audit["repeat"]["delivery_differences"].clear()
        kernel["exports"]["matching"] = 0
        with self.assertRaises(ConfigError):
            be.verify_pair(audit, ["a", "b"])

    def test_unique_active_source_and_location(self):
        row = dict(scope="builtin", image="kernel", section="kallsyms", offset="40", size="12",
                   source="x.c", symbol="read_value", aliases="", status="linked-verified", evidence="kbuild")
        key = tuple(row[k] for k in be.corpus_delta.IDENTITY[:4])
        current = {key: dict(row, status="open")}
        a = dict(source="x.c", object="x.o", source_sha256="s", object_sha256="o",
                 command_sha256="a", emitted_sha256="e")
        b = dict(a, command_sha256="b")
        units = {"x.c": [(a, b)]}
        self.assertEqual(be.select([row], units, current)["read_value"]["stock"], dict(offset=40, size=12))
        self.assertEqual(be.select([row], units, {key: row}), {})
        self.assertEqual(be.select([dict(row, evidence="kbuild-nested")], units, current), {})
        self.assertEqual(be.select([row], {"x.c": [(a,b), (a,b)]}, current), {})
        for k in ("command_sha256", "object_sha256", "source_sha256", "emitted_sha256"):
            wrong = dict(b, **{k: "a" if k == "command_sha256" else "modified"})
            with self.assertRaises(ConfigError):
                be.select([row], {"x.c": [(a, wrong)]}, current)
        with self.assertRaises(ConfigError):
            be.select([dict(row, size="16")], units, current)

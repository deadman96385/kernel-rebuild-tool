"""An experiment must keep ownership, source inputs, and earlier comparisons intact."""
from copy import deepcopy
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_modules, corpus_profile as cp, linked, source_control as sc, source_revision, stock
from krlib.config import ConfigError, Device


class Control(unittest.TestCase):
    def test_extend(self):
        parent = ["-mllvm", "-arm-csr-order=7,8,10", "-mllvm", "-keep"]
        tc = dict(compiler="old", flags=parent[:2]+["-I.", "-DVALUE=1"]+parent[2:])
        copy = deepcopy(tc)
        child = parent + ["-mllvm", "-new"]
        result = sc.extend(tc, parent, child, "new", "digest")
        self.assertEqual(result["flags"], tc["flags"]+child[-2:])
        self.assertEqual(tc, copy)
        for bad in (child[:-1], child+child[2:4], child[:2]+["-mllvm", "-remove"], child+["-U", "VALUE"]):
            with self.assertRaises(ConfigError):
                sc.extend(tc, parent, bad, "new", "digest")

    def test_reject_changed_function(self):
        current = dict(stock_sha256="stock", functions={"fn": dict(stock=dict(size=32), sources=["a.c"],
                                                                   status="code-diff")})
        candidate = deepcopy(current)
        candidate["functions"]["fn"]["status"] = "agree"
        candidate["units"] = {"a.c": dict(functions={"fn": dict(status="agree", size=32)})}
        self.assertEqual(sc.changes(current, candidate)["gained"], ["fn"])
        for change in (dict(sources=["b.c"]), dict(stock=dict(size=16))):
            bad = deepcopy(candidate)
            bad["functions"]["fn"].update(change)
            with self.assertRaises(ConfigError):
                sc.changes(current, bad)
        candidate["units"]["a.c"]["functions"]["fn"]["status"] = "unresolved"
        with self.assertRaises(ConfigError):
            sc.changes(current, candidate)

    def test_call_phi_scope(self):
        flags = list(linked.SELECT_FLAGS+linked.RELEASE_FLAGS+linked.CALL_PHI_FLAGS)
        paths = {"driver": ["a.c", "lib/b.c"]}
        self.assertEqual(corpus_modules.scope_flags(paths, ["lib/b.c"], flags, []),
                         ["CFLAGS_b.o="+" ".join(flags)])
        for changed in (flags[:-2], flags+["-O0"]):
            with self.assertRaises(ConfigError):
                corpus_modules.scope_flags(paths, ["lib/b.c"], changed, [])

    @unittest.skipUnless(os.getenv("KR_RM330_REVISIONS"), "optional RM330 experiments")
    def test_rebuilt_source(self):
        dev = Device(os.environ["KR_RM330_REVISIONS"])
        for group, names in (("ft_spi", ["fts_driverinfo_show", "fts_gesture_buf_show"]),
                             ("r8152", ["r8152b_enable_fc"])):
            proof = sc.run(dev, group, "exfat-07", "exfat-12", check=True)
            self.assertEqual(proof["changes"]["gained"], names)
            self.assertFalse(proof["changes"]["lost"])
        proof = source_revision.run(dev, "hx-callbacks", check=True)
        self.assertEqual(proof["changes"]["gained"], ["himax_mcu_sense_off", "hx83112_sense_off",
                                                      "hx83112ab_sense_off"])
        init = proof["initializers"]["_hx83112_init"]
        self.assertEqual(init["stock"]["size"], 948)
        self.assertEqual(len(init["callbacks"]), 6)
        join, = init["callbacks"][0]["joined_external_addresses"]
        self.assertEqual((join["first"], join["second"], join["high"]), (752, 788, 796))
        self.assertEqual(join["symbol"], "ic_data")

    @unittest.skipUnless(os.getenv("KR_RM330_REVISIONS"), "optional RM330 experiments")
    def test_revision_profile(self):
        dev = Device(os.environ["KR_RM330_REVISIONS"])
        controls = [dict(trial=name, parent="exfat-07", control="exfat-12")
                    for name in ("ft_spi", "r8152")]
        dev.raw["corpus"].update(source_revisions=["hx-callbacks", "ft-resume"], source_controls=controls,
                                 overlays=[])
        image = cp.Image(stock.kernel_bytes(dev.stock_kernel))
        inputs = {}
        cp.revised_sources(dev, image, inputs)
        rows = [r for r in image.rows.values() if r["status"] == "object-verified"]
        self.assertCountEqual([r["symbol"] for r in rows], [
            "fts_driverinfo_show", "fts_gesture_buf_show", "r8152b_enable_fc",
            "himax_mcu_sense_off", "hx83112_sense_off", "hx83112ab_sense_off", "_hx83112_init",
            "fts_resume_work", "fb_notifier_callback"])
        self.assertEqual(len(inputs), 7)
        callback, = [r for r in rows if r["symbol"] == "fb_notifier_callback"]
        self.assertEqual((callback["offset"], callback["size"]), (9834788, 508))
        with self.assertRaisesRegex(ConfigError, "duplicate source control"):
            cp.revised_sources(dev, image, inputs)
        dev.raw["corpus"]["source_controls"] = []
        with self.assertRaisesRegex(ConfigError, "duplicate source revision"):
            cp.revised_sources(dev, image, inputs)

"""Header overlays and module revisions must reproduce the exact parent inputs."""
from copy import deepcopy
from hashlib import sha256
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_modules, corpus_profile as cp, overlay_trial, stock
from krlib.config import ConfigError, Device


PATCH = b"--- a/a.c\n+++ b/a.c\n@@ -1 +1 @@\n-int x;\n+long x;\n"


class Overlay(unittest.TestCase):
    def test_changed_distance_requires_full_branch_proof_and_verified_callee(self):
        good = dict(status="agree", size=12)
        control = dict(functions={"caller": good, "callee": good}, tables={})
        candidate = dict(functions={"caller": dict(status="code-diff", different_words=1, word_offsets=[8]),
                                    "callee": good}, tables={})
        proof = dict(status="agree", size=12, stock=dict(size=12), calls=[dict(offset=8, target="callee")])
        result = overlay_trial.compare(control, candidate, reconfirm=["caller"], sections={"caller": proof})
        self.assertEqual(result["reconfirmed_by_sections"], ["caller"])
        self.assertEqual(result["functions"], {"retained": 1, "gained": []})
        for bad in (dict(proof, status="unresolved"), dict(proof, calls=[]), dict(proof, size=8),
                    dict(proof, calls=[dict(offset=0, target="callee")]),
                    dict(proof, calls=[dict(offset=8, target="other")])):
            with self.assertRaises(ConfigError):
                overlay_trial.compare(control, candidate, reconfirm=["caller"], sections={"caller": bad})

    def test_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp).resolve()
            src = tree/"a.c"
            src.write_bytes(b"int x;\n")
            pins = {"a.c": sha256(src.read_bytes()).hexdigest()}
            overlay_trial.overlay(tree, tree/"tmp", pins, PATCH)
            self.assertEqual(src.read_bytes(), b"int x;\n")
            self.assertEqual((tree/"tmp/source/a.c").read_bytes(), b"long x;\n")
            src.write_bytes(b"int y;\n")
            with self.assertRaises(ConfigError):
                overlay_trial.overlay(tree, tree/"tmp", pins, PATCH)

    def test_regression(self):
        parent = {key: {"f": dict(status="agree")} for key in ("functions", "tables")}
        for key in parent:
            child = deepcopy(parent)
            child[key]["f"]["status"] = "unresolved"
            with self.assertRaises(ConfigError):
                overlay_trial.compare(parent, child)

    def test_module_revision(self):
        recipe = dict(revision_from="old", units=["a.c"], patch_sha256=sha256(PATCH).hexdigest())
        parent = dict(revision="r", sources={"driver": ["a.c", "b.c"]}, files={}, manifest_sha256="m",
                      flags=[], args=[], compiler_sha256="cc", wrapper_sha256="w")
        files = {"a.c": b"int x;\n", "b.c": b"int y;\n"}
        parent["files"] = {k: sha256(v).hexdigest() for k, v in files.items()}
        for bad in (dict(recipe, units=["b.c"]), dict(recipe, units=["a.c", "b.c"]),
                    dict(recipe, patch_sha256="different")):
            with self.assertRaises(ConfigError):
                corpus_modules.revise(files, deepcopy(parent), parent, bad, PATCH)
        self.assertEqual(files["a.c"], b"int x;\n")
        child = deepcopy(parent)
        corpus_modules.revise(files, child, parent, recipe, PATCH)
        self.assertEqual(files["a.c"], b"long x;\n")
        self.assertNotEqual(child["files"]["a.c"], parent["files"]["a.c"])
        self.assertEqual(child["files"]["b.c"], parent["files"]["b.c"])

    @unittest.skipUnless(os.getenv("KR_RM330_OVERLAYS"), "optional versioned driver replay")
    def test_versioned_export_without_body_credit(self):
        dev = Device(os.environ["KR_RM330_OVERLAYS"])
        record = overlay_trial.run(dev, "mii-link", check=True)
        unit = record["units"]["drivers/net/mii.c"]
        exports = unit["changes"]["exports"]
        self.assertEqual(exports["candidate"], exports["stock"])
        self.assertEqual(len(exports["control"]), 8)
        self.assertEqual(len(exports["candidate"]), 9)
        self.assertEqual(len([n for n in record["artifacts"] if n.endswith(".ver")]), 4)
        name = "mii_ethtool_get_link_ksettings"
        self.assertIn(name, exports["candidate"])
        self.assertNotIn(name, unit["changes"]["stock"])
        self.assertEqual(unit["candidate"]["functions"][name], dict(status="size-diff", stock=508, trial=496))
        tuned = overlay_trial.run(dev, "mii-speed", check=True)["units"]["drivers/net/mii.c"]
        body = tuned["candidate"]["functions"][name]
        self.assertEqual((body["status"], body["different_words"]), ("code-diff", 16))
        self.assertEqual(tuned["changes"]["stock"], {})
        self.assertEqual(tuned["changes"]["exports"], exports)

    @unittest.skipUnless(os.getenv("KR_RM330_OVERLAYS"), "optional paired FastRPC rebuild")
    def test_channel_layout(self):
        dev = Device(os.environ["KR_RM330_OVERLAYS"])
        unit = overlay_trial.run(dev, "dsp-caps", check=True)["units"]["drivers/char/adsprpc.c"]
        delta = unit["changes"]
        self.assertEqual(delta["functions"], dict(retained=8, gained=[
            "fastrpc_glink_notify_state", "fastrpc_link_state_handler"]))
        self.assertEqual(delta["tables"], dict(retained=4, gained=["gcinfo"]))
        table = unit["candidate"]["tables"]["gcinfo"]
        self.assertEqual((table["size"], len(table["checked_targets"])), (3984, 20))
        self.assertEqual(len(delta["sections"]["agreements"]), 3)
        self.assertEqual(set(delta["stock"]), set(delta["functions"]["gained"]))
        body = unit["candidate"]["functions"]["fastrpc_get_info_from_kernel"]
        self.assertEqual(body["word_offsets"], [160, *range(176, 264, 4), 272])

    @unittest.skipUnless(os.getenv("KR_RM330_OVERLAYS"), "optional paired USB serial rebuild")
    def test_inline_ring_helpers(self):
        dev = Device(os.environ["KR_RM330_OVERLAYS"])
        report = overlay_trial.run(dev, "usb-ring", check=True)
        delta = report["units"]["drivers/usb/gadget/function/u_serial.c"]["changes"]
        self.assertEqual(delta["functions"]["retained"], 13)
        self.assertEqual(delta["tables"]["retained"], 1)
        self.assertEqual(len(delta["exports"]["stock"]), 6)
        self.assertEqual({k: v["size"] for k, v in delta["stock"].items()},
                         {"gs_put_char": 244, "gs_start_tx": 524, "gs_write": 240})

    @unittest.skipUnless(os.getenv("KR_RM330_OVERLAYS"), "optional USB driver rebuilds")
    def test_replay(self):
        dev = Device(os.environ["KR_RM330_OVERLAYS"])
        dev.raw["corpus"].update(overlays=["usb-otg-lock"], source_controls=[], source_revisions=[])
        image = cp.Image(stock.kernel_bytes(dev.stock_kernel))
        pins = {}
        cp.revised_sources(dev, image, pins)
        rows = [r["symbol"] for r in image.rows.values() if r["status"] == "object-verified"]
        self.assertEqual(len(rows), 28)
        self.assertNotIn("msm_otg_probe", rows)
        self.assertNotIn("msm_otg_reset", rows)
        with self.assertRaisesRegex(ConfigError, "duplicate overlay"):
            cp.revised_sources(dev, image, pins)

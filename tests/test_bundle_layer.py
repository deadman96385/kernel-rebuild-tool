from hashlib import sha256
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from krlib import bundle_layer, source_adapt
from krlib.config import ConfigError


class BundleLayer(unittest.TestCase):
    def test_patch_preserves_exact_hunks(self):
        before, after = b"int read_count;\n", b"unsigned int read_count;\n"
        patch = bundle_layer.patch_for("dir/unit.c", before, after)
        files = {"dir/unit.c": before}
        source_adapt.apply_delta(files, patch)
        self.assertEqual(files["dir/unit.c"], after)
        with self.assertRaises(ConfigError):
            bundle_layer.patch_for("unit.o", before, after)
        with self.assertRaises(ConfigError):
            bundle_layer.patch_for("unit.c", before, before)

    def test_bound_sources_and_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            dev = SimpleNamespace(root=root, work=root/"work", reports=root/"reports", stock_kernel=root/"stock")
            base = dev.work/"source-bundles/stable"
            archive = dev.work/"result"

            def store(path, data):
                path.parent.mkdir(parents=True, exist_ok=True)
                raw = data if isinstance(data, bytes) else json.dumps(data).encode()
                path.write_bytes(raw)
                return sha256(raw).hexdigest()

            stock = store(dev.stock_kernel, b"stock")
            pin = store(base/"build.json", dict(stock_sha256=stock, config="config",
                                                selection=dict(linked_sha256="link")))
            before = store(base/"inputs/tree/u.c", b"int one;\n")
            after = store(archive/"source/u.c", b"int two;\n")
            trial = dict(stock_sha256=stock, linked_sha256="link", repeated_builds=2, archive=str(archive),
                         generated={"u.c": after}, artifacts={"source/u.c": after})
            proof = "reports/overlays/new/proof.json"
            recipe = dict(base="stable", manifest_sha256=pin, before={"u.c": before},
                          proofs={proof: store(root/proof, trial)})
            folder = root/"trials/layer"
            store(folder/"selection.json", recipe)
            self.assertEqual(bundle_layer.run(dev, "layer"), bundle_layer.run(dev, "layer", True))
            for key in ("stock_sha256", "linked_sha256", "repeated_builds"):
                recipe["proofs"][proof] = store(root/proof, dict(trial, **{key: "changed"}))
                with self.assertRaises(ConfigError):
                    bundle_layer.render(dev, recipe)
            recipe["proofs"][proof] = store(root/proof, trial)
            store(archive/"source/u.c", b"int different;\n")
            with self.assertRaises(ConfigError):
                bundle_layer.render(dev, recipe)

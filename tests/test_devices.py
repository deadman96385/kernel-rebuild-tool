"""Opt-in integration tests. Supply private device.toml paths and disposable build roots."""
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import recipes, release
from krlib.build import digest
from krlib.config import Device, norm
from krlib.plan import Plan
from krlib.workspace import catalog


@unittest.skipUnless(os.getenv("KR_SN515AR"), "set KR_SN515AR to a local SN515AR device.toml")
class SplitKleaf(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dev = Device(os.environ["KR_SN515AR"])
        cls.plan = Plan(cls.dev)

    def test_native_packages(self):
        self.plan.require()
        projects = catalog(self.dev)
        self.assertEqual({p["role"] for p in projects}, {"base", "device_modules", "vendor_modules"})
        self.assertEqual(self.plan.owners["pri_uhf"][1], "drivers/misc/mediatek/pri/uhf")
        self.assertEqual(self.plan.owners["mtk_em"][1], "sched_cus")
        self.assertEqual(len(self.plan.stock), 502)
        self.assertEqual(len(self.plan.owners), 505)
        vendor = next(d for d in self.dev.donors if d.role == "vendor_modules")
        assets = next(item["shipped"] for item in projects if item["donor"] == vendor.name)
        self.assertEqual(len(assets), 12)
        wanted = {p.stem for p in self.dev.stock.rglob("*.ko")}
        found = recipes.kbuild(self.dev, vendor, {}, wanted, set())
        linked = {str(Path(r.directory)/s) for entries in found.values() for r in entries
                  for s in r.sources if s.endswith(".o_shipped")}
        self.assertEqual(linked, set(assets))

    @unittest.skipUnless(os.getenv("KR_SN515AR_BUILD"), "set KR_SN515AR_BUILD for artifact checks")
    def test_dist(self):
        root = Path(os.environ["KR_SN515AR_BUILD"])
        dist = "out/sn515ar/dist/"
        dt = {"mt6858-sn515ar.dtb": "base", "sn515ar.dtbo": "board", "mt6858-sn515ar-merged.dtb": "merged"}
        checks = {dist+"Image": "present"}
        for name, part in dt.items():
            for slot in ("a", "b"):
                expected = self.dev.stock/(part+"-"+slot+Path(name).suffix)
                self.assertEqual(digest(root/dist/name), digest(expected), expected.name)
                checks[dist+name] = digest(expected)
        cfg = dict(outputs=[dist], symvers=[dist+"mt6858_Module.symvers"], artifacts=checks)
        result = release.inspect(self.plan, root, cfg)
        self.assertEqual(result["issues"], [])
        print("SN515AR comparisons", result["binary"])


@unittest.skipUnless(os.getenv("KR_MID7021"), "set KR_MID7021 to a local MID7021 device.toml")
class LegacyKbuild(unittest.TestCase):
    def test_arm_kernel(self):
        dev = Device(os.environ["KR_MID7021"])
        base = next(d for d in dev.donors if d.role == "base")
        base.check()
        self.assertEqual(base.mount, "kernel-4.19")
        self.assertTrue((base.path/"arch/arm/configs/mid7021_mq_32_defconfig").is_file())
        self.assertEqual(dev.arch, "arm")
        self.assertTrue(Plan(dev).errors, "the base by itself must leave external drivers unplaced")

    @unittest.skipUnless(os.getenv("KR_MID7021_BUILD"), "set KR_MID7021_BUILD for artifact checks")
    def test_external_modules(self):
        dev = Device(os.environ["KR_MID7021"])
        plan = Plan(dev)
        # Test artifact completeness independently of the base-only placement test.
        expected = {norm(p.stem) for p in dev.stock.rglob("*.ko")}
        plan.owners = dict.fromkeys(expected)
        result = release.inspect(plan, Path(os.environ["KR_MID7021_BUILD"]), dict(
            outputs=["vendor/mediatek/kernel_modules/connectivity"],
            symvers=["out/kernel/Module.symvers"],
            artifacts={"out/kernel/arch/arm/boot/zImage": "present"}))
        self.assertEqual(result["built_modules"], 8)
        self.assertEqual(result["issues"], ["missing built module fpsgo", "missing built module hcnstub"])
        print("MID7021 comparisons", result["binary"])


if __name__ == "__main__":
    unittest.main()

"""The end of a NOBITS input does not establish the next kernel symbol by itself."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import build, unit_bss, unit_recovery
from krlib.config import ConfigError, Device


class TerminalBss(unittest.TestCase):
    def test_only_one_sized_local_input(self):
        key = (0, "key", 1, "STT_OBJECT", "STB_LOCAL")
        self.assertEqual(unit_bss.sole((1, 1, [key])), ("key", 1))
        for bad in ((1, 4, [key]), (0, 1, [key]), (3, 1, [key]), (1, 1, [key, key]),
                    (1, 1, [(*key[:-1], "STB_GLOBAL")]), (1, 1, [(1, *key[1:])])):
            self.assertIsNone(unit_bss.sole(bad))

    @unittest.skipUnless(shutil.which("arm-linux-gnueabihf-as") and shutil.which("arm-linux-gnueabihf-ld"),
                         "requires ARM binutils")
    def test_real_partial_link_and_negative_controls(self):
        ld = Path(shutil.which("arm-linux-gnueabihf-ld"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root/"driver"
            out.mkdir()

            def assemble(path, name, size, align):
                code = (f".bss\n.balign {align}\n.local {name}\n.type {name},%object\n"
                        f"{name}: .space {size}\n.size {name}, {size}\n")
                subprocess.run(["arm-linux-gnueabihf-as", "-o", path, "-"], input=code.encode(), check=True)

            obj, rebuilt = Path("driver/unit.o"), root/"candidate.o"
            for name, size in (("previous", 1), ("unit", 1), ("next", 4)):
                assemble(out/(name+".o"), name, size, size)
            assemble(rebuilt, "unit", 1, 1)
            cmd = out/".built-in.o.cmd"
            args = "-EL -r -o driver/built-in.o driver/previous.o driver/unit.o driver/next.o"
            subprocess.run([ld, *args.split()], cwd=root, check=True)
            cmd.write_text(f"cmd_driver/built-in.o := {ld.name} {args}\n")
            cfg = dict(linker=str(ld), linker_sha256=build.digest(ld),
                       command_sha256=build.digest(cmd), group_sha256=build.digest(out/"built-in.o"))
            nxt, members, items = unit_bss.relink(root, obj, rebuilt, cfg)
            self.assertEqual(nxt, Path("driver/next.o"))
            self.assertEqual(len(members), 3)
            self.assertEqual([(i[0], i[1]) for i in items], [(0, "previous"), (1, "unit"), (4, "next")])
            assemble(rebuilt, "unit", 2, 1)
            self.assertRaisesRegex(ConfigError, "changed group", unit_bss.relink, root, obj, rebuilt, cfg)
            assemble(rebuilt, "unit", 1, 1)
            assemble(out/"next.o", "other", 4, 4)
            self.assertRaisesRegex(ConfigError, "changed input", unit_bss.relink, root, obj, rebuilt, cfg)
            cmd.write_text(cmd.read_text().replace("driver/next.o", "../other.o"))
            cfg["command_sha256"] = build.digest(cmd)
            self.assertRaises(ConfigError, unit_bss.relink, root, obj, rebuilt, cfg)

    @unittest.skipUnless(os.getenv("KR_RM330_FIELDS"), "set KR_RM330_FIELDS to the device file")
    def test_type_c_preview(self):
        dev = Device(os.environ["KR_RM330_FIELDS"])
        trial = unit_recovery.run(dev, "usb-typec-fields", check=True, preview=True)["kernel_trial"]
        self.assertEqual(len(unit_recovery.agreements(trial["functions"])), 21)
        self.assertEqual(len(unit_recovery.agreements(trial["tables"])), 7)
        body = trial["functions"]["qpnp_typec_probe"]
        self.assertEqual((body["size"], len(body["checked_targets"])), (2560, 181))
        proof = trial["terminal_bss"]
        self.assertEqual(len(proof["members"]), 20)
        self.assertEqual((proof["size"], proof["alignment"], proof["next_distance"]), (1, 4, 4))
        self.assertEqual(proof["name"], "qpnp_typec_probe.__key")
        self.assertIn(proof["name"], body["checked_targets"])

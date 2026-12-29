"""Positive and mutation controls for policy fields and reconstructed Kbuild units."""
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import policy_attr as policy, unit_recovery as units
from krlib.config import ConfigError


class PolicyAttribute(unittest.TestCase):
    def test_all_export_versions_distinguish_field(self):
        table = [(4, "r", "__kcrctab_x"), (8, "r", "__kcrctab_y"), (12, "r", "end")]
        data = struct.pack("<III", 0, 17, 22)
        control, byte, correct = dict(x=17, y=1), dict(x=17, y=2), dict(x=17, y=22)
        self.assertEqual(policy.versions("__crc_x = 0x11 ;\n__crc_y = 0x16 ;\n"), correct)
        proof = policy.export_check(data, table, control, byte, correct)
        self.assertEqual(proof["matched"], {"control": 1, "u8": 1, "bool": 2})
        for values in ((control, byte, dict(x=18, y=22)), (control, correct, correct),
                       (correct, byte, correct), (control, byte, dict(y=22))):
            with self.assertRaises(ConfigError):
                policy.export_check(data, table, *values)
        with self.assertRaises(ConfigError):
            policy.versions("__crc_x = 0x11 ;\n"*2)
        with self.assertRaises(ConfigError):
            policy.export_check(data, table[:1]+[(4, "r", "alias")]+table[1:], control, byte, correct)

    def test_reader_and_writer_must_agree(self):
        read = ["ldr r1, [r0, #0x40]", "ldrb r0, [r0, #0xfc]", "cmp r1, #0", "mvneq r0, #0x15", "bx lr"]
        write = [""]*34
        write[3], write[5] = "mov r5, r0", "mvn r6, #0x15"
        write[8:27] = ["mov r0, #0", "str r0, [sp]", "ldr r0, [r5, #0x40]", "cmp r0, #0", "beq +6c",
                       "movw r3", "mov r4, r2", "movt r3", "mov r0, r1", "mov r2, sp", "mov r1, r3",
                       "bl sscanf", "cmp r0, #1", "bne +6c", "ldr r0, [sp]", "mov r6, r4",
                       "cmp r0, #0", "movwne r0, #1", "strb r0, [r5, #0xfc]"]
        write[30], write[33] = "moveq r0, r6", "bl __stack_chk_fail"
        self.assertEqual(policy.recognize(read, write, b"%u\0"), (64, 252))
        with self.assertRaises(ConfigError):
            policy.recognize(read, write, b"%d\0")
        for seq, i, value in ((read, 1, "ldr r0, [r0, #0xfc]"), (read, 3, "mvnne r0, #0x15"),
                              (write, 10, "ldr r0, [r5, #0x44]"), (write, 12, "beq +68"),
                              (write, 21, "beq +6c"), (write, 25, "movweq r0, #1"),
                              (write, 26, "strb r0, [r5, #0xfd]")):
            orig, seq[i] = seq[i], value
            with self.subTest(op=value), self.assertRaises(ConfigError):
                policy.recognize(read, write, b"%u\0")
            seq[i] = orig

    def test_descriptor_and_unique_list(self):
        buf = bytearray(80)
        base = 0x10000
        buf[0:4] = b"key\0"
        struct.pack_into("<4I", buf, 8, base, 0o644, base+60, base+64)
        struct.pack_into("<3I", buf, 24, base+4, base+8, 0)
        table = [(8, "d", "key"), (24, "d", "default_attrs"), (36, "d", "default_attrs"),
                 (48, "d", "end")]
        def check(data):
            return policy.descriptor(data, base, table, "key", 60, 64)
        self.assertEqual(check(buf), (24, 12))
        for i in (0, 8, 12, 16, 20, 28, 32):
            other = buf.copy()
            other[i] ^= 1
            with self.subTest(offset=i), self.assertRaises(ConfigError):
                check(other)
        buf[36:48] = buf[24:36]
        with self.assertRaises(ConfigError):
            check(buf)

    def test_member_and_allocation(self):
        before = dict(fields={"governor": 64}, size=252, alignment=4)
        after = dict(fields={"governor": 64, "flag": 252}, size=256, alignment=4)
        policy.verify_layout(before, after, "flag", 64, 252)
        for bad in [dict(size=252), dict(alignment=8), dict(fields={"governor": 60, "flag": 252})]:
            with self.assertRaises(ConfigError):
                policy.verify_layout(before, {**after, **bad}, "flag", 64, 252)
        self.assertEqual(policy.allocation(struct.pack("<II", 0xe3a02c01, 0), 4), 256)
        for op in (0xe3a03c01, 0x13a02c01, 0xe3002c01):
            with self.assertRaises(ConfigError):
                policy.allocation(struct.pack("<II", op, 0), 4)

    def test_only_trailing_insertion(self):
        src = "/* donor */\n\nstatic struct attribute *default_attrs[] = {\n\t&other.attr,\n\tNULL\n};\n"
        header = "struct cpufreq_policy {\n\tvoid *driver_data;\n};\n"
        files = policy.extend(src, header, "flag", policy.source("flag", 64, 252))
        self.assertEqual(files["candidate.c"].count("\n"), src.count("\n"))
        self.assertIn("&flag.attr, NULL", files["candidate.c"])
        self.assertIn("policy->flag = !!value;", files["policy-attribute.inc"])
        for bad in (header*2, header.replace("driver_data", "other")):
            with self.assertRaises(ConfigError):
                policy.extend(src, bad, "flag", "")


class UnitPatch(unittest.TestCase):
    def test_fixed_donor_and_no_offset(self):
        diff = b"--- a/a.c\n+++ b/a.c\n@@ -1 +1 @@\n-old\n+new\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root/"a.c"
            src.write_text("old\n")
            with units.scratch(root, "sample") as work:
                self.assertEqual(units.patched(src, "a.c", diff, work).read_text(), "new\n")
                self.assertEqual(src.read_text(), "old\n")
                with self.assertRaises(FileExistsError):
                    with units.scratch(root, "sample"):
                        self.fail()
                for bad in (diff*2, diff.replace(b"b/a.c", b"b/b.c"), diff.replace(b"-1 ", b"-2 ")):
                    with self.assertRaises(ConfigError):
                        units.patched(src, "a.c", bad, work)
            self.assertFalse(work.exists())

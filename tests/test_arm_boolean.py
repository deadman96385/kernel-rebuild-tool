"""Bounded A32 boolean reader, writer, sysfs and export recognition."""
from copy import deepcopy
from pathlib import Path
import struct
import runpy
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import arm_boolean, arm_supply
from krlib.config import ConfigError


class BooleanCallbacks(unittest.TestCase):
    def setUp(self):
        data = bytearray(512)
        data[80:96] = struct.pack("<4I", 112, 0o644, 40, 56)
        data[128:136] = struct.pack("<II", 16, 144)
        for offset, text in [(112, "enable"), (144, "get_flag"), (192, "%d\n"),
                             (224, "\x013%s: new value %d\n"), (256, "set_flag")]:
            data[offset:offset+len(text)] = text.encode()
        self.image = arm_supply.Image(data, 0, [
            (16, "T", "get_flag"), (40, "t", "read_flag"), (56, "t", "set_flag"),
            (80, "d", "dev_attr_enable"), (96, "d", "next_attr"), (120, "R", "__start___ksymtab"),
            (120, "r", "first"), (128, "r", "__ksymtab_get_flag"), (136, "R", "__stop___ksymtab"),
            (144, "r", "__kstrtab_get_flag"), (153, "r", "next_name"), (512, "B", "enabled"),
            (516, "B", "adjacent"), (520, "B", "end")])
        self.decoded = {
            "get_flag": (["movw r0", "movt r0", "ldrb r0, [r0]", "bx lr"], {4: 512}),
            "read_flag": (["movw r1", "mov r0, r2", "movt r1", "movw r2", "ldrb r3, [r1]",
                           "movt r2", "mov r1, #0x1000", "b snprintf"], {8: 512, 20: 192}),
            "set_flag": (["push {r4, r5, r6, lr}", "movw r5", "mov r0, r2", "movt r5", "mov r4, r3",
                          "mov r1, r5", "bl kstrtobool", "ldrb r2, [r5]", "movw r1", "mov r6, r0",
                          "movw r0", "movt r0", "movt r1", "bl printk", "cmp r6, #0", "moveq r6, r4",
                          "mov r0, r6", "pop {r4, r5, r6, pc}"], {12: 512, 44: 224, 48: 256})}

    def test_non_device_specific_source(self):
        result = arm_boolean.bindings(self.image, self.decoded)
        self.assertEqual(result["state"], "enabled")
        src = arm_boolean.render(result)
        self.assertIn("EXPORT_SYMBOL(get_flag)", src)
        self.assertIn("kstrtobool(buf, &enabled)", src)
        self.assertIn("DEVICE_ATTR(enable, 0644, read_flag, set_flag)", src)

    def test_wrong_access_or_side_effect(self):
        for name, index, operand in (("get_flag", 2, "ldr r0, [r0]"),
                                     ("set_flag", 6, "bl another_parser"), ("read_flag", 7, "b sprintf")):
            broken = deepcopy(self.decoded)
            broken[name][0][index] = operand
            with self.assertRaises(ConfigError):
                arm_boolean.bindings(self.image, broken)
        self.decoded["get_flag"][1][4] = 516
        with self.assertRaises(ConfigError):
            arm_boolean.bindings(self.image, self.decoded)

    def test_wrong_table_format_or_alias(self):
        for pos in (80, 84, 88, 92, 128, 132, 144, 192, 224, 256):
            image = deepcopy(self.image)
            image.data[pos] ^= 1
            with self.subTest(pos=pos), self.assertRaises(ConfigError):
                arm_boolean.bindings(image, self.decoded)
        self.image.names[512] = None
        with self.assertRaises(ConfigError):
            arm_boolean.bindings(self.image, self.decoded)

    def test_scan_requires_unique_pairing(self):
        scan = runpy.run_path(str(Path(__file__).resolve().parents[1]/"tools/find-boolean.py"))["scan"]
        attrs = {n: [dict(attribute="enable", role=role)] for n, role in
                 (("read_flag", "show"), ("set_flag", "store"))}
        spans = {n: dict(size=len(code)*4, name=n) for n, (code, _) in self.decoded.items()}
        def find():
            return scan(attrs, spans, lambda span: self.decoded[span["name"]], self.image)
        result = find()
        self.assertEqual(len(result["candidates"]), 1)
        self.assertEqual(result["candidates"][0]["symbols"], ["get_flag", "read_flag", "set_flag"])
        spans["other"] = dict(size=32, name="other")
        attrs["other"] = attrs["read_flag"]
        self.assertFalse(find()["candidates"])
        del attrs["other"]
        spans["set_flag"]["size"] = 1028
        self.assertFalse(find()["parser_callers"])

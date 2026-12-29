import unittest

from krlib import hardware_observe as hw
from krlib.config import ConfigError


class Observation(unittest.TestCase):
    def setUp(self):
        self.seen = []
        self.outputs = {"ro.product.model": "Demo", "ro.product.device": "example",
                        "/proc/version": "Linux version 4.9 test\n",
                        "/proc/modules": "drv 321 1 - Live 0x12345678\n"}

    def read(self, *cmd):
        self.seen.append(cmd)
        return self.outputs.get(cmd[-1], "aaa\nbbb\n")

    def test_wrong_product_stops_before_reading_state(self):
        with self.assertRaises(ConfigError):
            hw.observe(self.read, "other", "4.9 test")
        self.assertTrue(all(cmd[0] == "getprop" for cmd in self.seen))

    def test_different_kernel_and_invalid_modules(self):
        with self.assertRaises(ConfigError):
            hw.observe(self.read, "demo", "4.9 other")
        self.assertNotIn(("cat", "/proc/modules"), self.seen)
        self.outputs["/proc/modules"] = ""
        with self.assertRaises(ConfigError):
            hw.observe(self.read, "demo", "4.9 test")

    def test_compare_actual_observations(self):
        a = dict(hw.observe(self.read, "demo", "4.9 test"), target="same", reference="stock")
        self.assertNotIn("0x12345678", str(a))
        self.outputs.update({"/sys/class/input": "aaa", "/proc/modules": "drv 325 0 - Live 0x00000000"})
        b = dict(hw.observe(self.read, "demo", "4.9 test"), target="same", reference="trial")
        diff = hw.compare(a, b)
        self.assertEqual(diff["input"]["missing"], ["bbb"])
        self.assertEqual(diff["changed_modules"], ["drv"])
        with self.assertRaises(ConfigError):
            hw.compare(a, dict(b, target="different"))

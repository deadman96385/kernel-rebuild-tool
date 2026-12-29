import struct
import unittest

from krlib import bundle_registration as reg
from krlib.config import ConfigError


class RegistrationTests(unittest.TestCase):
    def test_all_slots_and_bounds(self):
        anchors = dict(__initcall_start=8, __initcall_end=16, _einittext=8)
        block = dict(anchors=anchors, origin=0x8000, calls=[((), "init", "init6"), ((), "setup", "setup7")])
        def rows(a, b):
            return reg.slots(bytes(8)+struct.pack("<II", a, b), block)
        original, candidate = rows(0x8000, 0x8004), rows(0x8004, 0x8000)
        self.assertEqual(reg.compare(original, candidate)[0]["candidate"], "0x8004")
        for bad in (candidate[:1], candidate[::-1], [dict(candidate[0], name="other"), candidate[1]],
                    [candidate[0], dict(candidate[1], registration="setup6")]):
            with self.assertRaises(ConfigError):
                reg.compare(original, bad)
        for addr in (0, 0x8002, 0x8008):
            with self.assertRaises(ConfigError):
                rows(addr, 0x8004)

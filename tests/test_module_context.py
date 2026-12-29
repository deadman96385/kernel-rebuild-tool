"""Call-site observations must stop at unsupported instructions and data."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import module_context


class Context(unittest.TestCase):
    def test_stack_and_register_assignments(self):
        setup = module_context.setup
        code = struct.pack("<III", 0xe3a02006, 0xe0801001, 0xe28d0014)
        writes = setup(code, {}, set(), 12)
        self.assertEqual([r["source"] for r in writes],
                         [dict(stack_address=20), dict(add_registers=[0, 1]), dict(constant=6)])
        self.assertEqual(setup(code, {(4, 43): ()}, set(), 12), writes[:1])
        self.assertEqual(setup(code, {}, {8}, 12), [])
        self.assertEqual(setup(code, {}, set(), 0), [])

    def test_ignore_earlier_overwritten_or_conditional_values(self):
        code = struct.pack("<IIII", 0xe3a02001, 0x028d1004, 0xe3a00009, 0xe1a0000b)
        self.assertEqual(module_context.setup(code, {}, set(), 16),
                         [dict(offset=12, register=0, source=dict(register=11))])
        self.assertEqual(module_context.immediate(0xe3a00c01), 256)

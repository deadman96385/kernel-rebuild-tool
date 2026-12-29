"""Diagnostic bit tests require exact A32 opcodes and one in-body destination."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib.trace_flags import find


def body(*words):
    return struct.pack("<"+"I"*len(words), *words)


class TraceFlags(unittest.TestCase):
    def test_register_flow(self):
        signed = body(0xe6af3077, 0xe3530000, 0xba000000, 0, 0)
        test = body(0xe3170080, 0x1a000000, 0, 0)
        self.assertEqual(find(signed, True), (0, 7, 0))
        self.assertEqual(find(test, False), (0, 7, 0))
        self.assertIsNone(find(signed, False))
        self.assertIsNone(find(test, True))
        self.assertIsNone(find(body(0xe6af3077, 0xe3520000, 0xba000000, 0, 0), True))

    def test_reject_partial_and_ambiguous_sequences(self):
        test = body(0xe3170080, 0x1a000000, 0, 0)
        for data in (test+test, test[:-1], test[:-4], test[:4],
                     body(0xe3170040, 0x1a000000, 0, 0),
                     body(0xe3170080, 0x0a000000, 0, 0),
                     body(0xe31f0080, 0x1a000000, 0, 0)):
            self.assertIsNone(find(data, False))

import struct
import unittest

from krlib import builtins
from krlib.config import ConfigError


def image(relocated=True):
    """Classic ARM64, four-byte offsets, eight-byte markers, .align 8."""
    base = 0xffffff8008080000
    raw = bytearray(0x2000)
    raw[56:60] = b'ARM\x64'
    banner = b'Linux version 4.14.170+\0'
    raw[0x180:0x180+len(banner)] = banner
    labels = [b'T_text', b'Tprobe', b'Rlinux_banner']+[b'tf%d' % i for i in range(256)]
    off = [0, 128, 384]+list(range(512, 1536, 4))
    struct.pack_into('<259I', raw, 0x800, *off)
    if relocated:
        struct.pack_into('<QQQ', raw, 0x300, base+0xd00, 1027, base)
    else:
        struct.pack_into('<Q', raw, 0xd00, base)
    struct.pack_into('<Q', raw, 0xe00, len(labels))
    pos = 0xf00
    for i, label in enumerate(labels):
        if i == 256:
            mark = pos-0xf00
        raw[pos] = len(label)
        raw[pos+1:pos+1+len(label)] = label
        pos += 1+len(label)
    pos = builtins.align(pos, 256)
    struct.pack_into('<QQ', raw, pos, 0, mark)
    pos += 256
    tokens = b''.join(bytes((i, 0)) for i in range(1, 256))
    raw[pos:pos+512] = b'X\0'+tokens
    struct.pack_into('<256H', raw, pos+512, *range(0,512,2))
    return bytes(raw)


class Arm64Relative(unittest.TestCase):
    def test_relative_layout(self):
        for relocated in (True, False):
            origin, table = builtins.symbol_table(image(relocated))
            self.assertEqual(origin, 0xffffff8008080000)
            self.assertEqual(len(table), 259)
            self.assertEqual(table[1], (128, 'T', 'probe'))
            self.assertEqual(table[-1], (1532, 't', 'f255'))

    def test_reject_invalid_tables(self):
        for pos in [0x180, 0x300, 0x308, 0x800, 0xe04, 0xf01]:
            data = bytearray(image())
            data[pos] ^= 1
            with self.subTest(pos=pos), self.assertRaises(ConfigError):
                builtins.symbol_table(bytes(data))

    def test_reject_multiple_relative_bases(self):
        raw = bytearray(image())
        struct.pack_into('<QQQ', raw, 0x330, 0x1d00, 1027, 0x1000)
        with self.assertRaises(ConfigError):
            builtins.symbol_table(bytes(raw))

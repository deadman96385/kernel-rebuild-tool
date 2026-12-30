"""Tests for modern Android boot v3/v4, vendor_boot, XZ/bzip2/LZ4/ZSTD unpack, and A/B payload.bin."""
import bz2
import io
import lzma
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import image, payload                              # noqa: E402
from krlib.config import ConfigError                          # noqa: E402

SAMPLE_KERNEL = b"\x00" * 64 + b"Linux version 6.12.38-android16-5-gdeadbeef (build@host) (Android clang version 19.0.0) #1 SMP\0" + b"\x00" * 64


def _varint(n):
    out = bytearray()
    while True:
        b = n & 0x7f
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _pb_varint(field, val):
    return _varint((field << 3) | 0) + _varint(val)


def _pb_bytes(field, data):
    return _varint((field << 3) | 2) + _varint(len(data)) + data


def _make_boot_v3_v4(kernel_bytes, version=4):
    hdr = bytearray(4096)
    hdr[0:8] = b"ANDROID!"
    struct.pack_into("<I", hdr, 8, len(kernel_bytes))
    struct.pack_into("<I", hdr, 20, 1584 if version == 4 else 1580)
    struct.pack_into("<I", hdr, 40, version)
    return bytes(hdr) + kernel_bytes + b"\x00" * 128


def _make_minimal_fdt():
    blob = bytearray(64)
    blob[0:4] = image.FDT
    struct.pack_into(">III", blob, 4, 64, 40, 56)
    return bytes(blob)


class ModernBootAndUnpack(unittest.TestCase):
    def test_boot_v3_and_v4_extract_kernel(self):
        for ver in (3, 4):
            img = _make_boot_v3_v4(SAMPLE_KERNEL, version=ver)
            kernel, info = image.boot(img)
            self.assertEqual(kernel, SAMPLE_KERNEL)
            self.assertEqual(info["header_version"], ver)
            self.assertEqual(info["page_size"], 4096)

    def test_vendor_boot_extracts_dtb(self):
        fdt = _make_minimal_fdt()
        hdr = bytearray(4096)
        hdr[0:8] = b"VNDRBOOT"
        struct.pack_into("<II", hdr, 8, 4, 4096)
        struct.pack_into("<I", hdr, 24, 0)
        struct.pack_into("<II", hdr, 2096, 2128, len(fdt))
        trees, info = image.vendor_boot(bytes(hdr) + fdt)
        self.assertEqual(trees, [fdt])
        self.assertEqual(info["header_version"], 4)

    def test_unpack_xz_and_bzip2(self):
        self.assertEqual(image.unpack(lzma.compress(SAMPLE_KERNEL)), SAMPLE_KERNEL)
        self.assertEqual(image.unpack(bz2.compress(SAMPLE_KERNEL)), SAMPLE_KERNEL)

    def test_unpack_rejects_corrupt_xz(self):
        with self.assertRaises(ConfigError):
            image.unpack(image.XZ_MAGIC + b"corrupt")


class PayloadBin(unittest.TestCase):
    def test_parse_and_extract_full_payload_bin(self):
        block_size = 4096
        part_data = SAMPLE_KERNEL.ljust(block_size, b"\x00")
        compressed = xz_data = lzma.compress(part_data)

        extent = _pb_varint(1, 0) + _pb_varint(2, 1)
        op = _pb_varint(1, payload.OP_REPLACE_XZ) + _pb_varint(2, 0) + _pb_varint(3, len(compressed)) + _pb_bytes(6, extent)
        part_info = _pb_varint(1, len(part_data))
        part = _pb_bytes(1, b"boot") + _pb_bytes(7, part_info) + _pb_bytes(8, op)
        manifest = _pb_varint(3, block_size) + _pb_bytes(13, part)

        header = b"CrAU" + struct.pack(">QQI", 2, len(manifest), 0)
        blob = header + manifest + xz_data

        stream = io.BytesIO(blob)
        bs, data_off, parts = payload.parse_manifest(stream)
        self.assertEqual(bs, block_size)
        self.assertIn("boot", parts)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "boot.img"
            payload.extract_partition(stream, bs, data_off, parts["boot"], out)
            self.assertEqual(out.read_bytes(), part_data)


if __name__ == "__main__":
    unittest.main()

"""Pure-Python reader for Android A/B OTA `payload.bin` (CrAU v2) full updates.

Supports REPLACE (0), REPLACE_BZ (1), ZERO (6), DISCARD (7), REPLACE_XZ (8),
and REPLACE_ZSTD (14) without requiring external protobuf bindings.
"""
import bz2
import lzma
import struct

from . import image
from .config import ConfigError

MAGIC = b"CrAU"
OP_REPLACE = 0
OP_REPLACE_BZ = 1
OP_ZERO = 6
OP_DISCARD = 7
OP_REPLACE_XZ = 8
OP_REPLACE_ZSTD = 14


def _varint(buf, pos):
    value, shift = 0, 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        value |= (b & 0x7f) << shift
        if not (b & 0x80):
            return value, pos
        shift += 7
        if shift > 63:
            raise ConfigError("malformed protobuf varint in payload.bin")
    raise ConfigError("truncated protobuf varint in payload.bin")


def _fields(buf):
    pos, limit = 0, len(buf)
    while pos < limit:
        tag, pos = _varint(buf, pos)
        field_no, wire = tag >> 3, tag & 7
        if wire == 0:
            val, pos = _varint(buf, pos)
        elif wire == 1:
            val, pos = struct.unpack_from("<Q", buf, pos)[0], pos + 8
        elif wire == 2:
            n, pos = _varint(buf, pos)
            if pos + n > limit:
                raise ConfigError("truncated length-delimited field in payload.bin")
            val, pos = buf[pos:pos+n], pos + n
        elif wire == 5:
            val, pos = struct.unpack_from("<I", buf, pos)[0], pos + 4
        else:
            raise ConfigError(f"unsupported protobuf wire type {wire} in payload.bin")
        yield field_no, val


def _parse_extent(buf):
    start, count = 0, 0
    for f, v in _fields(buf):
        if f == 1:
            start = v
        elif f == 2:
            count = v
    return start, count


def _parse_op(buf):
    op = dict(type=0, data_offset=0, data_length=0, dst_extents=[])
    for f, v in _fields(buf):
        if f == 1:
            op["type"] = v
        elif f == 2:
            op["data_offset"] = v
        elif f == 3:
            op["data_length"] = v
        elif f == 6:
            op["dst_extents"].append(_parse_extent(v))
    return op


def _parse_partition(buf):
    part = dict(name="", size=0, operations=[])
    for f, v in _fields(buf):
        if f == 1:
            part["name"] = v.decode("utf-8", "replace")
        elif f == 7:
            for sf, sv in _fields(v):
                if sf == 1:
                    part["size"] = sv
        elif f == 8:
            part["operations"].append(_parse_op(v))
    return part


def parse_manifest(stream):
    """Read CrAU v2 header and manifest; return (block_size, data_offset, {name: partition})."""
    header = stream.read(24)
    if len(header) < 24 or header[:4] != MAGIC:
        raise ConfigError("not an Android A/B payload.bin (missing CrAU magic)")
    version, manifest_size, sig_size = struct.unpack(">QQI", header[4:24])
    if version != 2:
        raise ConfigError(f"unsupported payload.bin format version {version} (expected 2)")
    if not 0 < manifest_size <= 64 << 20:
        raise ConfigError("invalid payload.bin manifest size")
    raw = stream.read(manifest_size)
    if len(raw) != manifest_size:
        raise ConfigError("truncated payload.bin manifest")
    block_size = 4096
    partitions = {}
    for f, v in _fields(raw):
        if f == 3:
            block_size = v
        elif f == 13:
            p = _parse_partition(v)
            if p["name"]:
                partitions[p["name"]] = p
    data_offset = 24 + manifest_size + sig_size
    return block_size, data_offset, partitions


def extract_partition(stream, block_size, data_offset, part, out_path):
    """Write a full A/B partition image from payload.bin into out_path."""
    with out_path.open("wb") as out:
        if part["size"]:
            out.truncate(part["size"])
        for op in part["operations"]:
            kind = op["type"]
            if kind in (OP_ZERO, OP_DISCARD):
                continue
            if kind not in (OP_REPLACE, OP_REPLACE_BZ, OP_REPLACE_XZ, OP_REPLACE_ZSTD):
                raise ConfigError(f"unsupported incremental payload op {kind} in partition {part['name']}; need a full OTA")
            stream.seek(data_offset + op["data_offset"])
            blob = stream.read(op["data_length"])
            if len(blob) != op["data_length"]:
                raise ConfigError(f"truncated payload data in partition {part['name']}")
            if kind == OP_REPLACE:
                data = blob
            elif kind == OP_REPLACE_BZ:
                data = bz2.decompress(blob)
            elif kind == OP_REPLACE_XZ:
                data = lzma.decompress(blob)
            elif kind == OP_REPLACE_ZSTD:
                data = image._decompress_zstd(blob)
                if data is None:
                    raise ConfigError(f"failed to decompress ZSTD block in {part['name']}")
            pos = 0
            for start_block, num_blocks in op["dst_extents"]:
                span = num_blocks * block_size
                out.seek(start_block * block_size)
                out.write(data[pos:pos+span])
                pos += span
        if part["size"]:
            out.truncate(part["size"])

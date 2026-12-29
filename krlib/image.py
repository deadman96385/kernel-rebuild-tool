"""Separate legacy Android boot containers, ARM kernel images and board trees."""
from hashlib import sha256
import re
import struct
import zlib

from .config import ConfigError

FDT = b"\xd0\x0d\xfe\xed"
ZIMAGE = b"\x18\x28\x6f\x01"
BANNER = re.compile(rb"Linux version (\d[^\0\n]{10,600})")


def boot(data):
    """Read only the kernel field. Ramdisks can contain other banners and configs."""
    if not data.startswith(b"ANDROID!") or len(data) < 1632:
        raise ConfigError("expected a legacy Android boot image")
    size, = struct.unpack_from("<I", data, 8)
    page, version = struct.unpack_from("<II", data, 36)
    if version in (3, 4) or not 2048 <= page <= 65536 or page & (page-1) or not 0 < size <= len(data)-page:
        raise ConfigError("unsupported or truncated Android boot header (expected v0-v2)")
    return data[page:page+size], dict(header_version=version if version <= 2 else 0,
                                      page_size=page, kernel_size=size)


def fdt_size(data, offset, limit):
    if offset+40 > limit or data[offset:offset+4] != FDT:
        raise ConfigError(f"invalid flattened device tree at {offset}")
    size, structure, strings = struct.unpack_from(">III", data, offset+4)
    if not (40 <= structure < size and 40 <= strings <= size and offset+size <= limit):
        raise ConfigError(f"invalid device tree bounds at {offset}")
    return size


def split(data):
    if data.startswith(b"ANDROID!"):
        data, _ = boot(data)
    if data[36:40] != ZIMAGE:
        return data, []
    if len(data) < 48:
        raise ConfigError("truncated zImage header")
    start, end = struct.unpack_from("<II", data, 40)
    size = end-start
    if not 48 <= size <= len(data):
        raise ConfigError("invalid ARM zImage extent")
    trees = []
    pos = size
    while pos < len(data):
        if data[pos:pos+4] != FDT:
            if not data[pos:].strip(b"\0"):
                break
            if pos % 4 and not any(data[pos:pos+(-pos % 4)]):
                pos += -pos % 4
                continue
            raise ConfigError(f"unrecognized data after ARM zImage at {pos}")
        n = fdt_size(data, pos, len(data))
        trees.append(data[pos:pos+n])
        pos += n
    return data[:size], trees


def overlays(data):
    if len(data) < 32:
        raise ConfigError("truncated Android DT table")
    magic, total, header, stride, count, offset = struct.unpack_from(">6I", data)
    if (magic != 0xd7b7ab1e or not 32 <= header <= offset or stride < 32 or
            not count or not offset+count*stride <= total <= len(data)):
        raise ConfigError("invalid Android DT table")
    for i in range(count):
        n, pos, ident, rev = struct.unpack_from(">4I", data, offset+i*stride)
        if pos < offset+count*stride or pos+n > total or fdt_size(data, pos, pos+n) != n:
            raise ConfigError(f"invalid DT table entry {i}")
        yield data[pos:pos+n], dict(id=ident, rev=rev)


def unpack(data):
    """Return a complete gzip stream containing Linux, never a partial inflate."""
    if BANNER.search(data) and not data.startswith(b"\x1f\x8b"):
        return data
    for match in re.finditer(b"\x1f\x8b\x08", data):
        stream = zlib.decompressobj(31)
        try:
            out = stream.decompress(data[match.start():], 256 << 20)
        except zlib.error:
            continue
        if stream.eof and BANNER.search(out):
            return out
    if data.startswith(b"\x1f\x8b") or data[36:40] == ZIMAGE:
        raise ConfigError("no complete gzip Linux payload found")
    return data


def compare(stock, trial):
    def describe(path):
        raw, trees = split(path.read_bytes())
        payload = unpack(raw)
        banner = BANNER.search(payload)
        if not banner:
            raise ConfigError(f"no Linux banner in {path}")
        return dict(kernel_sha256=sha256(raw).hexdigest(), image_sha256=sha256(payload).hexdigest(),
                    image_bytes=len(payload), banner=banner[1].decode(errors="replace"),
                    appended_dtbs=[sha256(tree).hexdigest() for tree in trees])

    a, b = describe(stock), describe(trial)
    same = a["image_sha256"] == b["image_sha256"]
    trees = a["appended_dtbs"] == b["appended_dtbs"]
    return dict(stock=a, trial=b, image_match=same, appended_dtbs_match=trees,
                kernel_bytes_match=a["kernel_sha256"] == b["kernel_sha256"],
                status="match" if same and trees else "different")

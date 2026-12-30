"""Separate Android boot containers (v0-v4, vendor_boot), kernel images and board trees."""
import bz2
from hashlib import sha256
import lzma
import re
import shutil
import struct
import subprocess
import zlib

from .config import ConfigError

FDT = b"\xd0\x0d\xfe\xed"
ZIMAGE = b"\x18\x28\x6f\x01"
LZ4_FRAME = b"\x04\x22\x4d\x18"
LZ4_LEGACY = b"\x02\x21\x4c\x18"
XZ_MAGIC = b"\xfd7zXZ\x00"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
BANNER = re.compile(rb"Linux version (\d[^\0\n]{10,600})")


def boot(data):
    """Read only the kernel field from Android boot.img v0-v4. Ramdisks can contain other banners."""
    if not data.startswith(b"ANDROID!") or len(data) < 1632:
        raise ConfigError("expected an Android boot image")
    size, = struct.unpack_from("<I", data, 8)
    page, version = struct.unpack_from("<II", data, 36)
    if version in (3, 4):
        header_size, = struct.unpack_from("<I", data, 20)
        page = 4096
        if header_size < 1580 or not 0 < size <= len(data) - page:
            raise ConfigError(f"truncated or invalid Android boot v{version} header")
        return data[page:page+size], dict(header_version=version, page_size=page, kernel_size=size)
    if version > 4 or not 2048 <= page <= 65536 or page & (page-1) or not 0 < size <= len(data)-page:
        raise ConfigError("unsupported or truncated Android boot header (expected v0-v4)")
    return data[page:page+size], dict(header_version=version if version <= 2 else 0,
                                      page_size=page, kernel_size=size)


def vendor_boot(data):
    """Extract the DTB payload and metadata from an Android vendor_boot v3/v4 image."""
    if not data.startswith(b"VNDRBOOT") or len(data) < 2112:
        raise ConfigError("expected an Android vendor_boot image")
    version, page = struct.unpack_from("<II", data, 8)
    if version not in (3, 4) or not 2048 <= page <= 65536 or page & (page-1):
        raise ConfigError(f"unsupported vendor_boot header version {version}")
    ramdisk_size, = struct.unpack_from("<I", data, 24)
    header_size, dtb_size = struct.unpack_from("<II", data, 2096)
    align = lambda n: ((n + page - 1) // page) * page
    dtb_offset = align(header_size) + align(ramdisk_size)
    if dtb_size and dtb_offset + dtb_size > len(data):
        raise ConfigError("truncated vendor_boot DTB region")
    dtb_blob = data[dtb_offset:dtb_offset+dtb_size] if dtb_size else b""
    trees, pos = [], 0
    while pos < len(dtb_blob):
        if dtb_blob[pos:pos+4] != FDT:
            if not dtb_blob[pos:].strip(b"\0"):
                break
            raise ConfigError(f"unrecognized data in vendor_boot DTB at {pos}")
        n = fdt_size(dtb_blob, pos, len(dtb_blob))
        trees.append(dtb_blob[pos:pos+n])
        pos += n
    return trees, dict(header_version=version, page_size=page, ramdisk_size=ramdisk_size, dtb_size=dtb_size)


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


def _decompress_lz4(blob):
    """Decompress LZ4 frame or Linux legacy LZ4 stream via python-lz4 or lz4 CLI."""
    if blob.startswith(LZ4_FRAME):
        try:
            import lz4.frame
            return lz4.frame.decompress(blob)
        except ImportError:
            pass
        except RuntimeError:
            return None
    if blob.startswith(LZ4_LEGACY):
        try:
            import lz4.block
            out, pos = bytearray(), 4
            while pos + 4 <= len(blob):
                chunk_size, = struct.unpack_from("<I", blob, pos)
                pos += 4
                if chunk_size == 0 or chunk_size == 0x184C2102:
                    break
                if pos + chunk_size > len(blob):
                    break
                out += lz4.block.decompress(blob[pos:pos+chunk_size], uncompressed_size=8 << 20)
                pos += chunk_size
            return bytes(out) if out else None
        except ImportError:
            pass
        except Exception:
            return None
    if cli := shutil.which("lz4"):
        p = subprocess.run([cli, "-d", "-c"], input=blob, capture_output=True)
        if p.returncode == 0 and p.stdout:
            return p.stdout
        return None
    raise ConfigError("LZ4 kernel image requires `pip install lz4` or the `lz4` CLI tool")


def _decompress_zstd(blob):
    """Decompress a ZSTD stream via python zstandard or zstd CLI."""
    try:
        import zstandard
        return zstandard.ZstdDecompressor().decompress(blob, max_output_size=256 << 20)
    except ImportError:
        pass
    except Exception:
        return None
    if cli := shutil.which("zstd"):
        p = subprocess.run([cli, "-d", "-c"], input=blob, capture_output=True)
        if p.returncode == 0 and p.stdout:
            return p.stdout
        return None
    raise ConfigError("ZSTD kernel image requires `pip install zstandard` or the `zstd` CLI tool")


def unpack(data):
    """Return a complete uncompressed Linux payload (raw, gzip, LZ4, XZ, ZSTD, or bzip2)."""
    compressed_prefix = data.startswith((b"\x1f\x8b", LZ4_FRAME, LZ4_LEGACY, XZ_MAGIC, ZSTD_MAGIC, b"BZh"))
    if BANNER.search(data) and not compressed_prefix:
        return data
    if data.startswith((LZ4_FRAME, LZ4_LEGACY)):
        out = _decompress_lz4(data)
        if out and BANNER.search(out):
            return out
        raise ConfigError("no complete LZ4 Linux payload found")
    if data.startswith(ZSTD_MAGIC):
        out = _decompress_zstd(data)
        if out and BANNER.search(out):
            return out
        raise ConfigError("no complete ZSTD Linux payload found")
    for match in re.finditer(b"\x1f\x8b\x08", data):
        stream = zlib.decompressobj(31)
        try:
            out = stream.decompress(data[match.start():], 256 << 20)
        except zlib.error:
            continue
        if stream.eof and BANNER.search(out):
            return out
    for match in re.finditer(re.escape(XZ_MAGIC), data):
        try:
            dec = lzma.LZMADecompressor()
            out = dec.decompress(data[match.start():], 256 << 20)
        except lzma.LZMAError:
            continue
        if dec.eof and BANNER.search(out):
            return out
    for match in re.finditer(b"BZh[1-9]", data):
        try:
            dec = bz2.BZ2Decompressor()
            out = dec.decompress(data[match.start():], 256 << 20)
        except OSError:
            continue
        if dec.eof and BANNER.search(out):
            return out
    for magic, fn in ((LZ4_LEGACY, _decompress_lz4), (LZ4_FRAME, _decompress_lz4), (ZSTD_MAGIC, _decompress_zstd)):
        at = data.find(magic)
        if at > 0:
            out = fn(data[at:])
            if out and BANNER.search(out):
                return out
    if compressed_prefix or data[36:40] == ZIMAGE:
        raise ConfigError("no complete compressed Linux payload found")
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

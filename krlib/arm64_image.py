"""One decoded ARM64 kernel image, shared by the arm64 diagnostics so each file is decoded once."""
from bisect import bisect_right
from collections import defaultdict
from functools import cached_property
import re
import struct

from . import builtins, stock
from .config import ConfigError

RELATIVE = struct.pack("<Q", 1027)                         # R_AARCH64_RELATIVE
TEXT = re.compile(rb"[\x01\t\n\r\x1b -~]*\Z")


def plain(name):
    """A symbol name without the counters LTO adds."""
    return re.sub(r"\.[0-9]+(?=\.|$)", "", name)


class Image:
    def __init__(self, data, origin=None, table=None):
        if data[56:60] != b"ARM\x64":
            raise ConfigError("expected ARM64 Image")
        self.data = data
        self.origin, self.table = (origin, table) if table is not None else builtins.symbol_table(data)

    @cached_property
    def places(self):
        """Sorted offsets, and the plain names at each offset."""
        names = defaultdict(set)
        for off, kind, name in self.table:
            if kind not in "Aa":
                names[off].add(plain(name))
        offsets = sorted(names)
        return offsets, [names[o] for o in offsets]

    @cached_property
    def copies(self):
        """Every offset of each plain name, in order."""
        seen = defaultdict(set)
        for off, kind, name in self.table:
            if kind not in "Aa":
                seen[plain(name)].add(off)
        return {n: sorted(o) for n, o in seen.items()}

    @cached_property
    def unique(self):
        """Names that stand for one address only."""
        return {n: o[0] for n, o in self.copies.items() if len(o) == 1}

    def locate(self, off):
        """(names, distance) of the nearest symbol at or below this offset."""
        offsets, names = self.places
        i = bisect_right(offsets, off)-1
        return (names[i], off-offsets[i]) if i >= 0 else (frozenset(), off)

    def string(self, off, limit=1024):
        """Printable text at this offset, or None."""
        if not 0 <= off < len(self.data):
            return None
        end = self.data.find(b"\0", off, off+limit)
        return self.data[off:end] if end >= 0 and TEXT.match(self.data[off:end]) else None

    @cached_property
    def pointers(self):
        """Offset to target offset for every relative relocation the image carries."""
        found, at = {}, self.data.find(RELATIVE)
        while at >= 0:
            if at % 8 == 0 and at >= 8 and at+16 <= len(self.data):
                where, _, value = struct.unpack_from("<QQQ", self.data, at-8)
                if 0 <= where-self.origin < len(self.data) and value >= self.origin:
                    found[where-self.origin] = value-self.origin
            at = self.data.find(RELATIVE, at+1)
        return found


_loaded = {}


def load(path):
    info = path.stat()
    key = str(path), info.st_mtime_ns, info.st_size
    if key not in _loaded:
        _loaded[key] = Image(stock.kernel_bytes(path))
    return _loaded[key]


def pair(dev):
    """Stock and rebuilt image of this device."""
    if getattr(dev, "trial", None):
        from .patch_series import require_built
        require_built(dev)
    return load(dev.stock_kernel), load(dev.out/"arch/arm64/boot/Image")

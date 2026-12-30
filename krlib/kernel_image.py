"""One decoded ARM or ARM64 kernel image, shared by the kernel diagnostics so each file is decoded once."""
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


ARM_ONLY = {"__proc_info_begin", "__arch_info_begin"}       # from the linker script of 32-bit ARM


def architecture(data, table):
    """An ARM64 Image names itself. An ARM Image has no header, so its own symbols decide."""
    if data[56:60] == b"ARM\x64":
        return "arm64"
    if ARM_ONLY <= {name for _, _, name in table}:
        return "arm"
    raise ConfigError("expected an ARM or ARM64 Image")


def label(image, off):
    names, away = image.locate(off)
    text = image.string(off) if away else None
    if text and len(text) > 3:
        return repr(text.decode("ascii"))[:110]
    return (min(names) if names else "?")+(f"+{away:#x}" if away else "")


class Image:
    def __init__(self, data, origin=None, table=None):
        self.data = data
        self.origin, self.table = (origin, table) if table is not None else builtins.symbol_table(data)
        self.arch = architecture(data, self.table)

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

    @cached_property
    def _init(self):
        """Range of initialization data, which the symbol table marks as text."""
        names = {n: o for o, _, n in self.table if n in ("_einittext", "__alt_instructions", "__setup_start", "_sdata")}
        start = names.get("__alt_instructions", names.get("__setup_start"))
        if start is None or start < names.get("_einittext", 0):
            return 0, 0
        return start, names.get("_sdata", len(self.data))

    def require(self, arch):
        """A reader for one architecture finds nonsense in the other, so it must refuse."""
        if self.arch != arch:
            raise ConfigError(f"this check reads {arch} code, the kernel is {self.arch}")

    def is_code(self, off):
        return not self._init[0] <= off < self._init[1]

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
    def fixups(self):
        """Offset of each instruction that may fault, to where it then continues. ARM64 only."""
        self.require("arm64")
        names = {n: o for o, _, n in self.table if n in ("__start___ex_table", "__stop___ex_table")}
        if len(names) != 2:
            return {}
        found = {}
        for at in range(names["__start___ex_table"], names["__stop___ex_table"]-7, 8):
            fault, target = struct.unpack_from("<ii", self.data, at)
            found[at+fault] = at+4+target
        return found

    @cached_property
    def pointers(self):
        """Offset to target offset for every relative relocation the image carries. An ARM image has none."""
        self.require("arm64")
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
    images = load(dev.stock_kernel), load(built(dev))
    for image in images:
        image.require(dev.arch)
    return images


def built(dev):
    """The kernel image this device's build produces."""
    if dev.arch not in ("arm", "arm64"):
        raise ConfigError(f"no kernel reader for {dev.arch}")
    return dev.out/f"arch/{dev.arch}/boot/Image"

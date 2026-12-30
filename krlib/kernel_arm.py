"""The 32-bit ARM side of `kernel_report`: judge every function and named table of one linked kernel against stock.

`image_align` gives the verdict. This module turns it into the rows that the report shows for both architectures.
"""
from collections import Counter, defaultdict
from functools import lru_cache
import struct

from . import image_align, kernel_image, link_relocs
from .config import ConfigError
from .image_align import rotated, signed

UNNAMED = 0x4000
LOW, HIGH = 0x30, 0x34                                     # MOVW and MOVT


def place(side, name):
    at = [o for o, names in zip(side.offsets, side.names) if name in names]
    if len(at) != 1:
        raise ConfigError(f"no unique {name}")
    return at[0]


def rodata(side):
    """Address range of read-only data."""
    return tuple(side.origin+place(side, name) for name in ("__start_rodata", "__end_rodata"))


class Reader:
    """The addresses that the code of one ARM image uses. `relocated` holds the offsets the linker filled in, if known."""
    def __init__(self, image, relocated=None):
        self.image, self.relocated = image, relocated

    def read(self, off, size):
        """Words, and {index: (target offset, kind)}. Kind `page` marks a word that only holds a part of an address."""
        words = list(struct.unpack_from(f"<{size//4}I", self.image.data, off))
        origin, limit = self.image.origin, len(self.image.data)+(64 << 20)
        refs, low = {}, {}

        def address(value, n):
            return 0 <= value-origin < limit and (self.relocated is None or off+4*n in self.relocated)
        for n, word in enumerate(words):
            if word >> 28 == 15:
                continue
            code, register = word >> 20 & 0xFF, word >> 12 & 15
            if word >> 25 & 7 == 5:
                target = off+4*n+8+4*signed(word & 0xFFFFFF, 24)
                if not off <= target < off+size:
                    refs[n] = target, "call" if word >> 24 & 1 else "jump"
            elif code == LOW:
                low[register] = n, word >> 4 & 0xF000 | word & 0xFFF
            elif code == HIGH and register in low:
                at, half = low[register]
                value = (word >> 4 & 0xF000 | word & 0xFFF) << 16 | half
                if address(value, n):
                    refs[at], refs[n] = (value-origin, "page"), (value-origin, "address")
            elif word >> 16 & 0xF7F == 0x51F:
                at = 4*n+8+(word & 0xFFF)*(1 if word >> 23 & 1 else -1)
                if 0 <= at < size and not at % 4 and address(words[at//4], at//4):
                    refs[n], refs[at//4] = (words[at//4]-origin, "address"), (words[at//4]-origin, "page")
        return words, refs


def difference(x, y):
    """Name the field that differs between two ARM instructions of the same form."""
    delta, group = x ^ y, x >> 25 & 7
    if x >> 28 == 15 or delta >> 28:
        return "code", "", ""
    kinds = [w >> 20 & 0xFF for w in (x, y)]
    if set(kinds) <= {LOW, 0x3A} and not delta & 0xF000 or kinds == [HIGH, HIGH] and not delta & 0xF000:
        # The compiler takes MOV or MOVW, whichever can hold the number.
        return "value", *(hex(rotated(w) if k == 0x3A else w >> 4 & 0xF000 | w & 0xFFF) for w, k in zip((x, y), kinds))
    if group == 1 and not delta & ~0xFFF:
        return "value", *(hex(rotated(w)) for w in (x, y))
    sign = [1 if w >> 23 & 1 else -1 for w in (x, y)]
    if group == 2 and not delta & ~0x800FFF:
        return "field", *(f"{s*(w & 0xFFF):#x}" for w, s in zip((x, y), sign))
    if group == 0 and x & 0x400090 == 0x400090 and x & 0x60 and not delta & ~0x800F0F:
        return "field", *(f"{s*(w >> 4 & 0xF0 | w & 15):#x}" for w, s in zip((x, y), sign))
    if group == 6 and x >> 24 & 1 and not delta & ~0x8000FF:
        return "field", *(f"{s*4*(w & 255):#x}" for w, s in zip((x, y), sign))
    if not delta & ~0xFFF0F and group in (0, 3) or not delta & ~0xFF000 and group in (1, 2):
        return "register", "", ""
    return "code", "", ""


class Pair:
    """Stock and one build, aligned by their symbol tables."""
    def __init__(self, a, b, relocated=None):
        self.images, self.relocated = (a, b), relocated
        self.sides = [image_align.Side(i.data) for i in (a, b)]
        self.alignment = image_align.Alignment(*self.sides, [rodata(s) for s in self.sides], relocated)
        self.readers = Reader(a), Reader(b, relocated)

    @property
    def code(self):
        """Offsets of all stock functions. Boot tables carry text symbols too, so the ranges decide what is code."""
        a, side = self.images[0], self.sides[0]
        end, first, last = (place(side, n) for n in ("__start_rodata", "_sinittext", "__arch_info_begin"))
        return sorted(o for o in {o for o, kind, _ in a.table if kind in "tTwW"} & side.index.keys()
                      if (o < end or first <= o < last) and o < len(a.data) and side.size(side.index[o]))

    def places(self, i, j, size):
        """Every place where two functions of one length differ, as [(offset, kind, stock, built)]."""
        (a, b), (old, new) = self.images, self.sides
        x, y = old.offsets[i], new.offsets[j]
        (u, p), (v, q) = self.readers[0].read(x, size), self.readers[1].read(y, size)
        found = []
        for n, (m, w) in enumerate(zip(u, v)):
            s, t = p.get(n), q.get(n)
            if s and t and s[1] == t[1]:
                if s[1] != "page" and not self.alignment.same(s[0]+old.origin, t[0]+new.origin):
                    texts = [i.string(o) for i, (o, _) in zip((a, b), (s, t))]
                    kind = "string" if all(k and len(k) > 3 for k in texts) and texts[0] != texts[1] else "target"
                    found.append((4*n, kind, kernel_image.label(a, s[0]), kernel_image.label(b, t[0])))
                    continue
                # The rest of the instruction must still agree.
                mask = 0xFF000000 if s[1] in ("call", "jump") else 0xFFF0F000 if m >> 20 & 0xFF in (LOW, HIGH) else 0
                if (m ^ w) & mask:
                    found.append((4*n, "code", "", ""))
            elif m != w:
                found.append((4*n, *difference(m, w)))
        return found


def functions(pair, part=0, parts=1):
    """One row per stock function, with its places. `cause` groups the open ones."""
    alignment, (old, new) = pair.alignment, pair.sides
    seen, wanted = Counter(), []
    for offset in pair.code:
        name = min(old.names[old.index[offset]]).removesuffix(".*")
        seen[name] += 1
        wanted.append((offset, name+(f"#{seen[name]}" if seen[name] > 1 else "")))
    for offset, name in wanted[part::parts]:
        i = old.index[offset]
        size = old.size(i)
        row = dict(symbol=name, stock_offset=hex(offset), size=size)
        verdict = alignment.code(i)[0]
        j = alignment.pairs.get(i)
        if j is None:
            yield dict(row, status="absent", cause="unpaired", words=size//4), []
            continue
        row["trial_offset"] = hex(new.offsets[j])
        if verdict == "agree":
            yield dict(row, status="same"), []
            continue
        row["cause"] = str(alignment.cause(i))
        if new.size(j) != size:
            yield dict(row, status="size", delta=new.size(j)-size, words=abs(new.size(j)-size)//4), []
            continue
        found = pair.places(i, j, size) if verdict not in ("unaligned", "outside-image") else []
        yield dict(row, status="different", words=len(found), reason=verdict), found


def objects(pair, tally=None):
    """Named data whose length or contents differ after pointers are resolved."""
    alignment, (old, new), (a, b) = pair.alignment, pair.sides, pair.images
    kinds = defaultdict(set)
    for offset, kind, _ in a.table:
        kinds[offset].add(kind)
    for i, offset in enumerate(old.offsets):
        size, j = old.size(i), alignment.pairs.get(i)
        # A linker boundary has no contents of its own. Unpaired names are in the list of symbols.
        if j is None or not size or not kinds[offset] <= set("DdRr") or offset+size > len(a.data) or new.offsets[j] >= len(b.data):
            continue
        if any(n.startswith("__kcrctab_") for n in old.names[i]):
            continue                                       # checksums, which `kernel_exports` compares
        if tally is not None:
            tally["data"] += 1
        verdict = alignment.table(i)[0]
        if verdict == "agree":
            continue
        row = dict(symbol=min(old.names[i]).removesuffix(".*"), stock_offset=hex(offset), trial_offset=hex(new.offsets[j]), size=size)
        if new.size(j) != size:
            yield dict(row, status="size", delta=new.size(j)-size)
            continue
        start, wrong, unsure, first = new.offsets[j], 0, 0, None
        # Text can start anywhere, and aligned pointers can follow it.
        edges = [0, *range(-offset % 4 or 4, size, 4), size]
        for at, end in zip(edges, edges[1:]):
            x, y = a.data[offset+at:offset+end], b.data[start+at:start+end]
            s, t = (int.from_bytes(w, "little") for w in (x, y))
            pointer = len(x) == 4 and not (start+at) % 4 and old.inside(s) and new.inside(t)
            if pointer:
                if x == y and pair.relocated is not None and start+at not in pair.relocated or alignment.same(s, t):
                    continue
                places = [(i, w-i.origin) for i, w in ((a, s), (b, t))]
                labels = [kernel_image.label(*p) for p in places]
                far = all(i.locate(o)[1] and i.string(o) is None for i, o in places)
                what = "pointer", *labels
                if labels[0] == labels[1] or far:          # nothing names what lies there
                    unsure += 1
                    continue
            elif x == y:
                continue
            else:
                what = "bytes", x.hex(), y.hex()
            if at > UNNAMED:                               # other data without a name follows this object
                unsure += 1
                continue
            wrong += 1
            first = first or (at, *what)
        if first:
            yield dict(row, status="different", words=wrong, unsure=unsure, first=hex(first[0]), reason=first[1], stock=first[2],
                       trial=first[3])
        elif unsure:
            yield dict(row, status="unsure", unsure=unsure, reason=verdict)


@lru_cache(maxsize=1)
def prepared(a, b, tree, out):
    """(the pair, a note when the link could not be repeated)."""
    try:
        relocated, note = link_relocs.collect(tree, out, b.data), ""
    except (ConfigError, OSError) as exc:
        relocated, note = None, f"No link records, so constants that look like addresses stay open: {exc}"
    return Pair(a, b, relocated), note

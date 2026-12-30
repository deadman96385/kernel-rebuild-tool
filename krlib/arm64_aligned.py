"""Compare ARM64 functions and data by meaning: every address is resolved to the symbol or text it points to."""
from collections import Counter, defaultdict
from difflib import SequenceMatcher
import re
from struct import unpack_from

from .arm64_drift import inventory

LOW = 0x3ffc00                                             # the 12-bit offset field
CALL_CLOBBERED = tuple(range(19))+(30,)


# Linker boundaries. The space up to the next symbol belongs to something else.
TEXT_EDGE = re.compile(r"__(hyp|idmap|init|exception|irqentry|softirqentry|kprobes|sched|cpuidle|lock|entry)\w*text\w*_(start|end|begin)"
                       r"|__(hyp_)?idmap_text_(start|end)|_(etext|stext|text|sinittext|einittext)|__init_(begin|end)")
DATA_EDGE = re.compile(r"__(start|stop|end)_\w+|__alt_instructions(_end)?|vdso_(start|end)|_fw_(start|end)|__\w+_(start|end|begin)"
                       r"|_(end|sdata|edata|data)")


def signed(value, bits):
    return (value ^ (1 << bits-1))-(1 << bits-1)


def describe(word):
    """(kind, base register, distance, registers written) of one instruction."""
    if word & 0x7c000000 == 0x14000000:
        return "call" if word >> 31 else "jump", 0, 4*signed(word & 0x3ffffff, 26), CALL_CLOBBERED if word >> 31 else ()
    if word & 0x1f000000 == 0x10000000:
        value = signed((word >> 29 & 3) | (word >> 3 & 0x1ffffc), 21)
        return "page" if word >> 31 else "adr", word & 31, value, (word & 31,)
    if word & 0x3b000000 == 0x18000000:
        return "literal", 0, 4*signed(word >> 5 & 0x7ffff, 19), (word & 31,)
    if word & 0xff000010 == 0x54000000 or word & 0x7e000000 == 0x34000000:
        return "branch", 0, 4*signed(word >> 5 & 0x7ffff, 19), ()
    if word & 0x7e000000 == 0x36000000:
        return "branch", 0, 4*signed(word >> 5 & 0x3fff, 14), ()
    if word & 0xfffffc1f == 0xd63f0000:                    # blr
        return "", 0, 0, CALL_CLOBBERED
    if word & 0x1c000000 == 0x14000000:                    # other branches and system instructions
        return "", 0, 0, (word & 31,) if word & 0xfff00000 == 0xd5300000 else ()
    base, low, rd = word >> 5 & 31, word >> 10 & 4095, word & 31
    if word & 0xffc00000 == 0x91000000:
        return "low", base, low, (rd,)
    if word & 0x0a000000 == 0x08000000:                    # loads and stores
        vector = word & 0x04000000
        if word & 0x3b000000 == 0x39000000:
            scale = 4 if vector and word & 0x00800000 else word >> 30
            return "low", base, low << scale, (rd,) if word & 0x00c00000 and not vector else ()
        # Pre and post indexing also change the base register.
        moved = (base,) if (word & 0x3b200400 == 0x38000400 or
                            word & 0x3a800000 == 0x28800000) else ()
        if vector:
            return "", 0, 0, moved
        both = word & 0x3a000000 == 0x28000000
        return "", 0, 0, moved+((rd, word >> 10 & 31) if both else (rd,))
    return "", 0, 0, (rd,)


class Reader:
    """Turn functions into comparable words plus the addresses they use."""
    def __init__(self, image):
        self.image, self.memo = image, {}

    def read(self, off, size):
        """Words with their address fields cleared, and {index: (target, kind)}."""
        words = list(unpack_from(f"<{size//4}I", self.image.data, off))
        refs, pages, memo = {}, {}, self.memo
        self.pages, self.lows = defaultdict(dict), {}
        for i, word in enumerate(words):
            info = memo.get(word)
            if info is None:
                info = memo[word] = describe(word)
            kind, base, value, writes = info
            if kind:
                pc = off+4*i
                if kind == "low":
                    if base in pages:
                        page, at = pages[base]
                        refs[i] = page+value, "address"
                        refs.pop(at, None)
                        words[i] = word & ~LOW
                    else:
                        self.lows[i] = base, value
                elif kind == "page":
                    target = (pc & ~4095)+(value << 12)
                    words[i] = word & 0x9f00001f
                    refs[i] = target, "page"
                    pages[base] = target, i
                    self.pages[base][i] = target
                    continue
                elif not off <= pc+value < off+size:
                    refs[i] = pc+value, kind
                    words[i] = word & (0xfc000000 if kind in ("call", "jump") else 0x9f00001f if kind == "adr"
                                       else 0xfff8001f if word & 0x7e000000 == 0x36000000 else 0xff00001f)
            if pages:
                for reg in writes:
                    pages.pop(reg, None)
        return words, refs


def elsewhere(ra, rb, i):
    """True when a page loaded in another branch makes this offset the same symbol. A lead, never a match."""
    if i not in ra.lows or i not in rb.lows:
        return False
    (base, x), (_, y) = ra.lows[i], rb.lows[i]
    old, new = ra.pages[base], rb.pages[base]
    return any(same_place(ra.image, rb.image, old[k]+x, new[k]+y) == "same" for k in old.keys() & new.keys())


def label(image, off):
    names, away = image.locate(off)
    text = image.string(off) if away else None
    if text and len(text) > 3:
        return repr(text.decode("ascii"))[:110]
    return (min(names) if names else "?")+(f"+{away:#x}" if away else "")


def same_place(a, b, x, y):
    """same, unsure, string or target. Only `same` is an established match."""
    old, gap = a.locate(x)
    new, other = b.locate(y)
    common = old & new if gap == other else ()
    s, t = a.string(x), b.string(y)
    # Merged strings have no symbol, so the same distance from a symbol does not prove the same text.
    if gap and other and s is not None and t is not None and s != t:
        return "string" if len(s) > 3 and len(t) > 3 else "unsure"
    # A repeated static name needs the same number of copies and the same position among them.
    if any(a.copies[n].index(x-gap) == b.copies[n].index(y-gap) for n in common if len(a.copies[n]) == len(b.copies[n])):
        return "same"
    if s is not None and s == t and len(s) > 3:
        return "same"
    # Unnamed constants and short text have no label, so compare what is stored there.
    block = a.data[x:x+16]
    if gap and other and x >= 0 and len(block) == 16 and any(block) and block == b.data[y:y+16]:
        return "same"
    if common:
        return "unsure"
    if s and t and len(s) > 3 and len(t) > 3:
        return "string"
    # Unnamed data after a symbol moves when its neighbours change size.
    return "target" if not gap and not other else "unsure"


def difference(x, y):
    """Name the field that differs between two instructions of the same form."""
    delta = x ^ y
    if x & 0x7e000000 == 0x36000000 and not delta & ~0x80f80000:
        return "bit", *(f"{(w >> 26 & 32) | (w >> 19 & 31)}" for w in (x, y))
    if x & 0x1f800000 == 0x12800000 and not delta & ~0x1fffe0:
        return "value", *(f"{w >> 5 & 0xffff:#x}" for w in (x, y))
    if x & 0x1f000000 == 0x11000000 and not delta & ~LOW:
        return "value", *(f"{w >> 10 & 4095:#x}" for w in (x, y))
    if x & 0x1f800000 == 0x12000000 and not delta & ~0x7ffc00:
        return "mask", *(f"{w >> 10 & 0x1fff:#x}" for w in (x, y))
    if x & 0x0a000000 == 0x08000000:
        if x & 0x3b000000 == 0x39000000 and not delta & ~LOW:
            scale = 4 if x & 0x04800000 == 0x04800000 else x >> 30
            return "field", *(f"{(w >> 10 & 4095) << scale:#x}" for w in (x, y))
        if x & 0x3b200000 == 0x38000000 and not delta & ~0x1ff000:
            return "field", *(f"{signed(w >> 12 & 511, 9):#x}" for w in (x, y))
        if x & 0x3a000000 == 0x28000000 and not delta & ~0x3f8000:
            return "field", *(f"pair {signed(w >> 15 & 127, 7)}" for w in (x, y))
    if not delta & ~0x1f7fff:
        return "register", "", ""
    return "code", "", ""


def functions(a, b, part=0, parts=1):
    """One row per stock function, with every difference that moved addresses do not explain."""
    left, right = inventory(a.table), inventory(b.table)
    ra, rb = Reader(a), Reader(b)
    for key in sorted(k for k in left if k[0] in "TtWw")[part::parts]:
        if TEXT_EDGE.fullmatch(key[1]):
            continue
        old, new = left[key], right.get(key, [])
        row = dict(symbol=key[1], stock_offset=hex(old[0][1]))
        if len(old) != 1 or len(new) != 1:
            # Repeated static names have no owner here. A missing copy is still a finding.
            yield dict(row, status="absent" if len(new) < len(old) else "repeated", words=len(old)-len(new)), []
            continue
        (_, x, size), (_, y, other) = old[0], new[0]
        row.update(trial_offset=hex(y), size=size)
        if not size or not other or (x | y | size | other) % 4 or x+size > len(a.data) or y+other > len(b.data):
            yield dict(row, status="unsure", unsure=1), []
            continue
        (u, p), (v, q) = ra.read(x, size), rb.read(y, other)
        if size != other:
            changed = max(size, other)//4
            if size+other < 60000:
                changed = sum(max(j-i, m-k) for op, i, j, k, m in SequenceMatcher(None, u, v, False).get_opcodes()
                              if op != "equal")
            yield dict(row, status="size", words=changed, delta=other-size), []
            continue
        found, unsure = [], 0
        if u != v:
            for i, (m, n) in enumerate(zip(u, v)):
                if m != n:
                    if not (m ^ n) & ~LOW and elsewhere(ra, rb, i):
                        unsure += 1
                    else:
                        found.append((4*i, *difference(m, n)))
        for i in p.keys() | q.keys():
            if u[i] != v[i]:
                continue
            if i not in p or i not in q or p[i][1] == "page" or q[i][1] == "page":
                unsure += 1
                continue
            verdict = same_place(a, b, p[i][0], q[i][0])
            if verdict == "unsure":
                unsure += 1
            elif verdict != "same":
                found.append((4*i, verdict, label(a, p[i][0]), label(b, q[i][0])))
        found.sort()
        yield dict(row, status="different" if found else "unsure" if unsure else "same",
                   words=len(found), unsure=unsure), found


def objects(a, b):
    """Named data whose length or contents differ after pointers are resolved."""
    left, right = inventory(a.table), inventory(b.table)
    for key in sorted(k for k in left.keys() & right.keys() if k[0] in "DdRr"):
        old, new = left[key], right[key]
        if len(old) != 1 or len(new) != 1 or DATA_EDGE.fullmatch(key[1]):
            continue
        (_, x, size), (_, y, other) = old[0], new[0]
        if not size or x+size > len(a.data) or not other or y+other > len(b.data):
            continue
        row = dict(symbol=key[1], stock_offset=hex(x), trial_offset=hex(y), size=size)
        if size != other:
            yield dict(row, status="size", delta=other-size)
            continue
        first = None
        wrong = unsure = 0
        for at in range(0, size, 8):
            m, n = a.pointers.get(x+at), b.pointers.get(y+at)
            stop = min(at+8, size)
            if m is not None and n is not None:
                verdict = same_place(a, b, m, n)
                unsure += verdict == "unsure"
                if verdict in ("target", "string"):
                    wrong += 1
                    first = first or (at, "pointer", label(a, m), label(b, n))
            elif (m is None) != (n is None) or a.data[x+at:x+stop] != b.data[y+at:y+stop]:
                wrong += 1
                first = first or (at, "bytes", *(label(i, r) if r is not None else i.data[o+at:o+stop].hex()
                                                 for i, r, o in ((a, m, x), (b, n, y))))
        if wrong or unsure:
            # A dynamic debug record keeps its line number in the fifth word.
            lines = wrong == 1 and first[0] == 32 and key[1].endswith(".descriptor")
            row.update(status="line" if lines else "different" if wrong else "unsure", words=wrong, unsure=unsure)
            if first:
                row.update(first=hex(first[0]), reason=first[1], stock=first[2], trial=first[3])
            yield row


def moves(a, b, settle=4):
    """Places where the distance between stock and rebuilt addresses changes and stays changed."""
    shifts = sorted((off, name, b.unique[name]-off) for name, off in a.unique.items() if name in b.unique)
    current = shifts[0][2] if shifts else 0
    for i in range(1, len(shifts)):
        off, name, shift = shifts[i]
        if shift != current and all(s[2] == shift for s in shifts[i:i+settle]):
            yield dict(stock_offset=hex(off), after=shifts[i-1][1], symbol=name, change=shift-current, shift=shift)
            current = shift


def causes(found, sources):
    """The same change in several functions usually has one source."""
    groups = defaultdict(set)
    for name, rows in found.items():
        for _, kind, x, y in rows:
            if kind not in ("register", "code"):
                groups[kind, x, y].add(name)
    for (kind, x, y), names in sorted(groups.items(), key=lambda g: (-len(g[1]), g[0])):
        if len(names) > 1:
            files = Counter(sources.get(n, "?") for n in sorted(names))
            yield dict(functions=len(names), kind=kind, stock=x, trial=y,
                       files=" ".join(f"{f}({n})" for f, n in files.most_common(4)),
                       names=" ".join(sorted(names)[:12]))

"""Rank instruction differences inside equal-sized ARM64 text spans. Diagnostic only."""
from collections import Counter
from struct import iter_unpack
import argparse

from .arm64_drift import inventory
from . import builtins, stock
from .config import Device, ConfigError


def category(x, y, page_regs):
    """Identify changed operand fields. Never infer equivalent code from the category."""
    delta = x ^ y
    # B / BL. A different opcode (including B vs BL) is always significant.
    if x & 0x7c000000 == 0x14000000 and delta < 1 << 26:
        return "branch"
    if x & 0x9f000000 in (0x90000000, 0x10000000) and not delta & ~0x60ffffe0:
        return "address"
    if x & 0x3b000000 == 0x18000000 and not delta & ~0xffffe0:
        return "address"
    # A nearby ADRP to the same register suggests a low page offset, but the
    # base register may have been reused. Keep these distinct from ADRP.
    if (x >> 5) & 31 in page_regs and not delta & ~0x3ffc00:
        if x & 0xffc00000 == 0x91000000 or x & 0x3b000000 == 0x39000000:
            return "possible_offset"
    return "other"


def classify(a, b):
    if len(a) != len(b) or len(a) % 4:
        raise ValueError("need paired ARM64 instruction words")
    counts = Counter()
    first = {}
    pages = {}
    for i, ((x,), (y,)) in enumerate(zip(iter_unpack("<I", a), iter_unpack("<I", b))):
        if x != y:
            field = category(x, y, {r for r, j in pages.items() if i-j <= 12})
            counts[field] += 1
            first.setdefault(field, i * 4)
        if x & 0x9f000000 == 0x90000000 and not (x ^ y) & ~0x60ffffe0:
            pages[x & 31] = i
    return counts, first


def compare(a, b, ta, tb, stats):
    left, right = inventory(ta), inventory(tb)
    for key in sorted(left.keys() & right.keys()):
        kind, name = key
        if kind not in "TtWw":
            continue
        if len(left[key]) != 1 or len(right[key]) != 1:
            stats["ambiguous"] += 1
            continue
        old, off, size = left[key][0]
        new, pos, newsize = right[key][0]
        if size != newsize or not size or size % 4 or off % 4 or pos % 4:
            stats["unpaired_size_or_alignment"] += 1
            continue
        if min(off, pos) < 0 or off+size > len(a) or pos+size > len(b):
            stats["outside"] += 1
            continue
        x, y = a[off:off+size], b[pos:pos+size]
        if x == y:
            stats["raw_equal"] += 1
            continue
        counts, first = classify(x, y)
        stats["different"] += 1
        stats["with_other"] += int(bool(counts["other"]))
        yield dict(kind=kind, symbol=name, stock_name=old, trial_name=new, size=size,
                   stock_offset=hex(off), trial_offset=hex(pos), changed_words=sum(counts.values()),
                   branch=counts["branch"], address=counts["address"],
                   possible_offset=counts["possible_offset"], other=counts["other"],
                   first_other=hex(first["other"]) if "other" in first else "")


def report(dev):
    a = stock.kernel_bytes(dev.stock_kernel)
    b = stock.kernel_bytes(dev.out/"arch/arm64/boot/Image")
    if any(x[56:60] != b"ARM\x64" for x in (a, b)):
        raise ConfigError("expected ARM64 Image")
    stats = Counter()
    rows = list(compare(a, b, builtins.symbol_table(a)[1], builtins.symbol_table(b)[1], stats))
    rows.sort(key=lambda r: (-r["other"], -r["changed_words"], r["symbol"]))
    path = dev.reports/"arm64-sites.tsv"
    stock.write(path, rows, ("kind symbol stock_name trial_name size stock_offset trial_offset "
                             "changed_words branch address possible_offset other first_other").split())
    print(path)
    print(dict(stats))
    print("Equal-sized span diagnostic. Categories describe encodings only. No byte is excluded from the strict check.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    report(Device(parser.parse_args().device))

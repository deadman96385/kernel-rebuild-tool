"""Compare ARM64 direct call and tail branch targets by caller, retaining multiplicity."""
import argparse
from collections import Counter, defaultdict
from struct import iter_unpack

from .arm64_drift import inventory
from . import builtins, stock
from .config import ConfigError, Device


def targets(index):
    result = defaultdict(set)
    for (kind, name), entries in index.items():
        if kind in "TtWw":
            for _, off, _ in entries:
                result[off].add(name)
    return {off: "|".join(sorted(names)) for off, names in result.items()}


def calls(data, entry, names):
    _, off, size = entry
    if not size or off < 0 or size < 0 or off % 4 or size % 4 or off+size > len(data):
        return None
    result = Counter()
    for j, (word,) in enumerate(iter_unpack("<I", data[off:off+size])):
        if word & 0x7c000000 != 0x14000000:
            continue
        disp = ((word & 0x3ffffff) ^ 0x2000000) - 0x2000000
        dest = off + 4*(j+disp)
        if dest in names and not off <= dest < off+size:
            result[("bl" if word >> 31 else "b", names[dest])] += 1
    return result


def compare(a, b, ta, tb, stats):
    left, right = inventory(ta), inventory(tb)
    src, dst = targets(left), targets(right)
    for kind, key in sorted(left.keys() & right.keys()):
        if kind not in "TtWw":
            continue
        x, y = left[kind, key], right[kind, key]
        if len(x) != 1 or len(y) != 1:
            stats["ambiguous"] += 1
            continue
        old, new = calls(a, x[0], src), calls(b, y[0], dst)
        if old is None or new is None:
            stats["unbounded_or_unaligned"] += 1
            continue
        stats["compared"] += 1
        if old == new:
            continue
        stats["different"] += 1
        for edge in sorted(old.keys() | new.keys()):
            if old[edge] != new[edge]:
                yield dict(kind=kind, caller=key, branch=edge[0], target=edge[1],
                           stock=old[edge], trial=new[edge], delta=new[edge]-old[edge],
                           stock_offset=hex(x[0][1]), trial_offset=hex(y[0][1]))


def report(dev):
    def read(path):
        data = stock.kernel_bytes(path)
        if data[56:60] != b"ARM\x64":
            raise ConfigError("expected ARM64 Image")
        return data, builtins.symbol_table(data)[1]
    a, ta = read(dev.stock_kernel)
    b, tb = read(dev.out/"arch/arm64/boot/Image")
    stats = Counter()
    rows = list(compare(a, b, ta, tb, stats))
    path = dev.reports/"arm64-calls.tsv"
    stock.write(path, rows, "kind caller branch target stock trial delta stock_offset trial_offset".split())
    print(path)
    print(dict(stats))
    print("Diagnostic only. B and BL encodings to named external spans may include data or thunks."
          " Indirect calls, instruction order and ambiguous callers require separate review.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    report(Device(parser.parse_args().device))

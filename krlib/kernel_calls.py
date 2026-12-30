"""Compare direct call and tail branch targets by caller, retaining multiplicity."""
import argparse
from collections import Counter, defaultdict
from struct import iter_unpack

from .kernel_drift import inventory
from . import kernel_image, stock
from .config import ConfigError, Device


def targets(index):
    result = defaultdict(set)
    for (kind, name), entries in index.items():
        if kind in "TtWw":
            for _, off, _ in entries:
                result[off].add(name)
    return {off: "|".join(sorted(names)) for off, names in result.items()}


def direct(word, arch):
    """(link, distance in words from this instruction) of a direct branch, or None."""
    if arch == "arm64":
        if word & 0x7c000000 == 0x14000000:
            return word >> 31, ((word & 0x3ffffff) ^ 0x2000000)-0x2000000
    elif arch == "arm":
        if word >> 28 != 15 and word >> 25 & 7 == 5:
            return word >> 24 & 1, ((word & 0xffffff) ^ 0x800000)-0x800000+2
    else:
        raise ConfigError(f"no call reader for {arch}")
    return None


def calls(data, entry, names, arch):
    _, off, size = entry
    if not size or off < 0 or size < 0 or off % 4 or size % 4 or off+size > len(data):
        return None
    result = Counter()
    for j, (word,) in enumerate(iter_unpack("<I", data[off:off+size])):
        branch = direct(word, arch)
        if branch is None:
            continue
        link, disp = branch
        dest = off + 4*(j+disp)
        if dest in names and not off <= dest < off+size:
            result[("bl" if link else "b", names[dest])] += 1
    return result


def compare(a, b, ta, tb, stats, arch):
    left, right = inventory(ta), inventory(tb)
    src, dst = targets(left), targets(right)
    for kind, key in sorted(left.keys() & right.keys()):
        if kind not in "TtWw":
            continue
        x, y = left[kind, key], right[kind, key]
        if len(x) != 1 or len(y) != 1:
            stats["ambiguous"] += 1
            continue
        old, new = calls(a, x[0], src, arch), calls(b, y[0], dst, arch)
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
    a, b = kernel_image.pair(dev)
    stats = Counter()
    rows = list(compare(a.data, b.data, a.table, b.table, stats, a.arch))
    path = dev.reports/f"{dev.arch}-calls.tsv"
    stock.write(path, rows, "kind caller branch target stock trial delta stock_offset trial_offset".split())
    print(path)
    print(dict(stats))
    print("Diagnostic only. B and BL encodings to named external spans may include data or thunks."
          " Indirect calls, instruction order and ambiguous callers require separate review.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    report(Device(parser.parse_args().device))

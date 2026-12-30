"""Pair the BUG and WARN records of two kernels by function and place, and list what differs."""
import argparse
import os
import struct
from collections import Counter, defaultdict
from . import kernel_image, stock
from .config import Device, ConfigError

ENTRY = struct.Struct("<iiHH")
ABSOLUTE = struct.Struct("<IIHH")
TRAP = {"arm64": 0xd4210000, "arm": 0xe7f001f2}            # brk 0x800 and the undefined instruction of ARM


def records(image, symbols, origin=None):
    """Yield (code offset, file, flags, line) for every BUG and WARN record.

    ARM64 records hold distances. ARM records hold addresses, which need the origin of the image.
    """
    def boundary(name):
        hits = [off for off, _, label in symbols if label == name]
        if len(hits) != 1:
            raise ConfigError("expected one symbol " + name)
        return hits[0]
    start = boundary("__start___bug_table")
    end = boundary("__stop___bug_table")
    if not 0 <= start < end <= len(image) or start % 4 or (end-start) % ENTRY.size:
        raise ConfigError("invalid diagnostic table size or range")
    for off in range(start, end, ENTRY.size):
        # On ARM64 both relative pointers use the beginning of the record.
        code, rel, line, flags = (ENTRY if origin is None else ABSOLUTE).unpack_from(image, off)
        if origin is not None:
            code, rel = code-origin-off, rel-origin-off
        pos = off + rel
        if not 0 <= off+code <= len(image)-4 or code % 4 or not 0 <= pos < len(image):
            raise ConfigError("invalid relative diagnostic reference")
        stop = image.find(b"\0", pos, pos+4096)
        if stop <= pos or not line:
            raise ConfigError("invalid diagnostic source location")
        yield off+code, image[pos:stop], flags, line


def of(image):
    """The records of a decoded image. A folder that all files share is where the kernel was built, so it is left out."""
    if image.arch == "arm64":
        return list(records(image.data, image.table))
    rows = list(records(image.data, image.table, image.origin))
    paths = {file for _, file, _, _ in rows if file.startswith(b"/")}
    root = len(os.path.commonprefix(sorted(paths)).rpartition(b"/")[0])+1 if len(paths) > 1 else 0
    return [(code, file[root:] if file in paths else file, flags, line) for code, file, flags, line in rows]


def locations(entries):
    return Counter((file, flags, line) for _, file, flags, line in entries)


def owned(image, entries):
    """{(function, which of its copies, copies): [(place in the function, file, flags, line, code offset)]}.

    Compilers repeat static names. Copies keep their order in the symbol table, so the position tells them apart.
    """
    found = defaultdict(list)
    for code, file, flags, line in entries:
        names, place = image.locate(code)
        name = min(names) if names else "?"
        copies = image.copies.get(name, ())
        found[name, copies.index(code-place) if code-place in copies else -1, len(copies)].append((place, file, flags, line, code))
    return found


def match(old, new):
    """Pairs of (stock, built) records of one function, and the rest of both sides."""
    old, new, pairs = sorted(old), sorted(new), []

    def take(key):
        waiting = defaultdict(list)
        for r in new:
            waiting[key(r)].append(r)
        for r in list(old):
            if waiting[key(r)]:
                other = waiting[key(r)].pop(0)
                pairs.append((r, other))
                old.remove(r)
                new.remove(other)
    take(lambda r: r[:4])                                  # place, file, flags and line
    take(lambda r: r[:3])                                  # another line
    # Code that moved inside the function keeps its order.
    groups = [defaultdict(list), defaultdict(list)]
    for side, group in zip((old, new), groups):
        for r in side:
            group[r[1:3]].append(r)
    for key in groups[0].keys() & groups[1].keys():
        if len(groups[0][key]) == len(groups[1][key]):
            pairs += zip(groups[0][key], groups[1][key])
            old = [r for r in old if r[1:3] != key]
            new = [r for r in new if r[1:3] != key]
    take(lambda r: r[1:4])                                 # the same warning, when their number differs
    take(lambda r: (r[1], r[3]))                           # the same source line with other flags
    take(lambda r: r[0])                                   # another file or other flags at the same place
    return pairs, old, new


def pair(a, b, x, y):
    """Pair the records `x` of stock with the records `y` of a build: [(function, stock, built)], None for a missing side."""
    left, right = owned(a, x), owned(b, y)
    for name in {k[0] for k in left.keys() ^ right.keys()}:
        # Another number of copies: their positions mean nothing, so judge all copies together.
        if len(a.copies.get(name, ())) != len(b.copies.get(name, ())):
            for side in (left, right):
                merged = [r for k in [k for k in side if k[0] == name] for r in side.pop(k)]
                if merged:
                    side[name, None, None] = merged
    result, lost, extra = [], [], []
    for key in sorted(left.keys() | right.keys(), key=str):
        pairs, old, new = match(left.get(key, ()), right.get(key, ()))
        result += [(key[0], r, s) for r, s in pairs]
        lost += [(key[0], r) for r in old]
        extra += [(key[0], r) for r in new]
    # Inlining can move a warning to another function.
    waiting = defaultdict(list)
    for name, r in extra:
        waiting[r[1:4]].append((name, r))
    for name, r in lost:
        if waiting[r[1:4]]:
            other, s = waiting[r[1:4]].pop(0)
            result.append((f"{name} -> {other}", r, s))
        else:
            result.append((name, r, None))
    return result+[(name, None, r) for rest in waiting.values() for name, r in rest]


def reason(name, old, new):
    """What differs between two paired records, or an empty text."""
    if not old or not new:
        return "stock only" if old else "trial only"
    return ("file" if old[1] != new[1] else "flags" if old[2] != new[2] else "line" if old[3] != new[3]
            else "function" if " -> " in name else "")


def diff(pairs):
    """One row for each kind of difference in a function."""
    rows = Counter()
    for name, old, new in pairs:
        if why := reason(name, old, new):
            shown = old or new
            rows[shown[1], name, shown[2], old and old[3], new and new[3], why] += 1
    for (file, name, flags, x, y, why), count in sorted(rows.items(), key=lambda r: (r[0][0], r[0][1], r[0][3] or 0, r[0][4] or 0)):
        yield dict(file=file.decode("utf-8", "backslashreplace"), function=name, flags=hex(flags), stock_line=x, trial_line=y,
                   delta=y-x if x and y else None, occurrences=count, reason=why)


def report(dev):
    a, b = kernel_image.pair(dev)
    x, y = of(a), of(b)
    pairs = pair(a, b, x, y)
    rows = list(diff(pairs))
    path = dev.reports/f"{dev.arch}-source.tsv"
    stock.write(path, rows, "file function flags stock_line trial_line delta occurrences reason".split())
    print(path)
    left, right = locations(x), locations(y)
    print("Stock", len(x), "trial", len(y), "exact occurrences", sum((left & right).values()))
    print("Only on stock", sum((left-right).values()), "only on trial", sum((right-left).values()))
    result = dict(stock=len(x), trial=len(y), paired=sum(bool(r and s) for _, r, s in pairs),
                  moved=sum(bool(r and s and r[0] != s[0]) for _, r, s in pairs),
                  reasons=Counter(filter(None, (reason(*p) for p in pairs))),
                  odd=[sum(int.from_bytes(i.data[r[0]:r[0]+4], "little") != TRAP[i.arch] for r in e) for i, e in ((a, x), (b, y))])
    print("Paired by function and place", result["paired"], "differences", dict(result["reasons"]))
    if any(result["odd"]):
        print("Records that do not point at a trap:", *result["odd"])
    print("Diagnostic only. The strict checker retains every byte.")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    report(Device(parser.parse_args().device))

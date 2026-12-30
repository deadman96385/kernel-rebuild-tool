"""Compare source locations in the ARM64 relative verbose diagnostic table."""
import argparse
import struct
from collections import Counter, defaultdict
from itertools import zip_longest
from . import builtins, stock
from .config import Device, ConfigError

ENTRY = struct.Struct("<iiHH")


def locations(image, symbols):
    def boundary(name):
        hits = [off for off, _, label in symbols if label == name]
        if len(hits) != 1:
            raise ConfigError("expected one symbol " + name)
        return hits[0]
    start = boundary("__start___bug_table")
    end = boundary("__stop___bug_table")
    if not 0 <= start < end <= len(image) or start % 4 or (end-start) % ENTRY.size:
        raise ConfigError("invalid diagnostic table size or range")
    rows = Counter()
    for off in range(start, end, ENTRY.size):
        # On ARM64 both relative pointers use the beginning of the record.
        code, rel, line, flags = ENTRY.unpack_from(image, off)
        pos = off + rel
        if not 0 <= off+code <= len(image)-4 or code % 4 or not 0 <= pos < len(image):
            raise ConfigError("invalid relative diagnostic reference")
        stop = image.find(b"\0", pos, pos+4096)
        if stop <= pos or not line:
            raise ConfigError("invalid diagnostic source location")
        rows[image[pos:stop], flags, line] += 1
    return rows


def diff(a, b):
    def group(extra):
        result = defaultdict(list)
        for name, flags, line in sorted(extra.elements()):
            result[name,flags].append(line)
        return result
    old, new = group(a-b), group(b-a)
    for key in sorted(old.keys() | new.keys()):
        name,flags = key
        pairs = Counter(zip_longest(old[key], new[key]))
        for (x,y),count in pairs.items():
            yield dict(file=name.decode('utf-8','backslashreplace'), flags=hex(flags), stock_line=x,
                       trial_line=y, delta=y-x if x and y else None, occurrences=count,
                       reason="line" if x and y else "stock only" if x else "trial only")


def report(dev):
    def read(path):
        data = stock.kernel_bytes(path)
        if data[56:60] != b"ARM\x64":
            raise ConfigError("expected ARM64 Image")
        return locations(data, builtins.symbol_table(data)[1])
    a,b = read(dev.stock_kernel),read(dev.out/"arch/arm64/boot/Image")
    rows = list(diff(a,b))
    path = dev.reports/"arm64-source.tsv"
    stock.write(path,rows,"file flags stock_line trial_line delta occurrences reason".split())
    print(path)
    print("Stock",sum(a.values()),"trial",sum(b.values()),"exact occurrences",sum((a & b).values()))
    print("Only on stock",sum((a-b).values()),"only on trial",sum((b-a).values()))
    print("Diagnostic only. Pairs are by line after exact matches for each file and flag set.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    report(Device(parser.parse_args().device))

"""Compare source locations in the BUG and WARN table."""
import argparse
import os
import struct
from collections import Counter, defaultdict
from itertools import zip_longest
from . import kernel_image, stock
from .config import Device, ConfigError

ENTRY = struct.Struct("<iiHH")
ABSOLUTE = struct.Struct("<IIHH")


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
    a, b = (locations(of(i)) for i in kernel_image.pair(dev))
    rows = list(diff(a,b))
    path = dev.reports/f"{dev.arch}-source.tsv"
    stock.write(path,rows,"file flags stock_line trial_line delta occurrences reason".split())
    print(path)
    print("Stock",sum(a.values()),"trial",sum(b.values()),"exact occurrences",sum((a & b).values()))
    print("Only on stock",sum((a-b).values()),"only on trial",sum((b-a).values()))
    print("Diagnostic only. Pairs are by line after exact matches for each file and flag set.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    report(Device(parser.parse_args().device))

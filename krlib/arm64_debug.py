"""Compare Linux arm64 dynamic-debug sites in 40-byte __verbose records."""
import argparse
import json
import struct
from collections import Counter, defaultdict
from . import builtins, stock
from .config import ConfigError, Device

RECORD = struct.Struct("<4QII")
RELATIVE = 1027


def read_sites(data, base, table):
    """Decode only file-backed strings. Support direct pointers or ELF64 RELA."""
    def boundary(name):
        offsets = [off for off, _, label in table if label == name]
        if len(offsets) != 1:
            raise ConfigError("missing or ambiguous " + name)
        return offsets[0]

    start = boundary("__start___verbose")
    end = boundary("__stop___verbose")
    if not (0 <= start < end <= len(data)) or start % 8 or (end-start) % RECORD.size:
        raise ConfigError("expected a nonempty array of aligned 40-byte _ddebug records")

    # Kernel images may lack ELF section headers. Only use relative fixups
    # whose destination is precisely one of the four string pointer slots.
    pointers = {}
    marker = struct.pack("<Q", RELATIVE)
    pos = 8
    while True:
        pos = data.find(marker, pos)
        if pos < 0 or pos+16 > len(data):
            break
        if pos % 8 == 0:
            target, _, value = struct.unpack_from("<QQQ", data, pos-8)
            slot = target-base
            if start <= slot < end and (slot-start) % RECORD.size in (0, 8, 16, 24):
                if slot in pointers:
                    raise ConfigError("duplicate _ddebug relocation")
                pointers[slot] = value
        pos += 1

    def string(slot, value):
        ptr = pointers.get(slot, value)
        if value and ptr != value:
            raise ConfigError("conflicting _ddebug pointer")
        offset = ptr-base
        if not 0 <= offset < len(data):
            raise ConfigError("_ddebug string outside Image")
        stop = data.find(b"\0", offset, offset+65536)
        if stop < 0:
            raise ConfigError("unterminated _ddebug string")
        return data[offset:stop]

    for off in range(start, end, RECORD.size):
        *values, bits, reserved = RECORD.unpack_from(data, off)
        mod, func, file, text = [string(off+8*i, v) for i, v in enumerate(values)]
        if not (mod and func and file) or bits >> 26 or reserved:
            raise ConfigError("unsupported _ddebug layout")
        yield (file, mod, func, text), (bits & 0x3ffff, bits >> 18, off)


def compare(left, right):
    """Report mismatches, retaining duplicate occurrences and both locations."""
    def group(seq):
        out = defaultdict(list)
        for key, item in seq:
            out[key].append(item)
        return out

    a, b = group(left), group(right)
    for key in sorted(a.keys() | b.keys()):
        x, y = a[key], b[key]
        # Cancel exact records before pairing duplicate format strings by line.
        common = Counter(i[:2] for i in x) & Counter(i[:2] for i in y)

        def remaining(seq):
            counts = common.copy()
            for item in sorted(seq):
                if counts[item[:2]]:
                    counts[item[:2]] -= 1
                else:
                    yield item

        old, new = list(remaining(x)), list(remaining(y))
        for i in range(max(len(old), len(new))):
            row = dict(zip(("file", "module", "function", "format"),
                           (json.dumps(s.decode("utf-8", "surrogateescape"), ensure_ascii=True)[1:-1] for s in key)))
            row["repeated"] = int(max(len(x), len(y)) > 1)
            for side, entries in (("stock", old), ("trial", new)):
                if i < len(entries):
                    line, flags, offset = entries[i]
                    row[side+"_line"] = line
                    row[side+"_flags"] = flags
                    row[side+"_offset"] = hex(offset)
            if i >= len(old):
                row["reason"] = "trial only"
            elif i >= len(new):
                row["reason"] = "stock only"
            else:
                row["delta"] = new[i][0] - old[i][0]
                row["reason"] = "flags" if new[i][1] != old[i][1] else "line"
            yield row


def report(dev):
    def load(path):
        data = stock.kernel_bytes(path)
        if data[56:60] != b"ARM\x64":
            raise ConfigError("expected ARM64 Image")
        return list(read_sites(data, *builtins.symbol_table(data)))

    left, right = load(dev.stock_kernel), load(dev.out/"arch/arm64/boot/Image")
    rows = list(compare(left, right))
    path = dev.reports/"arm64-debug.tsv"
    stock.write(path, rows, ("reason file module function stock_line trial_line delta stock_flags "
                             "trial_flags stock_offset trial_offset repeated format").split())
    print(path)
    print("Stock", len(left), "trial", len(right), "differences", dict(Counter(r["reason"] for r in rows)))
    print("Repeated sites are paired by line after exact matches. The strict checker retains every byte.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    report(Device(parser.parse_args().device))

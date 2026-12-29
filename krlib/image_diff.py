"""Compare a rebuilt kernel image with stock byte by byte and name every place that differs."""
import argparse
from bisect import bisect_right
import json
from pathlib import Path
import struct

from . import builtins, stock
from .config import ConfigError

NOTE = struct.pack("<III", 4, 20, 3)+b"GNU\0"


def build_id(data):
    """Range of the one GNU SHA-1 build ID, or None. The ID hashes debug data that the image does not contain."""
    at = data.find(NOTE)
    if at < 0 or data.find(NOTE, at+1) >= 0 or at+len(NOTE)+20 > len(data):
        return None
    return at+len(NOTE), at+len(NOTE)+20


def compare(old, new, old_symbols, new_symbols):
    """old_symbols and new_symbols are (offset, class, name) rows in table order."""
    ident = build_id(old)
    if ident != build_id(new):
        ident = None
    size = min(len(old), len(new))
    table = sorted((o, n) for o, _, n in old_symbols if o < len(old) and not n.startswith("$"))
    starts = [o for o, _ in table]
    places, total, outside = {}, 0, 0
    # Skip equal blocks first: almost all of a close image is equal.
    for block in range(0, size, 4096):
        stop = min(block+4096, size)
        if old[block:stop] == new[block:stop]:
            continue
        for at in range(block, stop):
            if old[at] == new[at]:
                continue
            total += 1
            if ident and ident[0] <= at < ident[1]:
                key = ("GNU build ID", ident[0])
            else:
                outside += 1
                i = bisect_right(starts, at)-1
                key = (table[i][1], table[i][0]) if i >= 0 else ("start of image", 0)
            row = places.setdefault(key, dict(name=key[0], start=key[1], first=at, bytes=0))
            row["bytes"] += 1
    names = [(k, n) for _, k, n in old_symbols] == [(k, n) for _, k, n in new_symbols]
    return dict(stock_bytes=len(old), rebuilt_bytes=len(new), different_bytes=total,
                outside_build_id=outside, symbols=len(old_symbols), symbol_order=names,
                symbol_addresses=names and [o for o, _, _ in old_symbols] == [o for o, _, _ in new_symbols],
                places=sorted(places.values(), key=lambda r: r["first"]), identical=old == new,
                identical_except_build_id=len(old) == len(new) and not outside)


def report(result):
    yield (f"size: stock {result['stock_bytes']:,}, rebuilt {result['rebuilt_bytes']:,}; "
           f"different bytes: {result['different_bytes']:,}, outside the build ID: {result['outside_build_id']:,}")
    yield (f"symbols: {result['symbols']:,}; same names and order: {result['symbol_order']}; "
           f"same addresses: {result['symbol_addresses']}")
    for row in result["places"]:
        yield f"{row['start']:#x}\t{row['name']}+{row['first']-row['start']:#x}\t{row['bytes']} bytes"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("stock", type=Path)
    p.add_argument("rebuilt", type=Path)
    p.add_argument("--json", type=Path, help="write the full result here")
    p.add_argument("--limit", type=int, default=60, help="how many places to print")
    args = p.parse_args(argv)
    old, new = stock.kernel_bytes(args.stock), stock.kernel_bytes(args.rebuilt)
    result = compare(old, new, builtins.symbol_table(old)[1], builtins.symbol_table(new)[1])
    lines = list(report(result))
    print("\n".join(lines[:2+args.limit]))
    if len(lines) > 2+args.limit:
        print(f"... and {len(lines)-2-args.limit} more places")
    if args.json:
        args.json.write_text(json.dumps(result, sort_keys=True, indent=1)+"\n")
    return 0 if result["identical_except_build_id"] else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ConfigError as error:
        raise SystemExit(f"error: {error}")

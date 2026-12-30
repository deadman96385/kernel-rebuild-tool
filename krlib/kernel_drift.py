"""Locate source differences of a kernel after compiler and LTO renumbering. This diagnostic cannot certify parity."""
import argparse
from collections import Counter, defaultdict
import re

from . import kernel_image, stock
from .config import Device


def inventory(table):
    """Keep the symbol class and multiplicity. Collapse only decimal compiler suffixes."""
    items = defaultdict(list)
    end = prev = None
    for off, kind, name in reversed(table):
        if off != prev:
            end, prev = prev, off
        if kind not in "TtWwDdRrBb":
            continue
        key = kind, re.sub(r"\.[0-9]+(?=\.|$)", "", name)
        items[key].append((name, off, end-off if end is not None else None))
    return items


def drift(stock_table, trial_table):
    a, b = inventory(stock_table), inventory(trial_table)
    for kind, key in sorted(a.keys() | b.keys()):
        old, new = a[kind, key], b[kind, key]
        row = dict(kind=kind, symbol=key, stock_count=len(old), trial_count=len(new))
        if len(old) != len(new):
            row.update(reason="count", delta=len(new)-len(old))
        elif len(old) == 1 and kind in "TtWw":
            if old[0][2] is None or new[0][2] is None or old[0][2] == new[0][2]:
                continue
            row.update(reason="span", delta=new[0][2]-old[0][2])
        else:
            continue
        for side, entries in (("stock", old), ("trial", new)):
            if len(entries) == 1:
                name, offset, size = entries[0]
                row.update({side+"_name": name, side+"_offset": hex(offset), side+"_size": size})
        yield row


def report(dev):
    a, b = kernel_image.pair(dev)
    rows = list(drift(a.table, b.table))
    rows.sort(key=lambda r: (r["reason"], -abs(r["delta"]), r["symbol"]))
    path = dev.reports/f"{dev.arch}-drift.tsv"
    stock.write(path, rows, "reason kind symbol delta stock_count trial_count stock_name stock_offset stock_size trial_name trial_offset trial_size".split())
    print(path)
    for group in ("TtWw", "DdRrBb"):
        counts = Counter()
        for r in rows:
            if r["kind"] not in group:
                continue
            if r["reason"] == "span":
                counts["changed spans"] += 1
            else:
                counts["stock excess" if r["delta"] < 0 else "trial excess"] += abs(r["delta"])
        print(group, dict(counts))
    print("Diagnostic only. All byte differences remain in scope.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    report(Device(parser.parse_args().device))

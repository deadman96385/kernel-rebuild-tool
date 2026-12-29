"""What is still open in one linked ARM kernel, by cause. Takes seconds and needs no profile or census.

BUILD is the kernel output directory, TREE its source tree.
"""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re

from . import builtins, image_align, link_relocs, stock
from .config import ConfigError, Device

SETTING = re.compile(r"^(?:# )?(CONFIG_\w+)(?:=(.*)| is not set)$")


def place(side, name):
    at = [o for o, names in zip(side.offsets, side.names) if name in names]
    if len(at) != 1:
        raise ConfigError(f"no unique {name}")
    return at[0]


def rodata(side):
    """Address range of read-only data."""
    return tuple(side.origin+place(side, name) for name in ("__start_rodata", "__end_rodata"))


def settings(text):
    return {m[1]: m[2] or "n" for line in text.splitlines() if (m := SETTING.match(line))}


def config_gaps(wanted, built):
    """Settings stock knows and the tree lacks, the reverse, and different values."""
    a, b = settings(wanted), settings(built)
    return dict(absent=[k for k in a if k not in b], extra=[k for k in b if k not in a],
                changed=[f"{k}: stock {a[k]}, built {b[k]}" for k in a if k in b and a[k] != b[k]])


def symbol_gaps(left, right):
    """Names on one side only, and names that are global on one side only."""
    kinds = []
    for table in (left, right):
        found = defaultdict(set)
        for _, kind, name in table:
            found[name].add(kind)
        kinds.append(found)
    a, b = kinds
    linkage = []
    for name in sorted(a.keys() & b.keys()):
        if len(a[name]) == len(b[name]) == 1 and a[name] != b[name]:
            x, y = min(a[name]), min(b[name])
            if x.lower() == y.lower():
                linkage.append(f"{name}: stock {x}, built {y}")
    return dict(stock_only=sorted(a.keys()-b.keys()), built_only=sorted(b.keys()-a.keys()), linkage=linkage)


def examine(blob, data, relocated=None):
    tables = [builtins.symbol_table(d)[1] for d in (blob, data)]
    sides = [image_align.Side(d) for d in (blob, data)]
    alignment = image_align.Alignment(*sides, [rodata(s) for s in sides], relocated)
    # Boot tables carry text symbols too, so the ranges decide what is code.
    end, first, last = (place(sides[0], n) for n in ("__start_rodata", "_sinittext", "__arch_info_begin"))
    code = sorted(o for o in {o for o, kind, _ in tables[0] if kind in "tTwW"} & sides[0].index.keys()
                  if o < end or first <= o < last)
    groups, agree = defaultdict(list), 0
    for offset in code:
        i = sides[0].index[offset]
        if offset >= len(blob) or not sides[0].size(i):
            continue
        if alignment.code(i)[0] == "agree":
            agree += 1
            continue
        cause = alignment.cause(i) if i in alignment.pairs else "unpaired"
        groups[str(cause)].append(dict(symbol=min(sides[0].names[i]), offset=offset))
    return dict(agree=agree, open={k: groups[k] for k in sorted(groups)}, symbols=symbol_gaps(*tables))


def run(dev, tree, out):
    tree, out = Path(tree).resolve(), Path(out).resolve()
    blob, data = stock.kernel_bytes(dev.stock_kernel), (out/"arch/arm/boot/Image").read_bytes()
    try:
        relocated, note = link_relocs.collect(tree, out, data), ""
    except ConfigError as exc:
        relocated, note = None, f"No link records, so constants that look like addresses stay open: {exc}"
    result = examine(blob, data, relocated)
    result["note"] = note
    wanted = stock.config_bytes(dev)
    wanted = wanted.decode() if isinstance(wanted, bytes) else wanted
    result["config"] = config_gaps(wanted, (out/".config").read_text()) if wanted else None
    return result


def show(result, limit=12):
    total = sum(map(len, result["open"].values()))
    print(f"{result['agree']:,} of {result['agree']+total:,} kernel functions agree, {total} are open")
    for cause, rows in result["open"].items():
        print(f"{len(rows):6} {cause}: "+" ".join(r["symbol"] for r in rows[:limit]))
    for title, group in (("settings", result["config"] or {}), ("symbols", result["symbols"])):
        for name, found in group.items():
            if found:
                print(f"{title} {name}: {len(found)}: "+", ".join(found[:limit]))
    if result["note"]:
        print(result["note"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("tree", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--json", type=Path, help="also write the complete result here")
    args = parser.parse_args()
    outcome = run(Device(args.device), args.tree, args.build)
    if args.json:
        args.json.write_text(json.dumps(outcome, indent=2)+"\n")
    show(outcome)

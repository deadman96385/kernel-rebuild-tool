"""Inventory changed load/store ordering without assigning body credit."""
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import struct

from . import build, corpus_delta, module_bodies, module_locals, native
from .corpus_profile import checked_file, require, save, tsv
from .workspace import identifier


def pattern(stock, compiled, occupied):
    """Restrict groups to A32 AL pre-indexed immediate memory operations without writeback."""
    if not stock or len(stock) != len(compiled) or len(stock) % 4 or stock == compiled:
        return
    changes = [(i*4, a, b) for i, ((a,), (b,)) in enumerate(zip(
        struct.iter_unpack("<I", stock), struct.iter_unpack("<I", compiled))) if a != b]
    if (any(off in occupied for off, _, _ in changes)
            or Counter(a for _, a, _ in changes) != Counter(b for _, _, b in changes)):
        return
    kinds, bases = set(), set()
    for _, op, _ in changes:
        # Require a single access width and direction, exclude PC and negative offsets.
        kind = {0xe590: "ldr", 0xe5d0: "ldrb", 0xe580: "str", 0xe5c0: "strb"}.get(op >> 16 & ~15)
        base, reg = (op >> 16) & 15, (op >> 12) & 15
        if not kind or base == 15 or reg == 15:
            return
        kinds.add(kind)
        bases.add(base)
    if len(kinds) != 1:
        return
    def order(index):
        return " ".join(f"r{(item[index] >> 12) & 15},[r{(item[index] >> 16) & 15}+{item[index] & 4095}]"
                        for item in changes)
    return dict(instruction=next(iter(kinds)), bases=len(bases), changed=len(changes),
                offsets=",".join(str(off) for off, _, _ in changes), stock=order(1), compiled=order(2))


def references(a, b, key, tables):
    """Independently check branch and relocation targets. Instructions still differ."""
    old, new = a.bodies[key][1], b.bodies[key][1]
    branches = a.instructions(key)
    if branches is None or branches != b.instructions(key):
        return
    roots = set()
    moved = module_bodies.moved_targets(a, b, key, tables, roots) if old != new else {}
    if moved is None or old.keys() != new.keys():
        return
    for (pos, kind), targets in old.items():
        if (pos, kind) in moved:
            continue
        if len(targets) != 1 or new[pos, kind] != targets:
            return
        ref, = targets
        if module_bodies.target_name(a, b, kind, ref):
            continue
        if (kind not in (43, 44) or ref[0] not in a.data_sections
                or not module_bodies.moved_address(a, b, key, pos, kind, ref, ref, tables, roots)):
            return
    return {off for off, label in branches if label == "data"}


def scan(old, new, stem, candidates):
    a, b = module_bodies.Index(old, stem), module_bodies.Index(new, stem)
    module_locals.bind(a, b)
    tables = module_bodies.Tables(a, b)
    for row in candidates:
        key = row["section"], row["symbol"]
        left, right = a.bodies.get(key), b.bodies.get(key)
        if not left or not right:
            continue
        require(a.module.functions[key] == [(row["section_offset"], len(left[0]))], "stock location changed")
        occupied = {p for p, _ in left[1].keys() | right[1].keys()}
        candidate = pattern(left[0], right[0], occupied)
        if not candidate:
            continue
        data = references(a, b, key, tables)
        if data is None or data.intersection(map(int, candidate["offsets"].split(","))):
            continue
        yield dict(symbol=row["symbol"], source=row["sources"][0], section=row["section"],
                   location=row["section_offset"], status="open", **candidate)


def run(dev, run, check=False, checkpoint=None):
    base, folder = corpus_delta.basis(dev, run, checkpoint)
    summary = json.loads((base/"summary.json").read_bytes())
    require(summary["run"] == run and summary["device"] == dev.name, "wrong profile")
    checked_file(base/"functions.tsv", summary["reports"]["functions.tsv"])
    trials = corpus_delta.attachment(dev, run, checkpoint, summary, "module-trials.json", check)
    inventory = dev.reports/"modules.tsv"
    checked_file(inventory, summary["inputs"]["modules.tsv"])
    with inventory.open(encoding="utf-8") as stream:
        records = {row["file"]: row for row in csv.DictReader(stream, delimiter="\t")}
    opened = defaultdict(set)
    with (base/"functions.tsv").open(encoding="utf-8") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            if row["scope"] == "module" and row["status"] == "open":
                opened[row["image"]].add((row["section"], int(row["offset"]), row["symbol"]))
    leads, seen = [], set()
    for trial, info in json.loads(trials.read_bytes()).items():
        for path, item in info["comparisons"].items():
            if not item["primary"] or not opened[path]:
                continue
            require(path not in seen and path in records, "missing or duplicate module comparison")
            seen.add(path)
            stem = identifier(item["stem"])
            old, new = dev.stock/native.relative(path), Path(info["archive"])/(stem+".ko")
            require(records[path]["stem"] == stem and records[path]["sha256"] == item["stock_sha256"]
                    and info["artifacts"][new.name] == item["trial_sha256"], "unbound module input")
            checked_file(old, item["stock_sha256"])
            checked_file(new, item["trial_sha256"])
            rows = [r for r in item["functions"] if r["status"] == "code-diff" and len(r["sources"]) == 1
                    and (r["section"], r["section_offset"], r["symbol"]) in opened[path]]
            if rows:
                leads.extend(dict(image=path, trial=trial, **entry) for entry in scan(old, new, stem, rows))
    groups = Counter(entry["instruction"] for entry in leads)
    leads.sort(key=lambda r: (-groups[r["instruction"]], r["instruction"], r["source"], r["symbol"]))
    fields = "instruction image trial source section location symbol changed bases offsets stock compiled status".split()
    result = dict(run=run, groups=groups, findings=len(leads), summary_sha256=build.digest(base/"summary.json"),
                  scope="Primary builds only. Unverified instruction permutations. No body credit.")
    save(folder, {"module-order.tsv": tsv(leads, fields),
                  "module-order.json": json.dumps(result, indent=2, sort_keys=True)+"\n"}, check)
    return result

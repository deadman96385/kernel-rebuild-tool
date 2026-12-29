"""Compare fresh linked controls with one pinned control and a cumulative checkpoint."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import io
import json

from . import corpus_delta, corpus_profile as cp, linked, stock
from .config import Device
from .workspace import identifier


def builtin(rows):
    result = {}
    for item in rows:
        if item["scope"] != "builtin":
            continue
        pos = int(item["offset"])
        cp.require(pos not in result, "duplicate built-in location")
        result[pos] = dict(item, offset=pos, size=int(item["size"]))
    return result


def compare(base, parent, trials):
    """Use the same merge conditions as the full profile without editing any input."""
    def validate(name, rows):
        merged = {p: r.copy() for p, r in base.items()}
        cp.combine(merged, rows, name)
        return {p for p, r in rows.items() if r["status"] == "linked-verified"}

    previous = validate("parent", parent)
    cp.require(all(base[p]["status"] == "linked-verified" for p in previous),
               "parent comparison is missing from the checkpoint")
    matches = {name: validate(name, rows) for name, rows in trials.items()}
    union = set().union(*matches.values())
    opened = {p for p in union if base[p]["status"] not in cp.LEVELS}
    changes = []
    for pos in sorted(union | previous):
        passed = [name for name, sites in matches.items() if pos in sites]
        if pos in previous and len(passed) == len(trials):
            continue
        before = base[pos]
        sources = {trials[name][pos]["source"] for name in passed}
        if pos in previous:
            sources.add(parent[pos]["source"])
        kind = ("parent loss" if pos in previous else "new" if pos in opened else
                "upgrade" if before["status"] != "linked-verified" else "already covered")
        changes.append(dict(offset=pos, symbol=before["symbol"], size=before["size"], change=kind,
                            checkpoint=before["status"], source="|".join(sorted(sources)),
                            passing="|".join(passed), missing="|".join(n for n in trials if n not in passed)))
    summary = {}
    for name, sites in matches.items():
        summary[name] = dict(verified=len(sites), parent_gains=len(sites-previous),
                             parent_losses=len(previous-sites), new=len(sites & opened))
    return dict(parent_verified=len(previous), trials=summary, distinct_new=len(opened),
                overlap=dict(Counter(r["passing"] for r in changes if r["change"] == "new"))), changes


def run(dev, primary, checkpoint, parent, names, check=False):
    primary, checkpoint, parent = map(identifier, (primary, checkpoint, parent))
    names = sorted(map(identifier, names))
    cp.require(names and len(set(names)) == len(names) and all("+" not in n for n in names),
               "expected distinct trials without '+'")
    folder = dev.reports/"corpus"/primary
    raw, summary, rows = corpus_delta.read(dev.work/"corpus-snapshots"/primary/checkpoint)
    controls = {t["run"] for t in summary["linked_controls"]}
    cp.require(summary["device"] == dev.name and summary["run"] == primary and parent in controls
               and not set(names) & (controls | {primary}), "wrong checkpoint, parent or new trial")
    parent_file = f"functions-{parent}.tsv"
    data = (folder/parent_file).read_bytes()
    cp.require(sha256(data).hexdigest() == summary["reports"][parent_file], "parent comparison changed")
    prior = builtin(csv.DictReader(io.StringIO(data.decode()), delimiter="\t"))
    _, manifest, _, _ = linked.artifacts(dev, primary)
    cp.checked_file(linked.location(dev, primary)/"linked.json", summary["inputs"]["linked.json"])
    cp.require(manifest["stock_sha256"] == summary["stock_sha256"], "stock changed")
    blob = stock.kernel_bytes(dev.stock_kernel)
    trials, inputs = {}, {}
    for name in names:
        record, exports, pins, fresh, _, _, _, files = cp.scan_control(dev, primary, name, manifest, blob)
        trials[name] = fresh
        inputs[name] = dict(pins=pins, matching_exports=exports, compiler_sha256=record["compiler_sha256"],
                            flags=record["flags"], hashes={k: sha256(v.encode()).hexdigest() for k, v in files.items()})
    result, changes = compare(builtin(rows.values()), prior, trials)
    result.update(primary=primary, checkpoint=checkpoint, parent=parent, inputs=inputs,
                  checkpoint_sha256=sha256(raw["summary.json"]).hexdigest())
    dest = folder/"scouts"/checkpoint/parent
    stem = "+".join(names)
    fields = "offset symbol size change checkpoint source passing missing".split()
    cp.save(dest, {stem+".json": json.dumps(result, sort_keys=True, indent=2)+"\n",
                   stem+".tsv": cp.tsv(changes, fields)}, check)
    return {k: v for k, v in result.items() if k != "inputs"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("primary")
    parser.add_argument("checkpoint")
    parser.add_argument("parent")
    parser.add_argument("trials", nargs="+")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    print(run(Device(args.device), args.primary, args.checkpoint, args.parent, args.trials, args.check))

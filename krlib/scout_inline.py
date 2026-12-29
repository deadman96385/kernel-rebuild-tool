"""Probe previously unassigned static definitions with the original preprocessor settings."""
import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import csv
import json
import re

from . import corpus_delta, corpus_inline, corpus_profile as cp, donor_functions, linked, source_trial, stock
from .config import Device
from .workspace import identifier


def declarator(data, name):
    """Select a unique static declaration. Never parse or rewrite a conditional body."""
    if not re.fullmatch(r"[A-Za-z_]\w*", name, re.ASCII):
        return
    clean = donor_functions.mask(data)
    pattern = (rb"^static[ \t]+[\w \t*]*[ \t*\n](" + name.encode() +
               rb")\s*\([\w\s,*]*\)\s*\{")
    hits = list(re.finditer(pattern, clean, re.M))
    if len(hits) != 1:
        return
    start = hits[0].start(1)
    if b"\\\n" not in data[hits[0].start():hits[0].end()]:
        return start


def run(dev, primary, checkpoint, check=False):
    folder = dev.reports/"corpus"/identifier(primary)
    _, summary, rows = corpus_delta.read(dev.work/"corpus-snapshots"/primary/identifier(checkpoint))
    root = linked.location(dev, primary)
    cp.checked_file(root/"linked.json", summary["inputs"]["linked.json"])
    _, manifest, out, _ = linked.artifacts(dev, primary)
    cp.require(summary["stock_sha256"] == manifest["stock_sha256"] and summary["run"] == primary
               and summary["device"] == dev.name, "different stock or trial")
    cp.checked_file(folder/"objects.tsv", summary["reports"]["objects.tsv"])
    image = cp.Image(stock.kernel_bytes(dev.stock_kernel))
    with (folder/"objects.tsv").open() as f:
        result = evaluate(dev, image, rows, root/"tree", out, csv.DictReader(f, delimiter="\t"), check)
    result.update(stock_sha256=manifest["stock_sha256"], checkpoint=checkpoint)
    cp.save(folder/"scouts"/checkpoint, {"static-inline.json": json.dumps(result, sort_keys=True, indent=2)+"\n"}, check)
    return {n: r["status"] for n, r in result["results"].items()}


def evaluate(dev, image, rows, tree, out, units, check=False):
    todo = {r["symbol"]: r for r in rows.values() if r["scope"] == "builtin" and r["status"] == "open"
            and r["section"] == "kallsyms" and r["donor"] == "absent" and not r["source"] and not r["aliases"]}
    hits = defaultdict(list)
    for unit in units:
        path = tree/unit["source"]
        cp.checked_file(path, unit["source_sha256"])
        data = path.read_bytes()
        for name in sorted(todo):
            if name.encode() in data and (at := declarator(data, name)) is not None:
                hits[name].append((unit, at))
    tc = source_trial.toolchain(dev, dev.raw["corpus"]["inline"])

    def trial(job):
        name, _ = job
        span = image.spans[name]
        cp.require(all(span[k] == int(todo[name][k]) for k in ("offset", "size")), "stock identity changed")
        return corpus_inline.probe(dev, tc, image, tree, out, job, check, adapt=False)

    jobs = [(name, found[0]) for name, found in sorted(hits.items()) if len(found) == 1]
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = {r["symbol"]: r for r in pool.map(trial, jobs)}
    return dict(toolchain=tc, candidates={n: [u["source"] for u, _ in hits[n]] for n in sorted(todo)},
                results=results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("primary")
    parser.add_argument("checkpoint")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    print(run(Device(args.device), args.primary, args.checkpoint, args.check))

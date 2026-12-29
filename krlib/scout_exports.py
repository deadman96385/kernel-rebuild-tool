"""Inspect a literal array revision with changed export versions. No profile merge."""
import argparse
import csv
import json
from pathlib import Path

from . import build, corpus_delta, corpus_profile as cp, link_audit, linked, native, paired_recovery, stock
from .workspace import identifier


def versions(folder):
    result = {}
    for row in (folder/"Module.symvers").read_text().splitlines():
        version, name, owner, kind = row.split()
        cp.require(name not in result, "ambiguous export")
        result[name] = (int(version, 16), owner, kind)
    return result


def changed(a, b):
    cp.require(a.keys() == b.keys() and all(a[n][1:] == b[n][1:] for n in a),
               "changed export set or ownership")
    names = sorted(n for n in a if a[n] != b[n])
    cp.require(names, "expected changed versions")
    return [{n: side[n][0] for n in names} for side in (a, b)]


def run(dev, primary, parent, trial, check=False, checkpoint=None):
    folder = dev.reports/"corpus"/identifier(primary)
    base, _ = corpus_delta.basis(dev, primary, checkpoint)
    _, meta, live = corpus_delta.read(base)
    cp.require(meta["run"] == primary and meta["device"] == dev.name, "different inventory")
    _, before, old, _ = linked.artifacts(dev, identifier(parent))
    _, after, out, linked_data = linked.artifacts(dev, identifier(trial))
    root = linked.location(dev, trial)
    cp.checked_file(linked.location(dev, parent)/"linked.json", meta["inputs"][parent+"/linked.json"])
    cp.require(all(before[k] == after[k] for k in ("stock_sha256", "revision", "seed_sha256",
                                                   "compiler_sha256", "flags"))
               and before["stock_sha256"] == meta["stock_sha256"]
               and before["artifacts"][".config"] == after["artifacts"][".config"], "not a paired revision")
    data = stock.kernel_bytes(dev.stock_kernel)
    table = cp.builtins.symbol_table(data)
    image = cp.Image(data, table)
    exports = paired_recovery.exports(data, table[1], *changed(versions(old), versions(out)))
    record = after["string_array"]
    directory = Path(native.relative(record["recipe"]["source"])).parent
    path = folder/f"objects-{parent}.tsv"
    cp.checked_file(path, meta["reports"][path.name])
    paths, hashes = {}, {}
    with path.open() as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            src, obj = row["source"], native.relative(row["object"])
            if Path(src).parent != directory or not src.endswith(".c"):
                continue
            cp.require(src not in paths, "ambiguous source")
            cp.checked_file(old/obj, row["object_sha256"])
            expected = row["source_sha256"]
            if src in record["generated"]:
                # linked.artifacts independently rebuilds the patch before the diagnostic marker.
                expected = after["edits"][src]
                marker = after.get("diagnostic_paths", {}).get(src, {})
                cp.require(marker.get("original_sha256", expected) == record["generated"][src],
                           "modified array source under the diagnostic marker")
            cp.checked_file(root/"tree"/native.relative(src), expected)
            paths[src] = out/obj
            hashes[src] = build.digest(out/obj)
    cp.require(record["recipe"]["source"] in paths, "missing owner")
    def inspect(buf, symbols, im):
        return link_audit.imported_functions(buf, im.origin, im.addresses, symbols[1], paths, check_bss=True)
    original = inspect(data, table, image)
    other = cp.builtins.symbol_table(linked_data)
    compiled = inspect(linked_data, other, cp.Image(linked_data, other))
    leads = []
    for source, results in original.items():
        for name, body in results["functions"].items():
            test = compiled[source]["functions"][name]
            if body["status"] != "agree" or test["status"] != "agree":
                continue
            span = image.spans[name]
            row = live["builtin", "kernel", "kallsyms", str(span["offset"])]
            cp.require(row["symbol"] == name and int(row["size"]) == span["size"] == body["size"] == test["size"],
                       "different stock identity")
            if row["status"] == "open":
                leads.append(dict(source=source, symbol=name, span=span, stock=body, linked=test))
    report = dict(scope="Isolated observations only. Export versions differ. No inventory credit.",
                  inventory=build.digest(base/"summary.json"), parent=parent, trial=trial, objects=hashes,
                  manifest=build.digest(root/"linked.json"), exports=exports, source=record,
                  tables=after["array_proof"], leads=leads)
    cp.save(dev.reports/"linked"/trial, {"array-review.json": json.dumps(report, sort_keys=True, indent=2)+"\n",
                                        "array-review.patch": record["patch"]}, check)
    return len(leads), len(exports["differences"]), len(exports["stock"])


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("device")
    p.add_argument("primary")
    p.add_argument("parent")
    p.add_argument("trial")
    p.add_argument("--checkpoint")
    p.add_argument("--check", action="store_true")
    a = p.parse_args()
    print(run(cp.Device(a.device), a.primary, a.parent, a.trial, a.check, a.checkpoint))

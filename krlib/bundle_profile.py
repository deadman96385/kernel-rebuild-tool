"""Compare all C bodies in one standalone kernel to stock and a previous linked build."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import json
from types import SimpleNamespace

from . import build, bundle_audit, corpus_delta, corpus_profile as cp, independent_build, stock
from .config import Device
from .workspace import identifier


def reconcile(current, previous, total):
    """Require exact locations in both raw controls and the cumulative checkpoint."""
    records = []
    fields = corpus_delta.IDENTITY
    for row in current:
        key = tuple(str(row[k]) for k in fields[:4])
        cp.require(key in previous and key in total, "missing or duplicate standalone location")
        old, cumulative = previous.pop(key), total.pop(key)
        cp.require(all(str(row[k]) == old[k] == cumulative[k] for k in fields), "changed location")
        same = row["status"] == "linked-verified"
        prior = old["status"] == "linked-verified"
        if same != prior:
            records.append(dict(**{k: row[k] for k in fields}, source=row["source"] or old["source"],
                                change="gain" if same else "loss", previous=cumulative["status"],
                                previous_result=old["object_status"], current_result=row["object_status"]))
    cp.require(not previous and not total, "incomplete standalone profile")
    return records


def run(dev, name, trial, checkpoint, check=False):
    name, trial, checkpoint = map(identifier, (name, trial, checkpoint))
    base = dev.work/"source-bundles"/name
    folder = dev.work/"independent"/name/trial
    cfg = json.loads((base/"build.json").read_bytes())
    spec = dev.raw["source_bundle"][name]
    cp.require(cfg["selection"] == spec and folder.resolve() == folder, "wrong build")
    primary, control = (identifier(spec[k]) for k in ("primary", "control"))
    raw, summary, previous = corpus_delta.read(corpus_delta.basis(dev, primary, checkpoint)[0])
    cp.require(summary["stock_sha256"] == cfg["stock_sha256"] and summary["device"] == dev.name
               and summary["inputs"][control+"/linked.json"] == spec["linked_sha256"], "wrong reference")
    cp.checked_file(dev.stock_kernel, cfg["stock_sha256"])
    reference = dev.reports/"corpus"/primary/f"functions-{control}.tsv"
    cp.checked_file(reference, summary["reports"][reference.name])
    paths, pins = bundle_audit.paths(folder, cfg)
    root = folder/"linked/rebuild"
    tree, out = root/"tree", root/"out/kernel"
    entries = json.loads((base/"sources.json").read_bytes())
    cp.require(entries == independent_build.sources(base/"inputs"), "changed bundle inputs")
    snapshot = {name[5:]: value for name, value in entries.items() if name.startswith("tree/")}
    cp.require(snapshot == independent_build.sources(tree), "changed or unexpected source tree contents")
    index = {name: value[2] for name, value in snapshot.items() if value[0] == "file"}
    fresh = cp.Image(stock.kernel_bytes(dev.stock_kernel))
    donor = cp.Image(paths[bundle_audit.PAYLOAD].read_bytes())
    units, skipped, refs, output, regions, covered = cp.direct(
        fresh, donor, tree, out, dict(external_compiler=cfg["sdk"]), source_index=index)
    cp.require(units and covered, "no standalone Kbuild units found")
    with reference.open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    # Historical linked TSVs are saved before the cumulative init-data classification.
    # Run the same stock-anchor check on each raw view before joining by section.
    old_rows = {int(row["offset"]): row for row in rows}
    control_view = SimpleNamespace(rows=old_rows, origin=fresh.origin, data=fresh.data,
                                   addresses=fresh.addresses)
    cp.require(cp.classify_metadata(control_view) == cp.classify_metadata(fresh),
               "inconsistent metadata anchors")
    old = {tuple(row[k] for k in corpus_delta.IDENTITY[:4]): row for row in rows}
    cp.require(len(old) == len(rows), "duplicate linked location")
    total = {key: row for key, row in previous.items() if key[0] == "builtin"}
    changes = reconcile(fresh.rows.values(), old, total)
    files = {"functions.tsv": cp.tsv(fresh.rows.values(), cp.FIELDS),
             "objects.tsv": cp.tsv(units), "locals.tsv": cp.tsv(refs, cp.LOCAL_FIELDS),
             "repeated.json": json.dumps(fresh.repeated_bodies, sort_keys=True, indent=2)+"\n",
             "nested.json": json.dumps(fresh.nested_bodies, sort_keys=True, indent=2)+"\n",
             "changes.tsv": cp.tsv(changes, corpus_delta.IDENTITY+
                                   ["source", "change", "previous", "previous_result", "current_result"])}
    report = dict(bundle=name, trial=trial, control=control, checkpoint=checkpoint,
                  scope="One clean source selection. No cumulative census credit.",
                  checkpoint_sha256=sha256(raw["summary.json"]).hexdigest(), artifacts=pins,
                  sources_sha256=build.digest(base/"sources.json"), c_units=len(units),
                  covered_units=len(covered), skipped=skipped, builtin=cp.counts(list(fresh.rows.values())),
                  changes=Counter(r["change"] for r in changes),
                  previously_open=sum(r["change"] == "gain" and r["previous"] not in cp.LEVELS for r in changes),
                  reports={k: sha256(v.encode()).hexdigest() for k, v in files.items()})
    files["summary.json"] = json.dumps(report, sort_keys=True, indent=2)+"\n"
    cp.save(dev.reports/"source-bundles"/name/trial/checkpoint, files, check)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("device", "bundle", "trial", "checkpoint"):
        parser.add_argument(key)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    report = run(Device(args.device), args.bundle, args.trial, args.checkpoint, args.check)
    print(report["builtin"]["verified"], report["changes"], report["previously_open"])

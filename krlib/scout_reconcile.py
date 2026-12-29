"""Require a complete census replay of every eligible scout result before publication."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path

from . import build, corpus_delta as delta, corpus_profile as cp, native, scout_queue
from .config import Device
from .workspace import identifier


def retained(before, after, trials, holds):
    for key in ("run", "device", "revision", "stock_sha256", "linked_sha256"):
        cp.require(before[key] == after[key], f"different {key}")
    for key, pin in before["inputs"].items():
        cp.require(after["inputs"].get(key) == pin, f"lost or changed input {key}")
    controls = {r["run"] for r in after["linked_controls"]}
    cp.require(all(r["run"] in controls for r in before["linked_controls"]), "lost linked build")
    for row in before["linked_controls"]:
        name = row["run"]
        for report in ("functions", "objects", "locals"):
            key = f"{report}-{name}.tsv"
            cp.require(before["reports"][key] == after["reports"].get(key), f"changed control {key}")
    cp.require(not (set(holds) & (controls | {after["run"]} | after["branch_trials"].keys())),
               "export hold in census")
    cp.require(before["branch_trials"].keys() <= after["branch_trials"].keys(), "lost branch control")
    for item in before["alternate_modules"]:
        cp.require(item["trial"] in trials, "lost module control")


def module_replay(probe, result):
    """Ranking depends on the other trials. All build and comparison facts must be identical."""
    cp.require(result.keys() == probe["build"].keys() | {"comparisons"} and
               all(result[k] == v for k, v in probe["build"].items()), "changed module build")
    cp.require(probe["comparisons"].keys() == result["comparisons"].keys(), "changed module set")
    for image, baseline in probe["comparisons"].items():
        current = dict(result["comparisons"][image])
        cp.require(current.pop("trial") == probe["trial"], "wrong integrated trial")
        current.pop("added")
        current.pop("primary")
        cp.require(current == baseline, f"changed comparison {image}")


def reconcile(old, new, queue):
    changes = delta.changes(old, new)
    gained = {tuple(r[k] for k in delta.IDENTITY[:4]) for r in changes if r["change"] == "new"}
    counts, seen = Counter(), set()
    for item in queue:
        key = tuple(item[k] for k in delta.IDENTITY[:4])
        cp.require(key not in seen and key in old and all(old[key][k] == item[k] for k in delta.IDENTITY)
                   and old[key]["status"] == item["prior"], f"changed queue entry {key}")
        seen.add(key)
        if item["review"] == "export hold":
            counts["independent" if key in gained else "held"] += 1
            continue
        row = new[key]
        cp.require(item["review"] == "candidate" and key in gained and
                   row["status"] in ("object-verified", "linked-verified") and row["source"]
                   and row["evidence"], f"unconfirmed candidate {item['symbol']} at {key}")
        counts[row["scope"]] += 1
    counts["additional"] = len(gained-seen)
    counts["upgraded"] = len(changes)-len(gained)
    return counts


def run(dev, primary, checkpoint, folder=None, check=False):
    primary, checkpoint = identifier(primary), identifier(checkpoint)
    live = dev.reports/"corpus"/primary
    folder = folder or live
    base, dest = delta.basis(dev, primary, checkpoint)
    scout_queue.run(dev, primary, checkpoint, check=True)
    _, before, old = delta.read(base)
    _, after, new = delta.read(folder)
    for key, pin in after["reports"].items():
        cp.checked_file(folder/native.relative(key), pin)
    trials = json.loads((folder/"module-trials.json").read_bytes())
    cfg = dev.raw["scout_queue"][checkpoint]
    retained(before, after, trials, cfg.get("export_holds", []))
    if "module-trials.json" in before["reports"]:
        reference = delta.attachment(dev, primary, checkpoint, before, "module-trials.json", True)
        for name, record in json.loads(reference.read_bytes()).items():
            cp.require(name in trials, f"missing module build {name}")
            comparisons = record.pop("comparisons")
            for item in comparisons.values():
                for field in ("primary", "added", "trial"):
                    item.pop(field)
            module_replay(dict(trial=name, build=record, comparisons=comparisons), trials[name])
    for rel in cfg.get("sources", []):
        cp.checked_file(dev.reports/native.relative(rel), after["inputs"][rel])
    for experiment in cfg.get("control_evidence", []):
        rel = "control-evidence/"+identifier(experiment)+"/proof.json"
        cp.checked_file(dev.reports/rel, after["inputs"][rel])
    for name in cfg.get("modules", []):
        probe = json.loads((live/("probe-"+identifier(name)+".json")).read_bytes())
        module_replay(probe, trials[name])
    for rel in cfg.get("linked", []):
        doc = json.loads((dest/native.relative(rel)).with_suffix(".json").read_bytes())
        for name, data in doc["inputs"].items():
            control, = [c for c in after["linked_controls"] if c["run"] == name]
            cp.require(all(control[k] == data[k] for k in ("matching_exports", "compiler_sha256", "flags")),
                       f"changed control {name}")
            for key, group in (("hashes", "reports"), ("pins", "inputs")):
                cp.require(all(after[group].get(k) == v for k, v in data[key].items()),
                           f"changed linked comparison {name}")
    with (dest/"queue.tsv").open(encoding="utf-8", newline="") as stream:
        counts = reconcile(old, new, csv.DictReader(stream, delimiter="\t"))
    report = dict(checkpoint=checkpoint, queue=build.digest(dest/"queue.json"),
                  before=build.digest(base/"summary.json"), after=build.digest(folder/"summary.json"),
                  counts=counts, verified=after["overall"]["verified"], remaining=after["overall"]["remaining"])
    cp.save(folder, {"replay-"+checkpoint+".json": json.dumps(report, sort_keys=True, indent=2)+"\n"}, check)
    return report


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("device")
    p.add_argument("primary")
    p.add_argument("checkpoint")
    p.add_argument("--folder", type=Path)
    p.add_argument("--check", action="store_true")
    args = p.parse_args()
    print(run(Device(args.device), args.primary, args.checkpoint, args.folder, args.check))

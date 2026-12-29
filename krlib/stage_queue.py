"""Build a fresh cumulative profile from a checked scout queue without publishing it."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import shutil
import time

from . import build, corpus_delta as delta, corpus_profile as cp, corpus_view, experiments, scout_queue, scout_reconcile
from .config import Device, tomllib
from .workspace import identifier


def draft(text, run, queue, controls):
    """Only extend the named arrays and pinned controls. Preserve all other TOML settings."""
    original = tomllib.loads(text)
    planned = deepcopy(original)
    cfg = planned["corpus"]
    edits = {"module_trials": list(queue.get("modules", [])),
             "control_evidence": list(queue.get("control_evidence", []))}
    kinds = {"driver-benchmarks": "driver_benchmarks", "source-revisions": "source_revisions",
             "overlays": "overlays"}
    for path in queue.get("sources", []):
        parts = path.split("/")
        cp.require(len(parts) == 3 and parts[2] == "proof.json" and parts[0] in kinds,
                   "unsupported source trial for automatic staging")
        edits.setdefault(kinds[parts[0]], []).append(identifier(parts[1]))
    cp.require(text.count("[corpus]\n") == 1, "missing corpus section")
    section, tail = text.split("[corpus]\n")
    lines = tail.splitlines(keepends=True)
    for key, additions in edits.items():
        if not additions:
            continue
        prior = cfg.setdefault(key, [])
        cp.require(isinstance(prior, list) and len(set(prior+additions)) == len(prior)+len(additions),
                   "duplicate trial in staging plan")
        prior.extend(identifier(n) for n in additions)
        line = key+" = "+json.dumps(prior)+"\n"
        if key in original["corpus"]:
            # Historical scout queues may reuse these keys in their own tables.
            end = next((i for i, old in enumerate(lines) if old.lstrip().startswith("[")), len(lines))
            indices = [i for i, old in enumerate(lines[:end]) if old.startswith(key+" = ")]
            cp.require(len(indices) == 1, f"missing or ambiguous corpus array {key}")
            idx, = indices
            lines[idx] = line
        else:
            lines.insert(0, line)
    text = section+"[corpus]\n"+"".join(lines)
    if controls:
        trials = cfg["linked_controls"][run]
        pins = cfg["branch_trials"][run]
        old = "[corpus.linked_controls]\n"+run+" = "+json.dumps(trials)
        cp.require(text.count(old) == 1, "ambiguous linked control array")
        labels = []
        for name, digest in controls.items():
            cp.require(name not in trials and name not in pins and len(digest) == 64
                       and name not in queue.get("export_holds", []), "invalid or held linked control")
            trials.append(identifier(name))
            pins[name] = digest
            labels.append(name+" = "+json.dumps(digest))
        text = text.replace(old, "\n".join(labels)+"\n\n[corpus.linked_controls]\n"+run+" = "+json.dumps(trials))
    cp.require(tomllib.loads(text) == planned, "staging edits changed unrelated settings")
    return text


def stage(dev, run, checkpoint, name, *, worker_limit=None):
    import kr
    run, checkpoint, name = map(identifier, (run, checkpoint, name))
    root = dev.work/"tmp"/name
    live = dev.reports/"corpus"/run
    profile = root/"profile"
    cp.require(root.resolve().is_relative_to((dev.work/"tmp").resolve()), "unexpected staging path")
    with kr.locked(dev):
        delta.checkpoint(dev, run, checkpoint)
        counts, _ = scout_queue.run(dev, run, checkpoint, True)
        cp.require(counts["candidate"] > 0, "no queued candidates")
        # Snapshot the module comparison input while the live census still owns it.
        # Reconciliation reads the digest-addressed copy even for a built-in-only queue.
        _, summary, _ = delta.read(delta.basis(dev, run, checkpoint)[0])
        if "module-trials.json" in summary["reports"]:
            delta.attachment(dev, run, checkpoint, summary, "module-trials.json", False)
        print("queue", counts, time.ctime(), flush=True)
        queue = dev.raw["scout_queue"][checkpoint]
        controls = {}
        for rel in queue.get("linked", []):
            doc = json.loads((live/"scouts"/checkpoint/rel).with_suffix(".json").read_bytes())
            for trial, item in doc["inputs"].items():
                cp.require(trial not in controls, "repeated linked trial")
                controls[trial] = item["hashes"]["objects-"+trial+".tsv"]
        old = dev.file.read_text()
        plan = draft(old, run, queue, controls)
        root.mkdir()
        profile.mkdir()
        shutil.copy2(dev.file, root/"original.toml")
        (root/"draft.toml").write_text(plan)
        (root/"experiments.json").write_text(json.dumps(experiments.pins(dev.root), indent=1)+"\n")
        shutil.copytree(live, root/"baseline")
        print("baseline archived", time.ctime(), flush=True)
        trial = Device(dev.file)
        trial.raw = dev.parse(plan)
        report = cp.run(trial, run, destination=profile, worker_limit=worker_limit)
        print("staged", report["overall"], time.ctime(), flush=True)
        snapshots = sorted((dev.work/"corpus-snapshots"/run).iterdir())
        for check in (False, True):
            corpus_view.write(profile, dev.name, run, check)
            for entry in snapshots:
                if entry.name in dev.raw["scout_queue"]:
                    result = scout_reconcile.run(trial, run, entry.name, profile, check)
                    print("replay", check, entry.name, result["counts"], flush=True)
        _, _, current = delta.read(profile)
        for entry in snapshots:
            _, _, prior = delta.read(entry)
            print(entry.name, len(delta.changes(prior, current)), flush=True)
        cp.require(experiments.unchanged(dev.root, json.loads((root/"experiments.json").read_text())),
                   "an experiment changed during staging")
        cp.require(dev.file.read_text() == old and
                   build.digest(live/"summary.json") == build.digest(root/"baseline/summary.json"),
                   "live profile changed during staging")
        print("staged only", profile, time.ctime(), flush=True)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("device", "primary", "checkpoint", "name"):
        parser.add_argument(arg)
    parser.add_argument("--worker-limit", type=int, help="cap concurrent scans without changing the recipe")
    args = parser.parse_args()
    stage(Device(args.device), args.primary, args.checkpoint, args.name, worker_limit=args.worker_limit)

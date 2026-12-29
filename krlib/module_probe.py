"""Run a scoped compiler experiment without modifying the reference profile."""
import csv
import json
from pathlib import Path

from . import corpus_modules as cm, corpus_profile as cp, linked
from .workspace import identifier


def accepted(records):
    return {(r["section"], r["section_offset"], r["symbol"]): r["sources"]
            for r in records if r["status"] == "agree"}


def run(dev, run, trial, check=False, *, parent_pin=None):
    run, trial = identifier(run), identifier(trial)
    cfg = dev.raw["module_trial"][trial]
    parent = cm.probe_parent(cfg)
    active = trial in dev.raw["corpus"]["module_trials"]
    lines = bool({"line_offsets_from", "line_regions_from"} & cfg.keys())
    cp.require(parent and (cfg.get("units") or lines) and (check or not active),
               "choose an independent scoped module trial or replay with --check")
    folder = dev.reports/"corpus"/run
    meta = json.loads((folder/"summary.json").read_bytes())
    _, manifest, _, _ = linked.artifacts(dev, run)
    cp.require(meta["stock_sha256"] == manifest["stock_sha256"], "different stock")
    cp.checked_file(linked.location(dev, run)/"linked.json", meta["inputs"]["linked.json"])
    cp.checked_file(dev.reports/"modules.tsv", meta["inputs"]["modules.tsv"])
    ref = folder/"module-trials.json"
    cp.checked_file(ref, meta["reports"][ref.name])
    trials = json.loads(ref.read_bytes())
    if parent_pin is not None:
        cp.require(lines and not active and parent not in trials, "use the integrated parent")
        prior = folder/("probe-"+parent+".json")
        cp.checked_file(prior, parent_pin)
        probe = json.loads(prior.read_bytes())
        cp.require(probe["trial"] == parent and probe["parent"] in trials and
                   trials[probe["parent"]]["artifacts"] == probe["control_artifacts"], "changed probe control")
        control = dict(probe["build"], comparisons=probe["comparisons"])
    else:
        control = trials[parent]
    recipe = dev.raw["module_trial"][parent]
    if (lines or "isolated_from" in cfg) and "compiler_from" in recipe:
        recipe = cm.line_control(dev.raw["module_trial"], parent, dev.raw["compiler_benchmark"])
    cp.require(control["repeated_builds"] == 2 and control["recipe"] == recipe,
               "unrepeated or changed module control")
    for name, digest in control["artifacts"].items():
        cp.checked_file(Path(control["archive"])/name, digest)
    info, owners = cm.reproduce(dev, run, trial, check, control)
    if active:
        cp.require(trial in trials and info["artifacts"] == trials[trial]["artifacts"],
                   "probe did not reproduce the integrated trial")
    with (dev.reports/"modules.tsv").open() as stream:
        devices = {r["file"]: r for r in csv.DictReader(stream, delimiter="\t")}
    output = dict(trial=trial, parent=parent, control_artifacts=control["artifacts"], build=info,
                  comparisons={}, gains=[], losses=[], scope="Independent experiment. No census credit.")
    cp.require({v["stem"] for v in control["comparisons"].values()} ==
               set(info["sources"])-set(info["providers"]), "module set changed")
    for image, baseline in sorted(control["comparisons"].items()):
        stem = baseline["stem"]
        cp.require(devices[image]["stem"] == stem and devices[image]["sha256"] == baseline["stock_sha256"],
                   "stock identity changed")
        stock, candidate = dev.stock/image, Path(info["archive"])/(stem+".ko")
        rows = list(cp.module_locations(stock, image))
        result = cm.compare_rows(rows, stock, candidate, stem, owners[stem], trial, cp.credit,
                                 private_jumps=info.get("isolated_variant", {}).get("private_jumps", False),
                                 private_lock_keys=info.get("isolated_variant", {}).get("private_lock_keys", False),
                                 private_constants=info.get("isolated_variant", {}).get("private_constants", False),
                                 paired_numbering=info.get("isolated_variant", {}).get("paired_numbering", False))
        cp.require(result["stock_sha256"] == baseline["stock_sha256"] and
                   result["trial_sha256"] == info["artifacts"][candidate.name], "module digest changed")
        output["comparisons"][image] = result
        before, after = accepted(baseline["functions"]), accepted(result["functions"])
        cp.require(all(before[k] == after[k] for k in before.keys() & after.keys()), "source owner drift")
        for label, a, b in (("gains", after, before), ("losses", before, after)):
            for key in sorted(a.keys()-b.keys()):
                section, offset, symbol = key
                output[label].append(dict(image=image, section=section, offset=offset,
                                          symbol=symbol, source=a[key][0]))
    cp.save(folder, {"probe-"+trial+".json": json.dumps(output, indent=2, sort_keys=True)+"\n"}, check)
    return output

"""Deduplicate independent previews against a pinned census. Never change verification."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import io
import json
import os
from pathlib import Path

from . import corpus_delta, corpus_profile as cp, native
from .workspace import identifier


def join(base, candidates):
    groups = {}
    for item in candidates:
        key = tuple(str(item[k]) for k in corpus_delta.IDENTITY[:4])
        row = base.get(key)
        cp.require(row and row["symbol"] == item["symbol"] and int(row["size"]) == int(item["size"]) > 0,
                   f"changed scout identity {key}")
        if row["status"] in cp.LEVELS:
            continue
        cp.require(row["status"] in ("open", "ambiguous") and not row["aliases"], "unsupported scout location")
        group = groups.setdefault(key, dict(**{k: row[k] for k in corpus_delta.IDENTITY},
                                            prior=row["status"], reports=set(), eligible=False))
        group["reports"].add(item["report"])
        group["eligible"] |= not item["hold"]
    result = []
    for key, group in sorted(groups.items()):
        eligible = group.pop("eligible")
        group.update(review="candidate" if eligible else "export hold", reports="|".join(sorted(group["reports"])))
        result.append(group)
    return result


def markdown(meta, checkpoint, report, result, root, dest):
    total, counts = meta["overall"], report["counts"]
    scope = Counter(row["scope"] for row in result if row["review"] == "candidate")
    inventory = "../../../index.html" if "supplement" in report else "../../index.html"
    lines = [f"# Scout results for {checkpoint}", "",
             f"The [published inventory]({inventory}) at this checkpoint verified "
             f"{total['verified']:,} of {total['total']:,} named locations. "
             f"{total['remaining']:,} remained open.", "",
             f"**{counts['candidate']:,} distinct locations** have new comparisons to review, "
             f"including {scope['builtin']:,} built-ins and {scope['module']:,} module functions. "
             f"Another {counts['export hold']:,} have conflicting export versions. "
             "All remain outside the checkpoint total.", "",
             "Use the [deduplicated list](queue.tsv) to assign work by image, section and address. "
             "An address may appear in more than one report. Replay each experiment before merging. "
             "Retain prior controls and check the resulting inventory for losses.", "",
             "| Comparison | Locations | Unique to this report |",
             "| --- | ---: | ---: |"]
    exclusive = Counter(r["reports"] for r in result)
    for label, n in sorted(report["by_report"].items(), key=lambda p: (-p[1], p[0])):
        link = Path(os.path.relpath(root/label, dest)).as_posix()
        lines.append(f"| [{label}]({link}) | {n:,} | {exclusive[label]:,} |")
    return "\n".join(lines)+"\n"


def extend_queue(cfg, extra):
    """Keep the frozen queue intact while planning around active work."""
    extended = dict(cfg)
    additions = dict(control_evidence=list(extra.get("control_evidence", {})),
                     modules=list(extra.get("module_trial", {})),
                     sources=[f"{prefix}/{identifier(name)}/proof.json"
                              for group, prefix in (("overlay_trial", "overlays"),
                                                    ("driver_benchmark", "driver-benchmarks"))
                              for name in extra.get(group, {})])
    for field, names in additions.items():
        extended[field] = list(dict.fromkeys([*cfg.get(field, []), *names]))
    return extended


def run(dev, primary, checkpoint, check=False, *, supplement=None):
    primary, checkpoint = identifier(primary), identifier(checkpoint)
    raw, meta, base = corpus_delta.read(dev.work/"corpus-snapshots"/primary/checkpoint)
    cp.require(meta["device"] == dev.name and meta["run"] == primary, "different checkpoint")
    summary = sha256(raw["summary.json"]).hexdigest()
    folder = dev.reports/"corpus"/primary
    dest = folder/"scouts"/checkpoint
    cfg = dev.raw["scout_queue"][checkpoint]
    inputs, candidates, syscalls = {}, [], []
    extra = {}
    if supplement is not None:
        from . import replay_supplement
        from .config import tomllib
        supplement = identifier(supplement)
        path = dev.root/"trials"/(supplement+".toml")
        cp.require(path.resolve() == path and path.is_file(), "invalid supplement path")
        plan = path.read_bytes()
        extra = tomllib.loads(plan.decode())
        replay_supplement.attach(dev, extra)
        cfg = extend_queue(cfg, extra)

    def read(path):
        raw = path.read_bytes()
        label = path.relative_to(dev.reports).as_posix()
        cp.require(label not in inputs, "duplicate scout report")
        inputs[label] = sha256(raw).hexdigest()
        return label, raw

    def builtin(name, span, label, hold=False):
        candidates.append(dict(scope="builtin", image="kernel", section="kallsyms", symbol=name,
                               size=span["size"], offset=span["offset"], report=label, hold=hold))

    for rel in cfg.get("sources", []):
        label, blob = read(dev.reports/native.relative(rel))
        report = json.loads(blob)
        if rel.startswith("overlays/") and Path(rel).parent.name in extra.get("overlay_trial", {}):
            cp.require(report["recipe"] == extra["overlay_trial"][Path(rel).parent.name], "different overlay")
        cp.require(report["stock_sha256"] == meta["stock_sha256"] and report["repeated_builds"] == 2,
                   "source trial has different stock or lacks a repeat")
        if "changes" in report:
            for name in report["changes"]["gained"]:
                fn = report["functions"][name]
                cp.require(fn["status"] == "agree", "unverified source gain")
                builtin(name, fn["stock"], label)
            for name, fn in report.get("initializers", {}).items():
                cp.require(fn["status"] == "agree" and fn["callbacks"], "unverified initializer")
                builtin(name, fn["stock"], label)
        else:
            for unit in report["units"].values():
                for name, span in unit["changes"]["stock"].items():
                    proof = unit["changes"]["sections"]["agreements"].get(name, unit["candidate"]["functions"][name])
                    cp.require(proof["status"] == "agree" and proof["size"] == span["size"], "unverified overlay")
                    builtin(name, span, label)

    for experiment in cfg.get("control_evidence", []):
        label, blob = read(dev.reports/"control-evidence"/identifier(experiment)/"proof.json")
        report = json.loads(blob)
        cp.require(report["recipe"] == dev.raw["control_evidence"][experiment]
                   and report["stock_sha256"] == meta["stock_sha256"], "different control proof")
        if report["recipe"]["method"] == "syscall-pairs":
            from . import syscall_evidence
            syscalls.extend(syscall_evidence.queue(base, report["callers"], label))
            continue
        for name, span in report["callers"].items():
            if report["recipe"]["method"] == "local-sites":
                cp.require(name == str(span["offset"]), "mismatched repeated local address")
                name = span["symbol"]
            builtin(name, span, label)

    _, blob = read(dev.reports/"modules.tsv")
    cp.require(sha256(blob).hexdigest() == meta["inputs"]["modules.tsv"], "module set changed")
    modules = {r["file"]: r["sha256"] for r in csv.DictReader(io.StringIO(blob.decode()), delimiter="\t")}
    for trial in cfg.get("modules", []):
        label, blob = read(folder/("probe-"+identifier(trial)+".json"))
        report = json.loads(blob)
        cp.require(report["trial"] == trial and report["build"]["repeated_builds"] == 2, "unrepeated module")
        if trial in extra.get("module_trial", {}):
            cp.require(report["build"]["isolated_variant"] == extra["module_trial"][trial],
                       "different module selection")
        for image, unit in report["comparisons"].items():
            cp.require(modules[image] == unit["stock_sha256"], "stock module changed")
            for fn in unit["functions"]:
                if fn["status"] == "agree":
                    candidates.append(dict(scope="module", image=image, section=fn["section"],
                                           offset=fn["section_offset"], size=fn["size"], symbol=fn["symbol"],
                                           report=label, hold=False))

    for trial in cfg.get("export_holds", []):
        label, blob = read(dev.reports/"linked"/identifier(trial)/"array-review.json")
        report = json.loads(blob)
        cp.require(report["inventory"] == summary and report["trial"] == trial, "wrong export review")
        for row in report["leads"]:
            cp.require(row["stock"]["status"] == row["linked"]["status"] == "agree", "unsupported diagnostic")
            builtin(row["symbol"], row["span"], label, True)

    for rel in cfg.get("linked", []):
        path = dest/native.relative(rel)
        _, blob = read(path.with_suffix(".json"))
        report = json.loads(blob)
        cp.require(report["checkpoint_sha256"] == summary and report["primary"] == primary,
                   "wrong linked checkpoint")
        label, blob = read(path.with_suffix(".tsv"))
        rows = [r for r in csv.DictReader(io.StringIO(blob.decode()), delimiter="\t") if r["change"] == "new"]
        cp.require(len({r["offset"] for r in rows}) == len(rows) == report["distinct_new"], "wrong linked total")
        for row in rows:
            builtin(row["symbol"], row, label)
    result = join(base, candidates)
    if syscalls:
        result.extend(syscalls)
        result.sort(key=lambda r: tuple(r[k] for k in corpus_delta.IDENTITY[:4]))
        cp.require(len({tuple(r[k] for k in corpus_delta.IDENTITY[:4]) for r in result}) == len(result),
                   "duplicate syscall location in queue")
    fields = corpus_delta.IDENTITY+"prior review reports".split()
    counts = Counter(r["review"] for r in result)
    groups = Counter(label for r in result for label in r["reports"].split("|"))
    report = dict(checkpoint=checkpoint, summary=summary, inputs=inputs, counts=counts, by_report=groups,
                  scope="Scheduling only. Replay each proof independently before integration. No profile credit.")
    if supplement is not None:
        report.update(supplement=supplement, supplement_sha256=sha256(plan).hexdigest())
        dest = dest/supplement
    cp.save(dest, {"queue.md": markdown(meta, checkpoint, report, result, dev.reports, dest),
                   "queue.tsv": cp.tsv(result, fields),
                   "queue.json": json.dumps(report, sort_keys=True, indent=2)+"\n"}, check)
    return counts, groups


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("device")
    p.add_argument("primary")
    p.add_argument("checkpoint")
    p.add_argument("--check", action="store_true")
    p.add_argument("--supplement")
    a = p.parse_args()
    print(run(cp.Device(a.device), a.primary, a.checkpoint, a.check, supplement=a.supplement))

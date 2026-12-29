"""Compare single-build linked scouts by stock location without rebuilding or granting credit."""
import argparse
from collections import Counter, defaultdict
import csv
from hashlib import sha256
import io
import json
from pathlib import Path

from . import corpus_delta, corpus_profile as cp, linked, scout_linked
from .config import Device
from .workspace import identifier


FIELDS = ("trial source parent_functions parent_verified gains losses net new upgrade covered "
          "checkpoint_retained loss_symbols parent_edit_sha256 trial_edit_sha256 "
          "edit_record_changed source_delta parent_object_sha256 parent_command_sha256").split()


def pinned(path, digest):
    raw = path.read_bytes()
    cp.require(sha256(raw).hexdigest() == digest, f"changed report or manifest {path}")
    return raw


def records(raw):
    table = csv.DictReader(io.StringIO(raw.decode()), delimiter="\t")
    cp.require(table.fieldnames and len(set(table.fieldnames)) == len(table.fieldnames),
               "invalid comparison columns")
    for row in table:
        cp.require(None not in row and None not in row.values(), "invalid comparison row")
        yield row


def baseline(base, rows, objects):
    """Validate one baseline owner per unit and one exact location per stock function."""
    prior = scout_linked.builtin(rows)
    cp.combine({p: r.copy() for p, r in base.items()}, prior, "parent")
    previous = {p: r for p, r in prior.items() if r["status"] == "linked-verified"}
    cp.require(all(base[p]["status"] == "linked-verified" for p in previous),
               "checkpoint does not retain parent agreement")
    counts = Counter(r["source"] for r in previous.values())
    units = {}
    for unit in objects:
        src = unit["source"]
        cp.require(src and src not in units and int(unit["verified"]) == counts[src]
                   and int(unit["remaining"]) >= 0
                   and int(unit["functions"]) == counts[src]+int(unit["remaining"]),
                   f"inconsistent baseline object counts for {src}")
        units[src] = unit
    cp.require(counts.keys() <= units.keys(), "missing baseline object owner")
    return previous, units


def changes(base, previous, trial, rows, metadata):
    """Reconcile each singleton scout exactly. Absence from a delta is not a loss."""
    cp.require(set(metadata["trials"]) == {trial} and metadata["parent_verified"] == len(previous),
               "expected a single trial against this parent")
    gains, losses = {}, {}
    for row in rows:
        pos = int(row["offset"])
        before = base.get(pos)
        cp.require(before and (before["symbol"], before["size"], before["status"]) ==
                   (row["symbol"], int(row["size"]), row["checkpoint"])
                   and pos not in gains and pos not in losses, f"invalid or duplicate stock site {pos}")
        source = row["source"]
        cp.require(source and "|" not in source, f"ambiguous source at {pos}")
        if pos in previous:
            cp.require(row["change"] == "parent loss" and row["passing"] == ""
                       and row["missing"] == trial and source == previous[pos]["source"],
                       f"unsubstantiated parent loss at {pos}")
            losses[pos] = source
        else:
            status = before["status"]
            expected = ("new" if status not in cp.LEVELS else
                        "already covered" if status == "linked-verified" else "upgrade")
            cp.require(row["change"] == expected and row["passing"] == trial and row["missing"] == "",
                       f"unsubstantiated gain at {pos}")
            gains[pos] = source
    fresh = {p for p in gains if base[p]["status"] not in cp.LEVELS}
    totals = dict(parent_gains=len(gains), parent_losses=len(losses), new=len(fresh),
                  verified=len(previous)+len(gains)-len(losses))
    cp.require(metadata["trials"][trial] == totals and metadata["distinct_new"] == len(fresh)
               and metadata["overlap"] == ({trial: len(fresh)} if fresh else {}),
               f"unreconciled linked scout {trial}")
    return gains, losses, fresh


def manifest(dev, name, pins, expected, stock, prefix=None):
    prefix = name+"/" if prefix is None else prefix
    digest = pins[prefix+"linked.json"]
    data = json.loads(pinned(linked.location(dev, name)/"linked.json", digest))
    cp.require(data["stock_sha256"] == stock and data["artifacts"]["vmlinux"] == pins[prefix+"vmlinux"]
               and all(data[k] == expected[k] for k in ("flags", "compiler_sha256")),
               f"manifest disagrees with scout for {name}")
    return data


def provenance(before, after):
    cp.require(all(before[k] == after[k] for k in ("stock_sha256", "revision", "seed_sha256"))
               and before["artifacts"][".config"] == after["artifacts"][".config"],
               "incompatible stock, revision or kernel configuration")
    fields = ("compiler_sha256", "wrapper_sha256", "flags", "external_compiler", "build_env", "imports")
    edited = {f for f in before["edits"].keys() | after["edits"].keys()
              if before["edits"].get(f) != after["edits"].get(f)}
    return dict(changed_inputs=[k for k in fields if before.get(k) != after.get(k)],
                changed_edits=sorted(edited), source_delta=after.get("source_delta"),
                compiler=after["compiler"], compiler_sha256=after["compiler_sha256"],
                compiler_banner=after.get("external_compiler", {}).get("banner"),
                wrapper_sha256=after["wrapper_sha256"], flags=after["flags"],
                compiler_manifest=after.get("external_compiler", {}).get("manifest_sha256"))


def source_rows(trial, units, previous, base, gains, losses, before, after):
    counts, lost = defaultdict(Counter), defaultdict(list)
    for pos, source in gains.items():
        status = base[pos]["status"]
        counts[source]["new" if status not in cp.LEVELS else
                       "covered" if status == "linked-verified" else "upgrade"] += 1
    for pos, source in sorted(losses.items()):
        lost[source].append(previous[pos]["symbol"]+"@"+str(pos))
    delta = after.get("source_delta", {}).get("generated", {})
    for src in sorted(units.keys() | counts.keys()):
        unit = units.get(src, {})
        a, b = before["edits"].get(src, ""), after["edits"].get(src, "")
        if a and unit:
            cp.require(a == unit["source_sha256"], f"baseline edit differs from inventory for {src}")
        c = counts[src]
        added, removed = sum(c.values()), len(lost[src])
        yield dict(trial=trial, source=src, parent_functions=unit.get("functions", ""),
                   parent_verified=unit.get("verified", ""), gains=added, losses=removed, net=added-removed,
                   new=c["new"], upgrade=c["upgrade"], covered=c["covered"],
                   checkpoint_retained=removed, loss_symbols="|".join(lost[src]),
                   parent_edit_sha256=a, trial_edit_sha256=b, edit_record_changed=int(a != b),
                   source_delta=int(src in delta), parent_object_sha256=unit.get("object_sha256", ""),
                   parent_command_sha256=unit.get("command_sha256", ""))


def difference(left, right, before, after):
    """Compare pass sets directly, independent of the parent and of source ordering."""
    plus, minus = right.keys()-left.keys(), left.keys()-right.keys()
    inputs = provenance(before, after)
    revisions = set(inputs["changed_edits"])
    return dict(gains=len(plus), losses=len(minus),
                gained_by_source=dict(Counter(right[p] for p in plus)),
                lost_by_source=dict(Counter(left[p] for p in minus)),
                gains_in_changed_files=sum(right[p] in revisions for p in plus),
                changed_inputs=inputs["changed_inputs"], changed_edits=inputs["changed_edits"])


def markdown(report, rows):
    parent = report["parent"]
    lines = [f"# Linked agreement by source for {report['checkpoint']}", "",
             f"The baseline {parent} matched {report['parent_verified']:,} built-in functions. "
             f"The cumulative checkpoint retains {report['checkpoint_builtin']:,} built-in matches "
             "across all verification levels.", "",
             "| Trial | Single-build matches | Gains | Losses | New to checkpoint | Upgrades | Already linked |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    for name, result in report["trials"].items():
        lines.append(f"| {name} | {result['verified']:,} | {result['gains']:,} | {result['losses']:,} | "
                     f"{result['new']:,} | {result['upgrade']:,} | {result['covered']:,} |")
    lines += ["", f"Across trials, {report['distinct_new']:,} distinct stock locations would add coverage. "
              f"All {report['distinct_losses']:,} baseline locations missed by any trial remain in the checkpoint. "
              f"Adding those candidates would raise cumulative built-in coverage to {report['projected_builtin']:,}. "
              "This report changes no verification credits.", "", "## Baseline losses", "",
              "| Trial | Source | Gains | Losses | Net | Baseline symbols and stock offsets |",
              "|---|---|---:|---:|---:|---|"]
    for row in sorted((r for r in rows if r["losses"]), key=lambda r: (r["trial"], -r["losses"], r["source"])):
        labels = row["loss_symbols"].replace("|", ", ")
        lines.append(f"| {row['trial']} | `{row['source']}` | {row['gains']} | {row['losses']} | "
                     f"{row['net']:+} | {labels} |")
    lines += ["", "## Largest gains by source", ""]
    for name in report["trials"]:
        ranked = sorted((r for r in rows if r["trial"] == name and r["gains"]),
                        key=lambda r: (-r["gains"], r["source"]))
        lines += [f"### {name}", "", "| Source | Gains | Losses | New to checkpoint |",
                  "|---|---:|---:|---:|"]
        for row in ranked[:10]:
            lines.append(f"| `{row['source']}` | {row['gains']} | {row['losses']} | {row['new']} |")
        lines.append("")
    lines += ["## Build evidence", ""]
    baseline = report["parent_provenance"]
    lines += [f"The baseline compiler was `{baseline['compiler']}`. "
              f"Its recorded SHA-256 is `{baseline['compiler_sha256']}`.", ""]
    for name, result in report["trials"].items():
        facts = result["provenance"]
        labels = {"compiler_sha256": "compiler", "wrapper_sha256": "wrapper",
                  "external_compiler": "external toolchain record", "build_env": "build environment"}
        changed = ", ".join(labels.get(k, k) for k in facts["changed_inputs"])
        compiler = facts["compiler_banner"] or facts["compiler"]
        summary = f"Other recorded input changes were {changed}." if changed else "Other tracked inputs matched."
        lines.append(f"- {name} had {len(facts['changed_edits'])} changed edit records relative to {parent}. "
                     f"It used `{compiler}`. {summary}")
        for path in facts["changed_edits"]:
            lines.append(f"  - `{path}`")
    for label, item in report["comparisons"].items():
        lines += ["", f"**{label}** gained {item['gains']:,} and lost {item['losses']:,} stock locations. "
                  f"{item['gains_in_changed_files']:,} gains are in files with changed edit records.",
                  "", "| Source | Gains | Losses | Changed edit record |", "|---|---:|---:|---|"]
        sources = item["gained_by_source"].keys() | item["lost_by_source"].keys()
        for src in sorted(sources, key=lambda s: (-item["gained_by_source"].get(s, 0), s))[:20]:
            lines.append(f"| `{src}` | {item['gained_by_source'].get(src, 0)} | "
                         f"{item['lost_by_source'].get(src, 0)} | {'yes' if src in item['changed_edits'] else 'no'} |")
    lines += ["", "Source counts use the passing side for gains and the baseline owner for losses. "
              "Baseline object sizes and function counts can change across builds. "
              "The scout does not identify the cause of a mismatch or prove the effect of a header edit. "
              "The TSV lists every baseline source and gained source. The JSON records input hashes and loss evidence."]
    return "\n".join(lines)+"\n"


def run(dev, primary, checkpoint, parent, names, output, check=False, *, pins=None):
    primary, checkpoint, parent = map(identifier, (primary, checkpoint, parent))
    names = list(map(identifier, names))
    cp.require(names and len(names) == len(set(names)) and all("+" not in t for t in names),
               "expected distinct individual trial names")
    root, folder = corpus_delta.basis(dev, primary, checkpoint)
    raw, summary, rows = corpus_delta.read(root)
    controls = {c["run"]: c for c in summary["linked_controls"]}
    cp.require((summary["device"], summary["run"]) == (dev.name, primary)
               and parent in controls and not set(names) & (controls.keys() | {primary}), "wrong checkpoint")
    snapshot = sha256(raw["summary.json"]).hexdigest()
    queue = json.loads((Path(pins) if pins else folder/"queue.json").read_bytes())
    cp.require(queue["checkpoint"] == checkpoint and queue["summary"] == snapshot, "wrong scout pins")
    inputs = {"summary.json": snapshot, "functions.tsv": summary["reports"]["functions.tsv"]}

    def inventory(kind):
        filename = f"{kind}-{parent}.tsv"
        inputs[filename] = summary["reports"][filename]
        return records(pinned(dev.reports/"corpus"/primary/filename, inputs[filename]))

    base = scout_linked.builtin(rows.values())
    previous, units = baseline(base, inventory("functions"), inventory("objects"))
    cp.require(len(previous) == controls[parent]["verified"], "wrong baseline total")
    manifests = {parent: manifest(dev, parent, summary["inputs"], controls[parent], summary["stock_sha256"])}
    for artifact in ("linked.json", "vmlinux"):
        inputs[parent+"/"+artifact] = summary["inputs"][parent+"/"+artifact]
    checkpoint_total = sum(r["status"] in cp.LEVELS for r in base.values())
    report = dict(primary=primary, checkpoint=checkpoint, parent=parent, inputs=inputs,
                  parent_provenance=provenance(manifests[parent], manifests[parent]),
                  stock_sha256=summary["stock_sha256"], parent_verified=len(previous),
                  checkpoint_builtin=checkpoint_total, trials={}, comparisons={})
    table, passes, newly, missed = [], {}, set(), set()
    owners = {p: r["source"] for p, r in previous.items()}
    for trial in names:
        def read(ext):
            path = folder/parent/(trial+"."+ext)
            key = path.relative_to(dev.reports).as_posix()
            cp.require(key in queue["inputs"], f"missing scout pin for {key}")
            inputs[key] = queue["inputs"][key]
            return pinned(path, inputs[key])

        meta = json.loads(read("json"))
        cp.require((meta["primary"], meta["parent"], meta["checkpoint"], meta["checkpoint_sha256"])
                   == (primary, parent, checkpoint, snapshot) and set(meta["inputs"]) == {trial},
                   f"wrong scout provenance for {trial}")
        source = meta["inputs"][trial]
        inputs[trial+"/vmlinux"] = source["pins"][trial+"/vmlinux"]
        cp.require(source["matching_exports"] == controls[parent]["matching_exports"], "export count changed")
        inputs[trial+"/linked.json"] = source["pins"][trial+"/linked.json"]
        current = manifest(dev, trial, source["pins"], source, summary["stock_sha256"])
        manifests[trial] = current
        gains, losses, fresh = changes(base, previous, trial, records(read("tsv")), meta)
        trial_rows = list(source_rows(trial, units, previous, base, gains, losses, manifests[parent], current))
        table.extend(trial_rows)
        passes[trial] = {p: src for p, src in owners.items() if p not in losses} | gains
        newly.update(fresh)
        missed.update(losses)
        report["trials"][trial] = dict(
            verified=len(passes[trial]), gains=len(gains), losses=len(losses), new=len(fresh),
            upgrade=sum(r["upgrade"] for r in trial_rows), covered=sum(r["covered"] for r in trial_rows),
            checkpoint_retained=len(losses), projected_builtin=checkpoint_total+len(fresh),
            provenance=provenance(manifests[parent], current),
            loss_sites=[dict(offset=p, symbol=base[p]["symbol"], size=base[p]["size"], source=losses[p],
                             parent_evidence=previous[p]["evidence"], retained_by=base[p]["evidence"])
                        for p in sorted(losses)])
    for a, b in zip(names, names[1:]):
        report["comparisons"][a+" to "+b] = difference(passes[a], passes[b], manifests[a], manifests[b])
    report.update(distinct_new=len(newly), distinct_losses=len(missed),
                  projected_builtin=checkpoint_total+len(newly))
    stem = "compiler-regressions"
    cp.save(Path(output), {stem+".json": json.dumps(report, indent=2, sort_keys=True)+"\n",
                           stem+".tsv": cp.tsv(table, FIELDS), stem+".md": markdown(report, table)}, check)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("device", "primary", "checkpoint", "parent"):
        parser.add_argument(argument)
    parser.add_argument("trials", nargs="+", help="individual linked scout names in comparison order")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--pins", type=Path, help="alternate checkpoint queue with JSON and TSV hashes")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    result = run(Device(args.device), args.primary, args.checkpoint, args.parent, args.trials,
                 args.output, args.check, pins=args.pins)
    print({k: result[k] for k in ("parent_verified", "distinct_new", "distinct_losses", "projected_builtin")})

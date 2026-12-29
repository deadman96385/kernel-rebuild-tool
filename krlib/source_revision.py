"""Rebuild an exact source revision and verify its old and new callback implementations."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile

from . import build, corpus_profile as cp, corpus_sections, source_adapt, source_control, source_trial, stock
from . import kernel_trial, link_audit
from .elfmod import Module
from .workspace import identifier


def consumers(users, expected):
    """Require every edited driver header to reach the pinned set of C units."""
    actual = {path: sorted(sources) for path, sources in users.items()}
    cp.require(actual == expected and all(actual.values()),
               f"changed or missing driver header consumers: {actual}")
    return {src for sources in actual.values() for src in sources}


def paired(tmp, files, tc, expected, headers=None):
    runs = []
    for i in range(2):
        folder = tmp/str(i)
        users = {path: set() for path in headers or {}}
        objs, deps, logs = source_trial.compile_sources(folder, files, tc, local_users=users or None)
        consumers(users, headers or {})
        cp.require(deps == expected, "revision changed headers outside the driver")
        runs.append((objs, source_trial.inventory(folder), logs))
    cp.require(runs[0][1:] == runs[1][1:], "revision failed to reproduce")
    return runs[0][0], runs[1][0], runs[0][1], runs[0][2]


def check_notifier(dev, cfg, report, prior, objects, output):
    """Replay registration-bound callbacks with independently checked local BSS starts."""
    reg = report["notifier"]
    name, source = reg["callback"], reg["target"]
    cp.require(source == reg["source"] and reg["stock"] == prior["notifier"]["stock"]
               and reg["binding"] == prior["notifier"]["binding"], "registration changed")
    linker = Path((cfg.get("state_link") or cfg["notifier"])["linker"])
    subprocess.run([linker, "-r", "-o", output, objects[source]], check=True)
    cp.checked_file(output, reg["sha256"])
    data = stock.kernel_bytes(dev.stock_kernel)
    table = cp.builtins.symbol_table(data)
    image = cp.Image(data, table)
    span = report["functions"][name]["stock"]
    cp.require(image.validate(name, span) and span["offset"]+image.origin == reg["stock"]["address"],
               "unbound notifier")
    result = {}
    for kind, path in (("object", objects[source]), ("linked", output)):
        unit = link_audit.imported_functions(data, image.origin, image.addresses, table[1], {source: path},
                                             check_bss=True)[source]
        bases = unit["bss_bases"]
        tables = {n: unit["tables"][n] for n in bases}
        row = kernel_trial.compare_functions(Module(path, named_arm_calls=True), kernel_trial.layout(path),
                                             tables, dict(verified_bss_bases=bases), data, image.origin,
                                             image.addresses, {name: span})[name]
        used = sorted(set(bases).intersection(row.get("checked_targets", [])))
        cp.require(row["status"] == "agree" and used, "unverified callback or BSS target")
        result[kind] = dict(body=row, bases={n: tables[n] for n in used})
    cp.require(result["object"] == result["linked"], "linked callback differs")
    unit = report["units"][source]["functions"]
    cp.require(unit[name]["status"] == "unresolved", "expected unresolved registration")
    unit[name] = dict(**row, original=unit[name], registration=reg["caller"])
    report["functions"][name]["status"] = "agree"
    report["notifier_bss"] = result
    report.update(source_trial.summarize(report["functions"], report["units"]))


def branch_weights(tc, changed, weights):
    cp.require(weights and set(weights) <= set(changed) and
               all(type(n) is int and 1 <= n <= 10000 for n in weights.values()),
               "expected a positive branch weight for an edited C source")
    return dict(tc, unit_flags={src: ["-mllvm", f"-likely-branch-weight={n}"] for src, n in weights.items()})


def section_calls(image, report, objects, split, changed, switches=()):
    """Retain the original verdict and prove every local destination in both layouts."""
    from . import unit_recovery
    agreements = {}
    for src in changed:
        proofs = unit_recovery.split_agreements(image, objects[src], split[src], switches=switches)
        for name, proof in proofs.items():
            row = report["functions"].get(name)
            expected = "unresolved" if "literals" in proof else "code-diff"
            if not row or row["sources"] != [src] or row["status"] != expected:
                continue
            cp.require(image.validate(name, row["stock"]) and proof["size"] == row["stock"]["size"],
                       "wrong split location")
            unit = report["units"][src]["functions"]
            unit[name] = dict(**proof, original=unit[name])
            row["status"] = "agree"
            agreements[name] = proof
    report.update(source_trial.summarize(report["functions"], report["units"]))
    return agreements


def run(dev, name, check=False):
    spec = dev.raw["source_revision"][identifier(name)]
    parent = identifier(spec["trial"])
    path = dev.reports/"source-trials"/(parent+".json")
    patch = dev.root/"trials"/(identifier(spec.get("patch_from", name))+".patch")
    cp.checked_file(path, spec["parent_sha256"])
    cp.checked_file(patch, spec["patch_sha256"])
    prior = json.loads(path.read_bytes())
    cp.validate_trial(dev, prior)
    cfg = dev.raw["source_trial"][parent]
    tc = source_trial.toolchain(dev, cfg)
    cp.require(cfg == prior["recipe"] and tc == prior["toolchain"] and "-ffunction-sections" not in tc["flags"]
               and build.digest(dev.stock_kernel) == prior["stock_sha256"], "changed source trial")
    if "control" in spec:
        recipe = spec["control"]
        initial, alternate = (identifier(recipe[k]) for k in ("parent", "run"))
        pin = dev.reports/"source-controls"/parent/initial/(alternate+".json")
        cp.checked_file(pin, recipe["sha256"])
        prior = source_control.run(dev, parent, initial, alternate, check=True)
        tc = prior["toolchain"]
    base = Path(prior["archive"])
    files = {p: (base/p).read_bytes() for p in prior["artifacts"] if p.endswith((".c", ".h"))}
    original = files.copy()
    source_adapt.apply_delta(files, patch.read_bytes())
    changed = sorted(p for p in files if sha256(files[p]).hexdigest() != prior["artifacts"][p])
    headers = spec.get("header_users", {})
    cp.require(changed and isinstance(headers, dict) and
               sorted(headers) == [p for p in changed if p.endswith(".h")] and
               all(isinstance(v, list) and all(isinstance(p, str) and p.endswith(".c") for p in v)
                   for v in headers.values()),
               "pin consumers of every changed driver header")
    affected = sorted({p for p in changed if p.endswith(".c")} |
                      consumers({p: set(v) for p, v in headers.items()}, headers))
    cp.require(set(affected) <= prior["units"].keys(), "unknown driver consumer")
    if "branch_weights" in spec:
        tc = branch_weights(tc, affected, spec["branch_weights"])
    with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as tmp:
        root = Path(tmp)
        first, second, artifacts, logs = paired(root/"regular", files, tc, prior["headers"], headers)
        after = source_trial.compare(dev, cfg, files, first)
        if cfg.get("partial_link"):
            after["partial_link"] = source_trial.partial_link(cfg["partial_link"], first, second, after)
        if cfg.get("rodata_link"):
            source_trial.verify_neighbor(dev, cfg, root, first, second, after)
        if spec.get("notifier_bss"):
            check_notifier(dev, cfg, after, prior, first, root/"registration.o")
        for source, unit in prior["units"].items():
            for label, table in unit["tables"].items():
                if table["status"] == "agree":
                    cp.require(after["units"][source]["tables"].get(label, {}).get("status") == "agree",
                               "revision lost a table")
        split_tc = dict(tc, flags=tc["flags"]+["-ffunction-sections"])
        split, split_again, split_files, split_logs = paired(root/"split", files, split_tc, prior["headers"], headers)
        data = stock.kernel_bytes(dev.stock_kernel)
        table = cp.builtins.symbol_table(data)
        image = cp.Image(data, table)
        if "data_tail" in spec:
            from . import data_tail
            data_tail.verify(dev, cfg, spec["data_tail"], image, table[1], after,
                             (first, second, split, split_again), root)
        if spec.get("section_calls"):
            baseline_tc = dict(prior["toolchain"], flags=prior["toolchain"]["flags"]+["-ffunction-sections"])
            baseline, _, baseline_files, _ = paired(root/"baseline", original, baseline_tc, prior["headers"])
            mono = {p: base/Path(p).with_suffix(".o") for p in affected}
            from copy import deepcopy
            control = deepcopy(prior)
            previous = section_calls(image, control, mono, baseline, affected)
            switches = spec.get("switch_calls", [])
            current = section_calls(image, after, first, split, affected, switches)
            cp.require(all(current.get(s, {}).get("literals") for s in switches), "unverified switch table")
            delta = source_control.changes(control, after)
            cp.require(not delta["lost"], "revision lost original section matches")
            after["section_calls"] = dict(baseline=previous, artifacts=baseline_files, current=current,
                                          changes=delta)
        if spec.get("global_calls"):
            from . import source_global
            for caller, label in spec["global_calls"].items():
                source_global.verify(image, table[1], after, first, split, affected, caller, label)
            after.update(source_trial.summarize(after["functions"], after["units"]))
        raw = source_control.changes(prior, after)
        cp.require(not raw["lost"], "revision lost earlier body matches")
        callbacks = {}
        for symbol in spec["callback_initializers"]:
            row = after["functions"][symbol]
            cp.require(row["status"] == "unresolved" and len(row["sources"]) == 1
                       and image.validate(symbol, row["stock"]), "expected one unresolved initializer")
            src, = row["sources"]
            cp.require(src in affected, "initializer outside edited sources")
            mono = Module(first[src], named_arm_calls=True)
            separate = Module(split[src], named_arm_calls=True)
            evidence = corpus_sections.callback_entries(symbol, mono, separate, image, extended=True)
            cp.require(evidence and all(after["functions"].get(c["target"], {}).get("status") == "agree"
                                        for c in evidence), "initializer or callback body mismatch")
            callbacks[symbol] = dict(source=src, callbacks=evidence, stock=row["stock"], status="agree")
        after.update(recipe=spec, toolchain=tc, headers=prior["headers"], artifacts=artifacts, warnings=logs,
                     repeated_builds=2, changed=changed, changes=raw, initializers=callbacks,
                     split=dict(artifacts=split_files, warnings=split_logs, flag="-ffunction-sections"))
        if headers:
            after["consumers"] = affected
        key = sha256(json.dumps(after, sort_keys=True).encode()).hexdigest()
        dest = dev.work/"source-revisions"/name/key
        cp.require(dest.resolve().is_relative_to(dev.work.resolve()), "invalid revision archive")
        for kind, items in (("regular", artifacts), ("split", split_files)):
            for rel, digest in items.items():
                output = dest/kind/rel
                if not check and not output.exists():
                    build.put(output, (root/kind/"0"/rel).read_bytes())
                cp.checked_file(output, digest)
        after["archive"] = str(dest/"regular")
        after["split"]["archive"] = str(dest/"split")
    reports = {p: files[p].decode() for p in set(changed) | set(affected)}
    reports["proof.json"] = json.dumps(after, sort_keys=True, indent=2)+"\n"
    cp.save(dev.reports/"source-revisions"/name, reports, check)
    return after


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("name")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    result = run(cp.Device(args.device), args.name, args.check)
    print(result["changes"], sorted(result["initializers"]))

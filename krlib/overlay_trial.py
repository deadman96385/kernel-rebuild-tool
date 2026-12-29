"""Rebuild multiple consumers of a shared header change with the original Kbuild commands."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from . import build, corpus_diagnostics, corpus_profile as cp, link_audit, linked, native, source_adapt
from . import stock, unit_recovery
from .config import Device
from .workspace import identifier


def overlay(tree, work, pins, diff):
    files = {}
    for name, pin in pins.items():
        src = tree/native.relative(name)
        cp.require(src.resolve() == tree.resolve()/name and src.suffix in (".c", ".h"),
                   "bad overlay path")
        cp.checked_file(src, pin)
        files[name] = src.read_bytes()
    source_adapt.apply_delta(files, diff)
    roots, generated = [], {}
    for name, data in sorted(files.items()):
        path = work/"source"/name
        build.put(path, data)
        digest = build.digest(path)
        cp.require(digest != pins[name], "overlay file unchanged")
        generated[name] = digest
        roots.append({"type": "file", "name": str(tree/name), "external-contents": str(path)})
    spec = {"version": 0, "use-external-names": False, "roots": roots}
    build.put(work/"overlay.json", json.dumps(spec, sort_keys=True))
    return generated


def compare(control, candidate, *, reconfirm=None, sections=None):
    result = {}
    for key in ("functions", "tables"):
        before, after = [unit_recovery.agreements(r[key]) for r in (control, candidate)]
        if key == "functions" and reconfirm:
            cp.require(len(reconfirm) == len(set(reconfirm)) and before-after == set(reconfirm),
                       "unexpected direct agreement changes")
            for name in reconfirm:
                proof = (sections or {}).get(name, {})
                initial, final = control[key][name], candidate[key][name]
                calls = proof.get("calls", [])
                cp.require(final["status"] == "code-diff" and proof.get("status") == "agree" and calls
                           and initial["size"] == proof["size"] == proof["stock"]["size"]
                           and [c["offset"] for c in calls] == final["word_offsets"]
                           and len(calls) == final["different_words"] and all(c["target"] in after for c in calls),
                           "lost agreement is not fully explained by proven local calls")
            result["reconfirmed_by_sections"] = sorted(reconfirm)
            before = before-set(reconfirm)
        cp.require(not before-after, f"lost {key} in overlay: {sorted(before-after)}")
        result[key] = dict(retained=len(before), gained=sorted(after-before))
    return result


def run(dev, name, check=False):
    name = identifier(name)
    cfg = dev.raw["overlay_trial"][name]
    trial = identifier(cfg["run"])
    _, manifest, out, _ = linked.artifacts(dev, trial)
    root = linked.location(dev, trial)
    tree = root/"tree"
    diff = dev.root/"trials"/(name+".patch")
    cp.checked_file(diff, cfg["patch_sha256"])
    data = stock.kernel_bytes(dev.stock_kernel)
    table = cp.builtins.symbol_table(data)
    image = cp.Image(data, table)
    _, symbols = table
    entries, changes = {}, {}
    folder = dev.reports/"overlays"/name
    with unit_recovery.scratch(dev.work/"tmp", name, "overlay") as work:
        generated = overlay(tree, work, cfg["files"], diff.read_bytes())
        paths = ["source/"+n for n in generated]
        sources, splits, versions = set(), {}, {}
        for i, unit in enumerate(cfg["units"]):
            rel = native.relative(unit["source"])
            cp.require(rel.endswith(".c") and rel not in sources, "bad or duplicate consumer")
            sources.add(rel)
            source = tree/rel
            obj = Path(rel).with_suffix(".o")
            cp.checked_file(source, unit["source_sha256"])
            cp.checked_file(out/obj, unit["object_sha256"])
            command = (out/obj).with_name("."+obj.name+".cmd")
            flags = corpus_diagnostics.arguments(command.read_bytes(), unit["command_sha256"], source, obj)
            vf = ["-ivfsoverlay", work/"overlay.json"]
            split = ["-ffunction-sections"]
            for variant, extra in (("control", []), ("candidate", vf), ("control-split", split),
                                   ("candidate-split", vf+split)):
                path = work/f"{i}-{variant}.o"
                for repeat in range(2):
                    if unit.get("versioned"):
                        from . import paired_recovery
                        values = paired_recovery.compile_versioned(root, out, work, flags+extra,
                                                                   manifest["compiler"], source, path)
                        key = rel, variant.removesuffix("-split")
                        cp.require(values and versions.setdefault(key, values) == values,
                                   "consumer export versions differ across builds or sections")
                        script = path.with_suffix(".ver")
                        if repeat:
                            cp.require(script.read_bytes() == previous_script, "version script changed")
                            paths.append(script.name)
                        previous_script = script.read_bytes()
                    else:
                        proc = subprocess.run([root/"bin/kr-trial-cc", *flags, *extra, "-c", "-o", path, source],
                                              cwd=out, capture_output=True, env=dict(KR_TRIAL_CC=manifest["compiler"],
                                              PATH="/usr/bin:/bin", LC_ALL="C", TMPDIR=str(work)))
                        cp.require(proc.returncode == 0, f"consumer compile failed {proc.stderr[-600:]!r}")
                    if variant == "control":
                        cp.checked_file(path, unit["object_sha256"])
                    if repeat:
                        cp.require(path.read_bytes() == previous, "consumer build did not reproduce")
                    previous = path.read_bytes()
                if variant.endswith("-split"):
                    splits[rel, variant[:-6]] = path
                else:
                    entries[rel, variant] = path
                paths.append(path.name)
        cp.require(sources and all(n.endswith(".h") or n in sources for n in generated),
                   "overlay has untested C source")
        cp.require(set(cfg.get("branch_rechecks", {})) <= sources, "unknown branch recheck source")
        results = link_audit.imported_functions(image.data, image.origin, image.addresses, symbols,
                                                entries, check_bss=True)
        for rel in sorted(sources):
            before, after = results[rel, "control"], results[rel, "candidate"]
            prior, current = [unit_recovery.split_agreements(image, entries[rel, k], splits[rel, k])
                              for k in ("control", "candidate")]
            reconfirm = cfg.get("branch_rechecks", {}).get(rel, [])
            change = compare(before, after, reconfirm=reconfirm, sections=current)
            if (rel, "control") in versions:
                exports = paired_recovery.exports(data, symbols, versions[rel, "control"], versions[rel, "candidate"])
                cp.require(not exports["differences"], f"consumer export mismatch {exports['differences']}")
                change["exports"] = exports
            lost = prior.keys()-current.keys()-unit_recovery.agreements(after["functions"])
            cp.require(not lost, f"lost section agreements {sorted(lost)}")
            new = current.keys()-prior.keys()-unit_recovery.agreements(before["functions"])
            change["sections"] = dict(control=prior, agreements=current, gained=sorted(new))
            change["stock"] = {n: image.spans[n] for n in sorted(set(change["functions"]["gained"]) | new)}
            for n, span in change["stock"].items():
                proof = current[n] if n in new else after["functions"][n]
                cp.require(image.validate(n, span) and proof["size"] == span["size"], "incomplete overlay match")
            changes[rel] = dict(changes=change, control=before, candidate=after)
        pins = {p: build.digest(work/p) for p in paths}
        dest = dev.work/"overlays"/name/sha256(json.dumps(pins, sort_keys=True).encode()).hexdigest()
        cp.require(dest.resolve().is_relative_to(dev.work.resolve()), "invalid overlay archive")
        for path, digest in pins.items():
            if not check and not (dest/path).exists():
                build.put(dest/path, (work/path).read_bytes())
            cp.checked_file(dest/path, digest)
        record = dict(recipe=cfg, stock_sha256=manifest["stock_sha256"], units=changes,
                      linked_sha256=build.digest(root/"linked.json"), archive=str(dest),
                      artifacts=pins, repeated_builds=2, generated=generated)
        cp.save(folder, {"proof.json": json.dumps(record, sort_keys=True, indent=2)+"\n"}, check)
    return record


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("device")
    p.add_argument("name")
    p.add_argument("--check", action="store_true")
    a = p.parse_args()
    result = run(Device(a.device), a.name, a.check)
    for rel, unit in result["units"].items():
        print(rel, unit["changes"]["functions"], unit["changes"]["tables"], unit["changes"]["sections"]["gained"])

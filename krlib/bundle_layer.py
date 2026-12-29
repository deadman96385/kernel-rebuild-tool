"""Collect proven standalone source edits into a reviewable, pinned kernel overlay."""
import argparse
import difflib
from hashlib import sha256
import json
from pathlib import Path

from . import build, corpus_profile as cp, native, source_adapt
from .workspace import identifier


def patch_for(rel, before, after):
    cp.require(rel.endswith((".c", ".h")) and native.relative(rel) == rel and before != after,
               "expected a changed source file")
    diff = b"".join(difflib.diff_bytes(difflib.unified_diff, before.splitlines(True), after.splitlines(True),
                                       ("a/"+rel).encode(), ("b/"+rel).encode()))
    roundtrip = {rel: before}
    source_adapt.apply_delta(roundtrip, diff)
    cp.require(roundtrip[rel] == after, "non-reproducible source change")
    return diff


def render(dev, recipe):
    basis = identifier(recipe["base"])
    base = dev.work/"source-bundles"/basis
    cp.checked_file(base/"build.json", recipe["manifest_sha256"])
    cfg = json.loads((base/"build.json").read_bytes())
    tree = base/"inputs/tree"
    report = dict(stock_sha256=cfg["stock_sha256"], config_sha256=cfg["config"], files={}, proofs={})
    cp.checked_file(dev.stock_kernel, cfg["stock_sha256"])
    outputs = {}
    for path, pin in sorted(recipe["proofs"].items()):
        cp.require(path.startswith("reports/"), "expected device report")
        src = dev.reports/native.relative(path.removeprefix("reports/"))
        cp.require(src.resolve() == src and src.is_relative_to(dev.reports), "expected device report")
        cp.checked_file(src, pin)
        report["proofs"][path] = pin
        record = json.loads(src.read_bytes())
        if path.startswith("reports/overlays/"):
            trial = record
            files = trial["generated"]
        else:
            cp.require(path.startswith("reports/control-evidence/") and src.name.startswith("regions-"),
                       "unsupported source evidence")
            trial = record["build"]
            files = {rel: unit["generated_sha256"] for rel, unit in trial["units"].items()}
        cp.require(files and trial["stock_sha256"] == cfg["stock_sha256"] and trial["repeated_builds"] == 2
                   and trial["linked_sha256"] == cfg["selection"]["linked_sha256"], "different source control")
        archive = Path(trial["archive"])
        cp.require(archive.resolve() == archive and archive.is_relative_to(dev.work), "unexpected source archive")
        for rel, digest in sorted(files.items()):
            original, generated = tree/native.relative(rel), archive/"source"/rel
            cp.require(rel not in report["files"] and original.resolve() == original and
                       generated.resolve() == generated, "overlapping edits or indirect file")
            cp.checked_file(original, recipe["before"][rel])
            cp.checked_file(generated, digest)
            cp.require(trial["artifacts"]["source/"+rel] == digest, "unbound source artifact")
            name = "patches/"+rel+".patch"
            diff = patch_for(rel, original.read_bytes(), generated.read_bytes())
            outputs[name] = diff
            report["files"][rel] = dict(before=recipe["before"][rel], after=digest, patch=name,
                                        patch_sha256=sha256(diff).hexdigest())
    cp.require(report["files"] and report["files"].keys() == recipe["before"].keys(), "incomplete source selection")
    outputs["overlay.json"] = (json.dumps(report, sort_keys=True, indent=2)+"\n").encode()
    return outputs


def run(dev, label, check=False):
    folder = dev.root/"trials"/identifier(label)
    cp.require(folder.resolve() == folder, "unexpected layer folder")
    outputs = render(dev, json.loads((folder/"selection.json").read_bytes()))
    for name, data in outputs.items():
        target = folder/name
        cp.require(target.resolve() == target, "unexpected output path")
        if not check and not target.exists():
            build.put(target, data)
        cp.checked_file(target, sha256(data).hexdigest())
    return build.digest(folder/"overlay.json")


if __name__ == "__main__":
    from .config import Device
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("layer")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    print(run(Device(args.device), args.layer, args.check))

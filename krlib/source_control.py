"""Reapply a linked compiler experiment to unchanged C in a paired source trial."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import tempfile

from . import build, calibration, corpus_profile as cp, linked, source_trial
from .workspace import identifier


def extend(tc, previous, new, path, digest):
    """Replace only the register order and append the new calibrated options."""
    flags = tc["flags"].copy()
    cp.require(len(previous) > 2 and previous[0] == "-mllvm" and previous[1].startswith("-arm-csr-order=")
               and new[:1] == ["-mllvm"] and len(new) >= len(previous)
               and new[1].startswith("-arm-csr-order=") and previous[2:] == new[2:len(previous)]
               and flags[-len(previous)+2:] == previous[2:], "expected a shared compiler profile")
    order = [i for i, value in enumerate(flags) if value.startswith("-arm-csr-order=")]
    cp.require(len(order) == 1 and order[0] > 0 and flags[order[0]-1:order[0]+1] == previous[:2],
               "wrong register order")
    flags[order[0]] = new[1]
    extra = new[len(previous):]
    cp.require(extra[::2] == ["-mllvm"]*(len(extra)//2) and not set(flags).intersection(extra[1::2]),
               "conflicting compiler options")
    return dict(tc, compiler=str(path), compiler_sha256=digest, flags=flags+extra)


def changes(before, after):
    cp.require(before["stock_sha256"] == after["stock_sha256"], "stock image changed")
    result = calibration.loop_changes(before["functions"], after["functions"])
    for n, prior in before["functions"].items():
        item = after["functions"][n]
        cp.require(prior["stock"] == item["stock"], "stock body identity changed")
        if n in result["gained"]:
            cp.require(len(item["sources"]) == 1 and prior["sources"] == item["sources"],
                       "missing or changed source owner")
            source, = item["sources"]
            row = after["units"][source]["functions"][n]
            cp.require(row["status"] == "agree" and row["size"] == item["stock"]["size"] > 0,
                       "missing complete candidate comparison")
    return result


def run(dev, trial, parent, control, check=False):
    trial, parent, control = map(identifier, (trial, parent, control))
    cp.require(parent != control, "need two different linked profiles")
    path = dev.reports/"source-trials"/(trial+".json")
    before = json.loads(path.read_bytes())
    cp.validate_trial(dev, before)
    cfg = dev.raw["source_trial"][trial]
    original = source_trial.toolchain(dev, cfg)
    cp.require(before["recipe"] == cfg and before["toolchain"] == original
               and before["stock_sha256"] == build.digest(dev.stock_kernel), "stale source trial")
    _, a, first, _ = linked.artifacts(dev, parent)
    _, b, second, _ = linked.artifacts(dev, control)
    exports = cp.check_control(first, second, a, b)
    cp.require(a["compiler_sha256"] == original["compiler_sha256"], "wrong parent compiler")
    tc = extend(original, a["flags"], b["flags"], b["compiler"], b["compiler_sha256"])
    cp.checked_file(Path(tc["compiler"]), tc["compiler_sha256"])
    archive = Path(before["archive"])
    files = {p: (archive/p).read_bytes() for p in before["artifacts"] if p.endswith((".c", ".h"))}
    cp.require(set(before["units"]) == {p for p in files if p.endswith(".c")}, "source set changed")
    with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as directory:
        scratch = Path(directory)
        builds = []
        for i in range(2):
            folder = scratch/str(i)
            objects, headers, warnings = source_trial.compile_sources(folder, files, tc)
            artifacts = source_trial.inventory(folder)
            cp.require(headers == before["headers"] and all(
                artifacts.get(p) == before["artifacts"][p] for p in files), "sources or headers changed")
            builds.append((objects, artifacts, warnings))
        cp.require(builds[0][1:] == builds[1][1:], "non-reproducible control build")
        left, right = (part[0] for part in builds)
        after = source_trial.compare(dev, cfg, files, left)
        if cfg.get("rodata_link"):
            source_trial.verify_neighbor(dev, cfg, scratch, left, right, after)
        if cfg.get("partial_link"):
            after["partial_link"] = source_trial.partial_link(cfg["partial_link"], left, right, after)
        delta = changes(before, after)
        after.update(repeated_builds=2, artifacts=artifacts, headers=headers, warnings=warnings,
                     source_trial=trial, source_trial_sha256=build.digest(path), toolchain=tc,
                     parent=parent, control=control, matching_exports=exports, changes=delta,
                     inputs={k: build.digest(linked.location(dev, k)/"linked.json") for k in (parent, control)},
                     scope="Paired relocatable bodies only. Every state binding is recomputed.")
        raw = json.dumps(after, sort_keys=True, indent=2)
        dest = dev.work/"source-controls"/trial/sha256(raw.encode()).hexdigest()
        cp.require(dest.resolve().is_relative_to(dev.work.resolve()), "invalid source control archive")
        for rel, digest in artifacts.items():
            out = dest/rel
            if not check and not out.exists():
                build.put(out, (scratch/"0"/rel).read_bytes())
            cp.checked_file(out, digest)
        after["archive"] = str(dest)
    cp.save(dev.reports/"source-controls"/trial/parent,
            {control+".json": json.dumps(after, sort_keys=True, indent=2)+"\n"}, check)
    return after


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("device", "trial", "parent", "control"):
        parser.add_argument(name)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    print(run(cp.Device(args.device), args.trial, args.parent, args.control, args.check)["changes"])

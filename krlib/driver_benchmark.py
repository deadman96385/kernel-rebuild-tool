"""Apply an isolated external toolchain to an archived C driver revision."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import tempfile

from . import build, compiler_benchmark, corpus_profile as cp, linked, source_revision
from . import source_control, source_trial, stock
from .config import ConfigError
from .workspace import identifier


def sandbox(config, folder):
    scratch = folder.resolve()
    cp.require(scratch.is_relative_to(Path(config["scratch"]).resolve()) and scratch == folder,
               "unexpected driver scratch path")
    args = [config["sandbox"], "--unshare-all", "--new-session", "--die-with-parent",
            "--cap-drop", "ALL", "--clearenv", "--proc", "/proc", "--dev", "/dev",
            "--tmpfs", "/tmp", "--symlink", "usr/lib", "/lib", "--symlink", "usr/bin", "/bin"]
    for path in config["readonly"]:
        args.extend(["--ro-bind", path, path])
    return args + ["--bind", str(folder), str(folder), "--chdir", str(folder),
                   "--setenv", "LC_ALL", "C", "--setenv", "TMPDIR", str(folder),
                   "--setenv", "PATH", "/usr/bin:/bin"]


def clean(tc, previous, include):
    flags = tc["flags"]
    result, seen = [], []
    index = 0
    while index < len(flags):
        if flags[index] == "-mllvm":
            seen.extend(flags[index:index+2])
            index += 2
        else:
            result.append(flags[index])
            index += 1
    cp.require(seen == previous and seen and len(seen) % 2 == 0 and result.count("-isystem") == 1
               and result.index("-isystem")+1 < len(result) and "-no-integrated-as" in result,
               "driver profile drift")
    result[result.index("-isystem")+1] = str(include)
    return result


def adapt(dev, name, spec, files):
    """One further C revision must retain the exact compiler and base source selection."""
    from . import source_adapt
    delta = spec["source_delta"]
    base = identifier(delta["parent"])
    recipe = {k: v for k, v in spec.items() if k != "source_delta"}
    cp.require(base != name and dev.raw["driver_benchmark"][base] == recipe, "changed revision control")
    path = dev.reports/"driver-benchmarks"/base/"proof.json"
    cp.checked_file(path, delta["parent_sha256"])
    prior = json.loads(path.read_bytes())
    cp.validate_trial(dev, prior)
    cp.require(prior["recipe"] == recipe and
               all(sha256(data).hexdigest() == prior["artifacts"][p] for p, data in files.items()),
               "different driver sources")
    patch = dev.root/"trials"/(identifier(delta.get("patch_from", name))+".patch")
    cp.checked_file(patch, delta["patch_sha256"])
    units = {p: data for p, data in files.items() if p.endswith(".c")}
    source_adapt.apply_delta(units, patch.read_bytes())
    if swap := delta.get("donor_tree"):
        donor_files, pins = source_trial.materialize(dev, dict(tree=[swap]))
        cp.require(donor_files and set(donor_files) <= files.keys()
                   and {p for p in donor_files if p.endswith(".h")} == delta["header_users"].keys()
                   and all(rec["revision"] == swap["revision"] for rec in pins.values())
                   and {path: sha256(blob).hexdigest() for path, blob in donor_files.items()} == swap["hashes"]
                   and all(files[p] == units.get(p, files[p]) for p in donor_files),
                   "changed donor files or overlapping patch")
        units.update(donor_files)
    changed = sorted(p for p in units if units[p] != files[p])
    cp.require(changed and changed == delta["units"], "unexpected driver patch scope")
    files.update(units)
    return prior


def run(dev, name, check=False):
    name = identifier(name)
    spec = dev.raw["driver_benchmark"][name]
    revision = identifier(spec["revision"])
    before_path = dev.reports/"source-revisions"/revision/"proof.json"
    cp.checked_file(before_path, spec["sha256"])
    before = json.loads(before_path.read_bytes())
    cp.validate_trial(dev, before)
    cp.require(before["recipe"] == dev.raw["source_revision"][revision]
               and before["stock_sha256"] == build.digest(dev.stock_kernel), "driver trial drift")
    trial = identifier(before["recipe"]["trial"])
    cfg = dev.raw["source_trial"][trial]
    parent_proof = dev.reports/"source-trials"/(trial+".json")
    cp.checked_file(parent_proof, before["recipe"]["parent_sha256"])
    cp.require(json.loads(parent_proof.read_bytes())["recipe"] == cfg, "source selection changed")
    source = Path(before["archive"])
    files = {p: (source/p).read_bytes() for p in before["artifacts"] if p.endswith((".c", ".h"))}
    cp.require(set(before["units"]) == {p for p in files if p.endswith(".c")}, "driver units changed")
    branch = adapt(dev, name, spec, files) if "source_delta" in spec else None
    tc = dict(before["toolchain"])
    parent, control = identifier(spec["parent"]), identifier(spec["control"])
    original = linked.location(dev, parent)/"linked.json"
    cp.checked_file(original, spec["parent_sha256"])
    manifest = json.loads(original.read_bytes())
    cp.require(manifest["compiler_sha256"] == tc["compiler_sha256"], "mismatched parent compiler")
    cp.checked_file(Path(tc["compiler"]), tc["compiler_sha256"])
    cp.checked_file(Path(tc["assembler"]), tc["assembler_sha256"])
    cp.checked_file(dev.out/".config", tc["config_sha256"])
    cp.checked_file(dev.out/"include/generated/autoconf.h", tc["autoconf_sha256"])
    sdk = dev.raw["compiler_benchmark"][identifier(spec["compiler"])]
    launcher = compiler_benchmark.isolated(sdk)
    path = linked.location(dev, control)/"linked.json"
    cp.checked_file(path, spec["control_sha256"])
    candidate = json.loads(path.read_bytes())
    cp.require(candidate["external_compiler"] == sdk and not candidate["flags"]
               and candidate["compiler_sha256"] == build.digest(launcher)
               and candidate["stock_sha256"] == before["stock_sha256"], "external compiler drift")
    package = Path(sdk["root"])/"package"
    include = package/sdk["resource"]
    old = Path(tc["flags"][tc["flags"].index("-isystem")+1])
    headers = {str(include/Path(p).relative_to(old)) if Path(p).is_relative_to(old) else p: digest
               for p, digest in before["headers"].items()}
    cp.require(len(headers) == len(before["headers"]), "overlapping compiler header paths")
    compiler = package/sdk["compiler"]
    weights = before["recipe"].get("branch_weights")
    expected = source_revision.branch_weights({}, files, weights)["unit_flags"] if weights else {}
    cp.require(tc.pop("unit_flags", {}) == expected, "unrecognized driver-specific flags")
    tc.update(compiler=str(compiler), compiler_sha256=build.digest(compiler),
              flags=clean(tc, manifest["flags"], include),
              isolated_driver=dict(sandbox=str(Path(sdk["root"])/"isolation/root/usr/bin/bwrap"),
                                   scratch=str(dev.work/"tmp"), readonly=[
                                       "/usr/bin", "/usr/lib", "/lib64", sdk["assembler_prefix"].rstrip("/"),
                                       str(package), str(dev.base), str(dev.out)]))
    with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as directory:
        root = Path(directory)
        users = dict(before["recipe"].get("header_users", {}))
        if spec.get("source_delta", {}).get("donor_tree"):
            extra = spec["source_delta"]["header_users"]
            cp.require(not users.keys() & extra.keys(), "driver header control changed")
            users.update(extra)
        first, second, artifacts, logs = source_revision.paired(root/"regular", files, tc, headers, users)
        split_tc = dict(tc, flags=tc["flags"]+["-ffunction-sections"])
        split, other, split_files, split_logs = source_revision.paired(root/"split", files, split_tc, headers, users)
        factory = spec.get("source_delta", {}).get("factory")
        if factory:
            from . import driver_factory
            cp.require(spec.get("firmware_bindings") is True, "need firmware slot proof")
            raw = stock.kernel_bytes(dev.stock_kernel)
            observed = cp.builtins.symbol_table(raw)
            after = driver_factory.compare(dev, cfg, files, first, cp.Image(raw, observed), observed[1], root)
        else:
            after = source_trial.compare(dev, cfg, files, first)
        if cfg.get("partial_link"):
            after["partial_link"] = source_trial.partial_link(cfg["partial_link"], first, second, after)
        data = stock.kernel_bytes(dev.stock_kernel)
        table = cp.builtins.symbol_table(data)
        image = cp.Image(data, table)
        if "data_tail" in before["recipe"]:
            from . import data_tail
            tail = before["recipe"]["data_tail"]
            try:
                data_tail.verify(dev, cfg, tail, image, table[1], after,
                                 (first, second, split, other), root)
            except ConfigError as exc:
                if str(exc) != "different writer access":
                    raise
                cp.require(after["functions"][tail["reader"]]["status"] == "unresolved"
                           and "data_tail" not in after, "failed tail check must stay unresolved")
                after["open_data_tail"] = dict(**tail, reason=str(exc))
        if spec.get("firmware_bindings") is True:
            from . import driver_bindings
            after["firmware_bindings"] = driver_bindings.firmware(cfg, image, after, first, split, root)
        if factory:
            after["factory"] = driver_factory.parser(image, after, first, split, cfg, root, factory)
        if switch := spec.get("source_delta", {}).get("switch_driver"):
            from . import driver_switch
            after["switch_driver"] = driver_switch.verify(image, after, first, split, switch)
        if before["recipe"].get("section_calls") or spec.get("section_calls") is True:
            switches = before["recipe"].get("switch_calls", [])
            after["section_calls"] = source_revision.section_calls(image, after, first, split, sorted(first),
                                                                   switches)
        if branch:
            cp.require(branch["toolchain"] == tc and branch["headers"] == headers, "changed compiler or headers")
            if spec["source_delta"].get("verify_writer"):
                from . import data_writer
                cp.require("data_tail" in after, "writer needs a verified byte reader")
                data_writer.verify(dev, cfg, image, after, (first, second, split, other), root)
            after["changed"] = spec["source_delta"]["units"]
            if record := spec["source_delta"].get("callback_order"):
                from . import callback_order
                after["callback_order"] = callback_order.verify(
                    json.loads(parent_proof.read_bytes()), cfg, record, after, data, table, first, split)
            for src, unit in branch["units"].items():
                for label, record in unit["tables"].items():
                    if record["status"] == "agree":
                        cp.require(after["units"][src]["tables"].get(label, {}).get("status") == "agree",
                                   "lost driver table")
        delta = source_control.changes(branch or before, after)
        if branch:
            cp.require(delta["gained"] and not delta["lost"] and
                       all(after["functions"][n]["sources"][0] in after["changed"] for n in delta["gained"]),
                       "unattributed gain or regression in driver revision")
        after.update(recipe=spec, toolchain=tc, headers=headers, artifacts=artifacts, warnings=logs,
                     repeated_builds=2, changes=delta, split=dict(artifacts=split_files, warnings=split_logs),
                     scope="Paired stock comparisons. Parent differences retained. No census credit.")
        key = sha256(json.dumps(after, sort_keys=True).encode()).hexdigest()
        dest = dev.work/"driver-benchmarks"/name/key
        cp.require(dest.resolve().is_relative_to(dev.work.resolve()), "invalid driver archive")
        for kind, items in (("regular", artifacts), ("split", split_files)):
            for rel, digest in items.items():
                output = dest/kind/rel
                if not check and not output.exists():
                    build.put(output, (root/kind/"0"/rel).read_bytes())
                cp.checked_file(output, digest)
        after["archive"] = str(dest/"regular")
        after["split"]["archive"] = str(dest/"split")
    output = {p: files[p].decode() for p in after.get("changed", [])}
    output["proof.json"] = json.dumps(after, sort_keys=True, indent=2)+"\n"
    cp.save(dev.reports/"driver-benchmarks"/name, output, check)
    return after


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("name")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    print(run(cp.Device(args.device), args.name, args.check)["changes"])

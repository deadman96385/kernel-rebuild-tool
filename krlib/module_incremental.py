"""Probe selected legacy C units by relinking a pinned, previously built module."""
import argparse
from collections import defaultdict
import csv
from hashlib import sha256
import json
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile

from . import build, corpus_modules, corpus_profile as cp, elfmod, independent_build, native, source_adapt
from .config import Device, tomllib
from .workspace import identifier


def objects(src, stem):
    lines = (src/".tmp_versions"/(stem+".mod")).read_text().splitlines()
    cp.require(len(lines) >= 2 and lines[0] == str(src/(stem+".ko")), "wrong composite module")
    ordered = list(map(Path, lines[1].split()))
    cp.require(ordered and len(set(ordered)) == len(ordered)
               and all(p.is_absolute() and p.resolve() == p and p.is_relative_to(src)
                       and p.suffix == ".o" and p.with_suffix(".c").is_file() for p in ordered),
               "invalid composite object order")
    return ordered


def command(cmd, original, scratch, obj, copy):
    """Copy only local dependencies and relocate the pinned compiler arguments."""
    lines = cmd.read_text().splitlines()
    for line in lines[4:]:
        path = line.strip().rstrip(" \\")
        if not path or "$" in path or path.endswith(":"):
            continue
        file = original/"linked/rebuild/out/kernel"/path
        if file.is_file() and file.resolve().is_relative_to(original):
            copy(file.resolve())
    args = shlex.split(lines[0].split(" := ", 1)[1].replace(str(original), str(scratch)))
    dest = scratch/obj.relative_to(original)
    cp.require(args[0] == "kr-module-cc" and args[-3] == "-o" and args[-1] == str(dest.with_suffix(".c"))
               and args[-2] in (str(dest), str(dest.with_name(".tmp_"+dest.name))) and "-c" in args
               and args.count("-o") == 1, "unexpected legacy compiler invocation")
    return args


def run(dev, name, check=False):
    name = identifier(name)
    config = dev.root/"trials"/(name+".toml")
    spec = tomllib.loads(config.read_text())
    bundle, trial, group, stem = (identifier(spec[k]) for k in ("bundle", "trial", "group", "stem"))
    root = dev.work/"independent"/bundle/trial
    src = root/"module-trials"/group/"build"
    run = root/"linked/rebuild"
    out = run/"out/kernel"
    tree = run/"tree"
    base = dev.work/"source-bundles"/bundle
    for rel, pin in spec["inputs"].items():
        cp.checked_file(dev.work/native.relative(rel), pin)
    recipe = json.loads((base/"build.json").read_bytes())
    compiler = independent_build.sdk_launcher(dev.work/native.relative(spec["sdk"]), recipe["sdk"])
    artifacts = json.loads((root/"artifacts.json").read_bytes())
    cp.checked_file(out/"Module.symvers", artifacts["Module.symvers"])
    ko = stem+".ko"
    baseline = artifacts[f"modules/{group}/{ko}"]
    cp.checked_file(src/ko, baseline)
    image = native.relative(spec["image"])
    stock = dev.stock/image
    cp.checked_file(stock, spec["stock"])
    with (dev.reports/"modules.tsv").open() as stream:
        records = [r for r in csv.DictReader(stream, delimiter="\t") if r["file"] == image]
    cp.require(len(records) == 1 and records[0]["stem"] == stem and records[0]["sha256"] == spec["stock"],
               "wrong stock module")
    ordered = objects(src, stem)
    files = {native.relative(k): (src/native.relative(k)).read_bytes() for k in spec["sources"]}
    cp.require(all(k.endswith((".c", ".h")) and sha256(v).hexdigest() == spec["sources"][k]
                   for k, v in files.items()), "changed input unit")
    patch = dev.root/"trials"/(name+".patch")
    cp.checked_file(patch, spec["patch"])
    edited = files.copy()
    source_adapt.apply_delta(edited, patch.read_bytes())
    selected = {(src/k).with_suffix(".o") for k in edited if k.endswith(".c")}
    cp.require(selected and selected <= set(ordered) and all(files[k] != edited[k] for k in files),
               "unmatched module revisions")
    with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as tmp:
        scratch = Path(tmp)
        folder = scratch/src.relative_to(root)
        cwd = scratch/out.relative_to(root)
        folder.mkdir(parents=True)
        cwd.mkdir(parents=True)

        def copy(file):
            target = scratch/file.relative_to(root)
            target.parent.mkdir(parents=True, exist_ok=True)
            if not target.exists():
                shutil.copy2(file, target)

        for file in (run/"bin/kr-module-cc", tree/"include/linux/kconfig.h", out/"include/generated/autoconf.h"):
            copy(file)
        meta = src/(stem+".mod.o")
        commands = {}
        for obj in [*sorted(selected), meta]:
            cmd = obj.with_name("."+obj.name+".cmd")
            cp.require(str(cmd.relative_to(dev.work)) in spec["inputs"], "unpinned compiler command")
            commands[obj] = command(cmd, root, scratch, obj, copy)
        env = dict(recipe["environment"], KR_TRIAL_CC=str(compiler), TMPDIR=str(folder),
                   PATH=str(scratch/"linked/rebuild/bin")+":/usr/bin:/bin", LC_ALL="C", TZ="UTC")

        def compile_one(obj):
            args = commands[obj]
            target = Path(args[-2])
            cp.require(target.resolve().is_relative_to(folder), "compiler output outside scratch")
            target.unlink(missing_ok=True)
            result = subprocess.run(args, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            cp.require(result.returncode == 0 and target.is_file(), result.stdout[-1500:].decode(errors="replace"))
            return target

        def link(contents):
            for rel, content in contents.items():
                build.put(folder/rel, content)
            changed = {obj: compile_one(obj) for obj in sorted(selected)}
            if contents is files:
                cp.require(all(build.digest(k) == build.digest(v) for k, v in changed.items()),
                           "scoped compilation changed control object")
            inputs = [changed.get(obj, obj) for obj in ordered]
            combined = folder/(stem+".o")
            ld = identifier(spec["linker"])
            subprocess.run([ld, "-EL", "-r", "-o", combined, *inputs], check=True)
            previous = folder/"previous.symvers"
            previous.write_bytes(b"")
            subprocess.run([out/"scripts/mod/modpost", "-m", "-i", out/"Module.symvers", "-I", previous,
                            "-o", folder/"Module.symvers", "-S", "-w", "-s", combined], cwd=cwd, check=True)
            metadata = compile_one(meta)
            subprocess.run([ld, "-EL", "-r", "-T", tree/"scripts/module-common.lds", "--build-id",
                            "-T", tree/"arch/arm/kernel/module.lds", "-o", folder/ko, combined, metadata], check=True)
            return inputs, dict(module=build.digest(folder/ko), metadata=build.digest(metadata),
                                objects={str(k.relative_to(src)): build.digest(v) for k, v in changed.items()})

        _, before = link(files)
        cp.require(before["module"] == baseline, "control relink differs from archived module")
        _, first = link(edited)
        inputs, second = link(edited)
        cp.require(first == second, "targeted module relink did not reproduce")
        owners = defaultdict(list)
        for original, obj in zip(ordered, inputs):
            for key in elfmod.Module(obj).functions:
                owners[key].append(str(original.relative_to(src).with_suffix(".c")))
        rows = [r for r in cp.module_locations(stock, image) if r["symbol"] in spec["symbols"]]
        cp.require(len(rows) == len(spec["symbols"]) == len({r["symbol"] for r in rows}), "missing selected caller")
        observed = corpus_modules.compare_rows(rows, stock, folder/ko, stem, owners, name, cp.credit)
        result = dict(scope="Incremental source experiment only. Unchanged translation units reuse archived objects. "
                            "No automatic credit or hardware validation.", recipe=spec, repeats=2, linked=len(inputs),
                      baseline=before, candidate=second, comparison=observed)
        cp.save(dev.reports/"incremental"/name,
                {"report.json": json.dumps(result, sort_keys=True, indent=2)+"\n"}, check)
        return observed


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("name")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    report = run(Device(args.device), args.name, args.check)
    print([(r["symbol"], r["status"]) for r in report["functions"]])

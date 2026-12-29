"""Pinned external ARM compiler trials and paired, non-crediting comparisons."""
from collections import Counter, ChainMap
import argparse
import csv
import json
from pathlib import Path
import subprocess
import tempfile

from . import build, corpus_data, corpus_diagnostics, corpus_extents, corpus_locals
from . import corpus_profile as cp, kernel_trial, linked, native, stock
from .workspace import identifier


def isolated(cfg):
    """Pin the launcher, sandbox and entire package including headers and runtime."""
    root = Path(cfg["root"]).resolve()
    manifest = root/"metadata/package.json"
    launcher = root/"isolated-clang"
    cp.checked_file(manifest, cfg["manifest_sha256"])
    cp.checked_file(launcher, cfg["launcher_sha256"])
    cp.checked_file(root/"isolation/root/usr/bin/bwrap", cfg["sandbox_sha256"])
    package = root/"package"
    files = json.loads(manifest.read_bytes())["files"]
    cp.require(cfg["compiler"] == "bin/clang-8" and cfg["compiler"] in files and
               any(n.startswith(cfg["resource"]+"/") for n in files), "missing compiler resources")
    found = set()
    for p in package.rglob("*"):
        cp.require(not p.is_symlink(), "unexpected link in toolchain")
        if p.is_dir():
            continue
        name = p.relative_to(package).as_posix()
        cp.require(name in files, "unexpected toolchain file")
        cp.checked_file(p, files[name])
        found.add(name)
    cp.require(found == files.keys(), "missing toolchain files")
    return launcher

def controls(folder, summary, cfg):
    """Intersect unique stock locations and identically emitted units across all controls."""
    runs = cfg["controls"]
    cp.require(len(runs) == len(set(runs)) >= 2 and cfg["minimum"] > 0, "invalid cohort controls")
    profiles = {}
    pins = {}
    owners = {}
    for run in runs:
        def rows(kind):
            path = folder/(kind+"-"+identifier(run)+".tsv")
            pins[path.name] = summary["reports"][path.name]
            cp.checked_file(path, pins[path.name])
            with path.open() as stream:
                yield from csv.DictReader(stream, delimiter="\t")
        items = list(rows("objects"))
        counts = Counter(u["source"] for u in items)
        units = {u["source"]: u for u in items if counts[u["source"]] == 1}
        signature = {src: tuple(u[k] for k in ("source_sha256", "emitted_sha256", "object"))
                     for src, u in units.items()}
        values = {}
        for row in rows("functions"):
            if row["source"] not in units or row["aliases"] or int(row["size"]) < cfg["minimum"]:
                continue
            key = row["source"], row["symbol"], int(row["offset"]), int(row["size"])
            cp.require(key not in values, "duplicate compiler sample")
            values[key] = row["object_status"]
        if not profiles:
            owners = signature
            common = set(values)
        else:
            owners = {k: v for k, v in owners.items() if signature.get(k) == v}
            common.intersection_update(values)
        profiles[run] = values
    selected = cfg["pilot"] + cfg["holdout"]
    cp.require(cfg["pilot"] and cfg["holdout"] and len(set(selected)) == len(selected)
               and set(selected) <= owners.keys(), "unbound or overlapping pilot and holdout")
    cohort = {}
    for key in sorted(common):
        if key[0] not in owners:
            continue
        statuses = [p[key] for p in profiles.values()]
        matches = statuses.count("agree/agree")
        group = ("stable" if matches == len(runs) else "varying" if matches else
                 statuses[0] if len(set(statuses)) == 1 else "mixed")
        cohort[key] = group, statuses
    return cohort, units, pins


def clean_flags(args, custom, include):
    """Remove only the one complete, registered set of experimental LLVM arguments."""
    flags = list(args)
    starts = [i for i in range(len(flags)) if flags[i:i+len(custom)] == custom]
    cp.require(custom and len(starts) == 1 and flags.count("-isystem") == 1,
               "expected one compiler profile and resource path")
    del flags[starts[0]:starts[0]+len(custom)]
    cp.require("-mllvm" not in flags, "residual upstream compiler options")
    flags[flags.index("-isystem")+1] = str(include)
    return flags


def module_banners(dev, summary, expected):
    from elftools.elf.elffile import ELFFile
    index = dev.reports/"modules.tsv"
    cp.checked_file(index, summary["inputs"]["modules.tsv"])
    result = {}
    with index.open() as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            path = dev.stock/native.relative(row["file"])
            cp.checked_file(path, row["sha256"])
            with path.open("rb") as f:
                section = ELFFile(f).get_section_by_name(".comment")
                raw = section.data() if section else b""
            comments = sorted({s.decode() for s in raw.split(b"\0") if s})
            cp.require(comments == [expected] and row["file"] not in result, "different compiler provenance")
            result[row["file"]] = row["sha256"]
    cp.require(result, "no module provenance")
    return result

def sample(dev, spec, root, out, manifest, unit, launcher, scratch):
    source = root/"tree"/native.relative(unit["source"])
    obj = Path(native.relative(unit["object"]))
    cp.checked_file(source, unit["source_sha256"])
    cp.checked_file(out/obj, unit["object_sha256"])
    cmd = (out/obj).with_name("."+obj.name+".cmd")
    args = corpus_diagnostics.arguments(cmd.read_bytes(), unit["command_sha256"], source, obj)
    args = clean_flags(args, manifest["flags"], Path(spec["root"])/"package"/native.relative(spec["resource"]))
    prefix = spec["assembler_prefix"]
    cp.require(args.count("--prefix=/usr/bin/") == 1 and prefix.startswith("/") and
               prefix.endswith("/") and "-no-integrated-as" in args, "expected ARM GNU assembler")
    args[args.index("--prefix=/usr/bin/")] = "--prefix="+prefix
    output = scratch/"unit.o"
    actual = [*args, "-c", "-o", str(output), str(source)]
    for repeat in range(2):
        process = subprocess.run([launcher, *actual], capture_output=True, cwd=out, timeout=180,
                                 env=dict(TMPDIR=str(scratch), PATH="/usr/bin:/bin", LC_ALL="C"))
        cp.require(process.returncode == 0, f"isolated compilation failed {process.stderr[-500:]!r}")
        cp.require(output.is_file() and not output.is_symlink() and output.stat().st_nlink == 1,
                   "invalid compiler output")
        digest = build.digest(output)
        if repeat:
            cp.require(digest == previous, "non-reproducible benchmark")
        else:
            previous = digest
            output.unlink()
    return output, dict(source=unit["source_sha256"], command=unit["command_sha256"],
                        control=unit["object_sha256"], flags=args, candidate=digest)


def scores(obj, names, images, regions, layout, *, function_literals=False):
    """Compare against stock with the same local-reference rules on both sides."""
    primary, donor = images
    bodies = corpus_diagnostics.bodies(obj)
    targets = set()
    result = {}
    for name in names:
        body = bodies.get(name)
        result[name] = primary.compare(name, body) if body else "missing"
        if result[name] == "unresolved":
            targets.update(ref[0] for (_, kind), ref in body[1].items() if kind in (43, 44) and len(ref) == 1
                           and (ref[0][0].startswith(".") or ref[0][0] in corpus_data.REGIONS))
    if targets:
        entries = kernel_trial.layout(obj)
        bases, private, _ = corpus_locals.resolve(obj, entries, targets, primary, donor,
                                                  [im.bases for im in images], regions, layout,
                                                  function_literals=function_literals)
        for name in names:
            if result[name] != "unresolved":
                continue
            body, used = corpus_locals.rewrite(bodies[name], bases)
            if used:
                result[name] = primary.compare(name, body, ChainMap(private["stock"], primary.addresses))
    return result


def run(dev, primary, name, check=False, *, function_literals=False):
    folder = dev.reports/"corpus"/identifier(primary)
    spec = dev.raw["compiler_benchmark"][identifier(name)]
    summary = json.loads((folder/"summary.json").read_bytes())
    cp.require(summary["device"] == dev.name and summary["run"] == primary, "wrong benchmark inventory")
    cp.checked_file(dev.stock_kernel, summary["stock_sha256"])
    launcher = isolated(spec)
    control = spec["controls"][-1]
    root = linked.location(dev, control)
    cp.checked_file(root/"linked.json", summary["inputs"][control+"/linked.json"])
    _, manifest, out, linked_image = linked.artifacts(dev, control)
    evidence = module_banners(dev, summary, spec["banner"])
    cohort, units, pins = controls(folder, summary, spec)
    images = cp.Image(stock.kernel_bytes(dev.stock_kernel)), cp.Image(linked_image)
    layout = corpus_extents.symbols(out/"vmlinux")
    regions = corpus_data.regions(*images, corpus_data.projections(out/"vmlinux", images[1]))
    window = corpus_extents.bss_window(images, layout)
    if window:
        regions[".bss"] = window
    compiler = json.loads((Path(spec["root"])/"metadata/package.json").read_bytes())
    records, reports, totals = [], {}, {}
    with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as work:
        version = subprocess.check_output([launcher, "--version"], cwd=out, timeout=30,
                                          env=dict(TMPDIR=work, LC_ALL="C", PATH="/usr/bin:/bin")).decode()
        cp.require(spec["banner"] in version.splitlines(), "compiler banner differs from stock")
        for group in ("pilot", "holdout"):
            count = totals[group] = Counter()
            for source in spec[group]:
                selected = [key for key in cohort if key[0] == source]
                names = [k[1] for k in selected]
                cp.require(names and len(names) == len(set(names)), "empty or duplicate sample")
                unit = units[source]
                with tempfile.TemporaryDirectory(dir=work) as path:
                    obj, report = sample(dev, spec, root, out, manifest, unit, launcher, Path(path))
                    reports[source] = report
                    a, b = [scores(p, names, images, regions, layout, function_literals=function_literals)
                            for p in (out/unit["object"], obj)]
                for key in selected:
                    _, symbol, offset, size = key
                    family, statuses = cohort[key]
                    row = images[0].rows[offset]
                    cp.require(row["symbol"] == symbol and row["size"] == size and not row["aliases"],
                               "changed sample identity")
                    before, after = a[symbol] == "agree", b[symbol] == "agree"
                    count["total"] += 1
                    count["control"] += before
                    count["candidate"] += after
                    count["gained"] += after and not before
                    count["lost"] += before and not after
                    if family in ("stable", "varying"):
                        count[family] += 1
                        count[family+"_matched"] += after
                        count[family+"_linked_control"] += statuses[-1] == "agree/agree"
                    records.append(dict(group=group, source=source, symbol=symbol, offset=offset, size=size,
                                        cohort=family, control=a[symbol], candidate=b[symbol],
                                        profiles="|".join(statuses)))
    doc = dict(stock=summary["stock_sha256"], modules=evidence, recipe=spec, version=version,
               compiler_sha256=compiler["files"][spec["compiler"]], reports=pins, builds=reports,
               assembler_sha256=build.digest(Path(spec["assembler_prefix"])/"as"),
               cohorts=Counter(v[0] for v in cohort.values()), totals=totals, repeated_builds=2,
               scope="Stock object diagnostics only. No linked or census credit.")
    dest = dev.reports/"compiler-benchmarks"/name
    if function_literals:
        dest = dest/"function-literals"
        doc["function_literals"] = True
    cp.save(dest, {"samples.tsv": cp.tsv(records, list(records[0])),
                   "proof.json": json.dumps(doc, indent=2, sort_keys=True)+"\n"}, check)
    return doc


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("primary")
    parser.add_argument("name")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--function-literals", action="store_true")
    options = parser.parse_args()
    print(run(cp.Device(options.device), options.primary, options.name, options.check,
              function_literals=options.function_literals)["totals"])

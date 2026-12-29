"""Run every supplemental proof on every open function of one standalone build, modules included."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
import csv
from hashlib import sha256
import json
import multiprocessing
from pathlib import Path
import re
from types import SimpleNamespace

from . import (build, bundle_audit, corpus_branches, corpus_data, corpus_delta, corpus_extents, corpus_modules,
               corpus_profile as cp, elfmod, image_align, link_relocs, local_branches, native, scout_callback_users, scout_mov_halves,
               scout_named_constants, scout_owners, scout_scalars, scout_sections, scout_syscalls, stock,
               trace_descriptors)
from .config import ConfigError, Device
from .workspace import identifier

STATE = SimpleNamespace()                                   # shared with forked workers, never pickled
# These change how private data is identified, not how the module is built.
MODULE_RULES = "private_jumps private_lock_keys private_constants paired_numbering".split()
METHODS = "owner-blocks named-constants mov-halves section-units callback-users scalar-runs".split()


def load(folder, name, pins):
    path = folder/name
    cp.checked_file(path, pins[name])
    if path.suffix == ".json":
        return json.loads(path.read_bytes())
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream, delimiter="\t"))


def location(match):
    return match["stock"] if "offset" in match.get("stock", {}) else match


def merge(rows, groups):
    """Each address counts once, only when the ordinary comparison left it open or ambiguous."""
    index, found = {int(r["offset"]): r for r in rows}, {}
    for method, matches in groups.items():
        for match in matches:
            span = location(match)
            row = index[span["offset"]]
            cp.require(row["status"] in ("open", "ambiguous") and int(row["size"]) == span["size"] > 0
                       and match["symbol"] == row["symbol"], "wrong supplemental location")
            found.setdefault(span["offset"], dict(symbol=row["symbol"], offset=span["offset"], size=span["size"],
                                                  source=match["source"], method=method))
    return [found[k] for k in sorted(found)]


def inspect(method, unit, rows, s):
    """One proof method on one object. Every method checks the stock and the built image."""
    source, args = unit["source"], (s.tree, s.out, s.images, s.regions, s.layout, True)
    if method == "owner-blocks":
        found = scout_owners.inspect(s.out/native.relative(unit["object"]), [r["symbol"] for r in rows],
                                     s.images, s.regions, s.layout)
        return {name: proof["checks"]["stock"]["span"] for name, proof in found.items()}
    if method == "scalar-runs":
        groups = scout_scalars.inspect(s.out/native.relative(unit["object"]), source, rows, s.images, s.regions,
                                       s.layout, function_literals=True)
        return {c["symbol"]: c["stock"] for g in groups for c in g["callers"]}
    if method == "callback-users":
        found = scout_callback_users.inspect(unit, rows, s.records, s.direct, *args)
        return {name: proof["stock"] for name, _, proof in found if proof}
    if method == "named-constants":
        found = scout_named_constants.inspect(unit, rows, *args)
    elif method == "mov-halves":
        # Same exclusion as the reviewed selections.
        if scout_mov_halves.sensitive(source):
            return {}
        found = scout_mov_halves.inspect(unit, [r for r in rows if not scout_mov_halves.sensitive(r["symbol"])], *args)
    else:
        found = scout_sections.inspect(unit, rows, *args, {})
    return {name: proof["stock"] for name, proof in found if proof}


def branches(kind, unit, rows, s):
    """Split one object into function sections and prove each moved branch."""
    if kind == "branch-sections":
        result = corpus_branches.attempt(s.dev, s.root, s.manifest, s.images, unit, rows)
        passed = result[2] if result else {}
    else:
        names = sorted(r["symbol"] for r in rows if local_branches.possible(s.images, r["symbol"], int(r["size"])))
        result = local_branches.attempt(s.dev, s.root, s.manifest, s.images, unit, names, s.regions, s.layout) if names else None
        passed = result[1] if result else {}
    index = {r["symbol"]: dict(offset=int(r["offset"]), size=int(r["size"])) for r in rows}
    return {name: index[name] for name in passed}


def worker(source):
    """All methods for one source file. A method that rejects the file reports why and gives no credit."""
    s, results, problems = STATE, [], []
    unit = s.units[source]
    jobs = [(m, inspect, s.unresolved.get(source)) for m in METHODS]
    jobs += [(m, branches, s.moved.get(source)) for m in ("branch-sections", "local-branches")]
    for method, check, rows in jobs:
        if not rows:
            continue
        try:
            for name, span in check(method, unit, rows, s).items():
                results.append((method, dict(symbol=name, source=source, stock=dict(offset=span["offset"],
                                                                                  size=span["size"]))))
        except ConfigError as exc:
            problems.append((method, source, str(exc)[:200]))
    return results, problems


def compiler(dev, sdk):
    """The configured launcher with the digest recorded in the bundle."""
    for spec in dev.raw.get("compiler_benchmark", {}).values():
        path = Path(spec["root"])/"isolated-clang"
        if spec.get("launcher_sha256") == sdk["launcher_sha256"] and path.is_file():
            cp.checked_file(path, sdk["launcher_sha256"])
            return str(path)
    raise ConfigError("the compiler used for this bundle is not configured")


def module_owners(folder, stem):
    """Source file of every emitted function, from the module's own Kbuild list."""
    text = (folder/"Kbuild").read_text()
    match = re.search(rf"^{re.escape(stem)}-y := (.*)$", text, re.M)
    cp.require(match, f"no object list for {stem}")
    owners = defaultdict(list)
    for obj in match[1].split():
        path = folder/native.relative(obj)
        for section, symbol in elfmod.Module(path).functions:
            owners[section, symbol].append(obj[:-2]+".c")
    return owners


def modules(dev, cfg, root, paths):
    """Compare every packaged module of this build with stock, by the census rules."""
    rows, inputs = defaultdict(list), {}
    for row in cp.module_rows(dev, inputs):
        rows[row["image"]].append(row)
    cp.require(rows.keys() == cfg["module_files"].keys(), "bundle and stock have different modules")
    for image, target in sorted(cfg["module_files"].items()):
        label, name = target.split("/", 1)
        stem = name.removesuffix(".ko")
        corpus_modules.compare_rows(rows[image], dev.stock/image, paths["modules/"+target], stem,
                                    module_owners(root/"module-trials"/label/"build", stem), label, cp.credit,
                                    **dict.fromkeys(MODULE_RULES, True))
    return [row for group in rows.values() for row in group]


def whole_image(blob, data, images, rows, relocated=None):
    """Compare every open location by aligned symbols. Boot tables are data, so they are counted apart."""
    bounds = []
    for im in images:
        sites = [im.addresses.get(n, ()) for n in ("__start_rodata", "__end_rodata")]
        cp.require(all(len(s) == 1 for s in sites), "missing read-only data bounds")
        bounds.append(tuple(next(iter(s)) for s in sites))
    index = {int(r["offset"]): r for r in rows if r["status"] in ("open", "ambiguous") and int(r["size"])}
    results, _ = image_align.compare(blob, data, bounds, {o: r["section"] == "likely-init-data" for o, r in index.items()},
                                     relocated)
    functions, tables, verdicts = [], [], Counter()
    for offset, (verdict, checked) in results.items():
        row = index[offset]
        table = row["section"] == "likely-init-data"
        verdicts[("table " if table else "")+verdict] += 1
        if verdict == "agree":
            (tables if table else functions).append(dict(symbol=row["symbol"], source=row["source"], offset=offset,
                                                         size=int(row["size"]), checked=checked))
    return functions, tables, verdicts


def kernel(dev, cfg, root, paths, report, dest, workers):
    """Supplemental matches in the kernel image, per method, with outcomes and rejected files."""
    tree, out = root/"linked/rebuild/tree", root/"linked/rebuild/out/kernel"
    rows = load(dest, "functions.tsv", report["reports"])
    units = load(dest, "objects.tsv", report["reports"])
    blob, data = stock.kernel_bytes(dev.stock_kernel), paths[bundle_audit.PAYLOAD].read_bytes()
    direct = {tuple(r[k] for k in corpus_delta.IDENTITY[:4]): r for r in rows}
    images = cp.Image(blob), cp.Image(data)
    try:
        relocated = link_relocs.collect(tree, out, data)
        linked = dict(link_records=len(relocated))
    except ConfigError as exc:                              # stricter, never looser
        relocated, linked = None, dict(link_records=0, link_problem=str(exc)[:200])
    aligned, tables, verdicts = whole_image(blob, data, images, rows, relocated)
    settled = {m["offset"] for m in aligned+tables}
    everything, rows = rows, [r for r in rows if int(r["offset"]) not in settled]
    groups = defaultdict(list, {"aligned-image": aligned})
    outcomes = {"aligned-image": {**verdicts, **linked}}
    results, verdicts, _, _ = scout_syscalls.compare(blob, tree, out, data, scout_syscalls.pending(direct, rows), units, True)
    groups["syscall-pairs"] = list(results.values())
    outcomes["syscall-pairs"] = Counter(verdicts.values())
    objects = defaultdict(list)
    for unit in units:
        objects[unit["source"]].append(unit)
    for method, mixed in (("trace-descriptors", False), ("trace-locals", True)):
        done = {m["offset"] for m in groups["trace-descriptors"]}
        grouped = trace_descriptors.candidates(direct, [r for r in rows if int(r["offset"]) not in done], ())
        counts, matches, _ = trace_descriptors.compare_build(blob, data, tree, out, grouped, objects, mixed, True)
        groups[method], outcomes[method] = matches, counts

    layout = corpus_extents.symbols(out/"vmlinux")
    regions = corpus_data.regions(*images, corpus_data.projections(out/"vmlinux", images[1]))
    if window := corpus_extents.bss_window(images, layout):
        regions[".bss"] = window
    records = defaultdict(list)
    for record in load(dest, "repeated.json", report["reports"]):
        records[record["source"], record["symbol"]].append(record)
    done = {location(m)["offset"] for matches in groups.values() for m in matches}
    unresolved, moved = defaultdict(list), defaultdict(list)
    for row in rows:
        if row["status"] == "open" and not row["aliases"] and len(objects[row["source"]]) == 1 and int(row["offset"]) not in done:
            if row["object_status"] == "unresolved/unresolved":
                unresolved[row["source"]].append(row)
            elif row["object_status"] == "code-diff/agree":
                moved[row["source"]].append(row)
    scratch = root/"tmp"                                     # the compiler sandbox accepts only this place
    made = not scratch.exists()
    scratch.mkdir(exist_ok=True)
    STATE.__dict__.update(
        tree=tree, out=out, images=images, layout=layout, regions=regions, records=records, unresolved=unresolved,
        moved=moved, units={src: us[0] for src, us in objects.items() if len(us) == 1}, root=root/"linked/rebuild",
        direct={int(r["offset"]): r for r in rows}, manifest=dict(compiler=compiler(dev, cfg["sdk"])),
        dev=SimpleNamespace(work=root))
    problems = []
    try:
        todo = sorted(unresolved.keys() | moved.keys())
        with ProcessPoolExecutor(workers, mp_context=multiprocessing.get_context("fork")) as pool:
            for found, rejected in pool.map(worker, todo, chunksize=4):
                problems += rejected
                for method, match in found:
                    groups[method].append(match)
    finally:
        STATE.__dict__.clear()
        if made:
            scratch.rmdir()
    return everything, groups, outcomes, problems, tables


def run(dev, name, trial, checkpoint, check=False, *, workers=4):
    """Needs a finished bundle_profile. Results stay beside it, never in the census."""
    name, trial, checkpoint = map(identifier, (name, trial, checkpoint))
    cp.require(dev.arch == "arm", "expected an ARM kernel")
    base, root = dev.work/"source-bundles"/name, dev.work/"independent"/name/trial
    dest = dev.reports/"source-bundles"/name/trial/checkpoint
    report = json.loads((dest/"summary.json").read_bytes())
    cfg = json.loads((base/"build.json").read_bytes())
    paths, pins = bundle_audit.paths(root, cfg)
    cp.require(report["bundle"] == name and report["trial"] == trial and report["artifacts"] == pins,
               "the profile belongs to another build. Run bundle_profile again")
    cp.checked_file(dev.stock_kernel, cfg["stock_sha256"])
    rows, groups, outcomes, problems, tables = kernel(dev, cfg, root, paths, report, dest, workers)
    added = merge(rows, groups)
    packaged = modules(dev, cfg, root, paths)
    done = [r for r in packaged if r["status"] in cp.LEVELS]
    verified = report["builtin"]["verified"]
    data_rows = sum(r["section"] == "likely-init-data" for r in rows)
    known = {r["offset"] for r in added}
    remaining = [r for r in rows if r["status"] not in cp.LEVELS and int(r["offset"]) not in known
                 and r["section"] != "likely-init-data"]+[r for r in packaged if r["status"] not in cp.LEVELS]
    result = dict(bundle=name, trial=trial, checkpoint=checkpoint, profile_sha256=build.digest(dest/"summary.json"),
                  scope="One standalone build. A second build of the same tree must agree before release claims.",
                  added=len(added), direct=verified, verified=verified+len(added), total=report["builtin"]["total"],
                  modules=dict(verified=len(done), total=len(packaged)),
                  overall=dict(verified=verified+len(added)+len(done), total=report["builtin"]["total"]+len(packaged)),
                  boot_tables=dict(verified=len(tables), total=data_rows),
                  functions=dict(verified=verified+len(added)+len(done),
                                 total=report["builtin"]["total"]+len(packaged)-data_rows),
                  methods=Counter(r["method"] for r in added), outcomes=outcomes,
                  problems=[dict(method=m, source=s, reason=r) for m, s, r in sorted(problems)])
    files = {"supplement.tsv": cp.tsv(added, "symbol offset size source method".split()),
             "module-functions.tsv": cp.tsv(packaged, cp.FIELDS), "open.tsv": cp.tsv(remaining, cp.FIELDS),
             "tables.tsv": cp.tsv(tables, "symbol offset size checked source".split())}
    result["tables"] = {k: sha256(v.encode()).hexdigest() for k, v in files.items()}
    cp.save(dest, {**files, "supplement.json": json.dumps(result, sort_keys=True, indent=2)+"\n"}, check)
    return result


def agree(dev, name, first, second, checkpoint):
    """Compare the finished supplements of two clean builds. Only shared proofs count."""
    folders = [dev.reports/"source-bundles"/identifier(name)/identifier(t)/identifier(checkpoint) for t in (first, second)]
    cp.require(first != second, "choose two builds")
    docs = [json.loads((f/"supplement.json").read_bytes()) for f in folders]
    tables = [{tuple(r[k] for k in ("symbol", "offset", "size", "source")) for r in load(f, "supplement.tsv", d["tables"])}
              for f, d in zip(folders, docs)]
    mods = [{tuple(r[k] for k in ("image", "section", "offset", "symbol")) for r in load(f, "module-functions.tsv", d["tables"])
             if r["status"] in cp.LEVELS} for f, d in zip(folders, docs)]
    base = []
    for folder in folders:
        report = json.loads((folder/"summary.json").read_bytes())
        base.append({(r["offset"], r["symbol"]) for r in load(folder, "functions.tsv", report["reports"])
                     if r["status"] in cp.LEVELS})
    shared = [len(a & b) for a, b in (base, tables, mods)]
    return dict(kernel=shared[0]+shared[1], modules=shared[2], verified=sum(shared), total=docs[0]["overall"]["total"],
                disagree=sum(len(a ^ b) for a, b in (base, tables, mods)))


def port(dev, name, trial, checkpoint):
    """What the census proves elsewhere and this tree lacks, by origin, and what only this tree proves."""
    name, trial, checkpoint = map(identifier, (name, trial, checkpoint))
    folder = dev.reports/"source-bundles"/name/trial/checkpoint
    report, extra = (json.loads((folder/f).read_bytes()) for f in ("summary.json", "supplement.json"))
    primary = json.loads((dev.work/"source-bundles"/name/"build.json").read_bytes())["selection"]["primary"]
    _, _, census = corpus_delta.read(dev.reports/"corpus"/identifier(primary))
    direct = load(folder, "functions.tsv", report["reports"])+load(folder, "module-functions.tsv", extra["tables"])
    here = {tuple(r[k] for k in corpus_delta.IDENTITY[:4]): "direct" for r in direct if r["status"] in cp.LEVELS}
    here.update({("builtin", "kernel", "kallsyms", r["offset"]): r["method"]
                 for r in load(folder, "supplement.tsv", extra["tables"])})
    rows = []
    for key, row in census.items():
        known = row["status"] in cp.LEVELS
        if known != (key in here):
            rows.append(dict(change="missing" if known else "new", image=row["image"], symbol=row["symbol"],
                             offset=row["offset"], size=row["size"], source=row["source"],
                             origin=row["evidence"].split("|")[0] if known else here[key]))
    rows.sort(key=lambda r: (r["change"], r["origin"], r["source"], int(r["offset"])))
    build.put(folder/"port.tsv", cp.tsv(rows, "change origin source symbol image offset size".split()))
    return folder/"port.tsv", Counter((r["change"], r["origin"]) for r in rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("device", "bundle", "trial", "checkpoint"):
        parser.add_argument(key)
    parser.add_argument("--with", dest="second", help="second finished build. Count only what both prove")
    parser.add_argument("--port", action="store_true", help="list what the census proves outside this tree, by origin")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    dev = Device(args.device)
    if args.port:
        path, origins = port(dev, args.bundle, args.trial, args.checkpoint)
        for (change, origin), count in origins.most_common():
            print(f"{count:5} {change:8} {origin}")
        print(path)
    elif args.second:
        result = agree(dev, args.bundle, args.trial, args.second, args.checkpoint)
        print(f"{result['verified']:,} of {result['total']:,} proven in both builds, {result['disagree']} differ")
    else:
        result = run(dev, args.bundle, args.trial, args.checkpoint, args.check, workers=args.workers)
        done, data = result["functions"], result["boot_tables"]
        print(f"{done['verified']:,} of {done['total']:,} functions and {data['verified']:,} of {data['total']:,} "
              f"boot table entries in one build. {done['total']-done['verified']:,} functions are open, see open.tsv")
        print(f"{result['added']:,} from", dict(result["methods"]))
        print(f"{len(result['problems'])} files were rejected by a method, see supplement.json")

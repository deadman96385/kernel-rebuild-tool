"""Test the effect of one C diagnostic filename using the primary compiler and headers."""
from collections import ChainMap
import csv
from hashlib import sha256
import json
from pathlib import Path
import shlex
import subprocess
import tempfile

from . import build, corpus_data, corpus_extents, corpus_locals, kernel_trial, linked, native, source_trial, stock
from .corpus_profile import Image, check_control, checked_file, require, save
from .elfmod import Module
from .workspace import identifier


def arguments(raw, pin, source, obj):
    """Use only an explicitly reviewed, pinned invocation. Never execute a shell recipe."""
    require(sha256(raw).hexdigest() == pin, f"unreviewed Kbuild command for {source}")
    first = raw.decode().splitlines()[0]
    key, _, text = first.partition(" := ")
    cmd = shlex.split(text)
    require(key == "cmd_"+str(obj) and len(cmd) > 6 and cmd[0] == "kr-trial-cc"
            and cmd[1] == "-Wp,-MD,"+str(obj.with_name("."+obj.name+".d"))
            and cmd[-4:] == ["-c", "-o", str(obj.with_name(".tmp_"+obj.name)), str(source)],
            f"unsupported Kbuild invocation for {source}")
    return ["-iquote", str(source.parent), *cmd[2:-4]]


def bodies(obj):
    table = Module(obj, named_arm_calls=True).bodies()
    result = {name: body for (_, name), body in table.items()}
    require(result and len(result) == len(table), f"missing or duplicate function in {obj}")
    return result


def compare_sample(path, sample, gains, images, context):
    targets = {refs[0] for row in gains if sample.get(row["symbol"])
               for (_, kind), refs in sample[row["symbol"]][1].items()
               if kind in (43, 44) and len(refs) == 1 and refs[0][0].startswith(".")}
    entries = kernel_trial.layout(path)
    bases, private, _ = corpus_locals.resolve(path, entries, targets, *images, [im.bases for im in images], *context)
    verdicts = {}
    for row in gains:
        name = row["symbol"]
        require(sample.get(name), f"missing probe function {name}")
        body, used = corpus_locals.rewrite(sample[name], bases)
        verdicts[name] = dict(stock=images[0].compare(name, body, ChainMap(private["stock"], images[0].addresses)),
                              linked=images[1].compare(name, body, ChainMap(private["linked"], images[1].addresses)),
                              locals=sorted(entries[t][0] for t in used))
    return verdicts


def changed_filename(old, new, names):
    """A single literal substitution must explain every changed relocation."""
    if not old or not new or old[0] != new[0] or old[1].keys() != new[1].keys():
        return
    found = set()
    for site, refs in old[1].items():
        other = new[1][site]
        if refs == other:
            continue
        if (site[1] not in (43, 44) or len(refs) != 1 or len(other) != 1
                or refs[0][0] != "string" or other[0][0] != "string"):
            return
        name = names.get((refs[0][1], other[0][1]))
        if not name:
            return
        found.add(name)
    if len(found) == 1:
        return found.pop()


def overlay(work, tree, header, item):
    """Map one header in this compiler invocation only, without editing either checkout."""
    header = native.relative(header)
    path = tree/header
    require(header.endswith(".h") and path.resolve() == path and path.is_file(), "invalid diagnostic header")
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == item["original_sha256"], "header changed before mapping")
    copy = work/"header.h"
    copy.write_bytes(linked.diagnostic_marker(header, item["filename"], "preserve-genksyms")+raw)
    vfs = work/"overlay.json"
    vfs.write_text(json.dumps({"version": 0, "use-external-names": False,
                               "roots": [{"type": "file", "name": str(path), "external-contents": str(copy)}]}))
    return ["-ivfsoverlay", str(vfs)]


def probe(dev, source, pin, units, gains, roots, manifests, images, contexts):
    original, alternate = roots
    path = original/"tree"/source
    obj = Path(source).with_suffix(".o")
    out = original/"out/kernel"
    base, control = manifests
    item = control["diagnostic_paths"][source]
    require(source not in base.get("diagnostic_paths", {}) and source.endswith(".c"),
            "probe requires an initially unmapped C file")
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == item["original_sha256"], "source changed before mapping")
    for root, unit in zip(roots, units):
        require(unit["object"] == str(obj), "unexpected Kbuild object")
        checked_file(root/"tree"/source, unit["source_sha256"])
        checked_file(root/"out/kernel"/obj, unit["object_sha256"])
    command = (out/obj).with_name("."+obj.name+".cmd")
    require(units[0]["command_sha256"] == pin, "command pin differs from primary corpus")
    args = arguments(command.read_bytes(), pin, path, obj)
    old, new = [bodies(root/"out/kernel"/obj) for root in roots]
    env = dev.environment()
    env.update(KR_TRIAL_CC=base["compiler"], PATH="/usr/bin:/bin", LC_ALL="C")
    checked_file(Path(env["KR_TRIAL_CC"]), base["compiler_sha256"])
    mappings = control["diagnostic_paths"]
    names = {(str(original/"tree"/rel).encode(), info["filename"].encode()): rel
             for rel, info in mappings.items() if rel == source or rel.endswith(".h")}
    selected = {r["symbol"]: changed_filename(old.get(r["symbol"]), new.get(r["symbol"]), names)
                for r in gains}
    samples, verdicts, inline = {}, {}, {}
    with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as work:
        env["TMPDIR"] = work
        src, output = Path(work)/path.name, Path(work)/obj.name
        for candidate in [None, source, *sorted(set(selected.values())-{None, source})]:
            index = 0 if candidate is None else 1
            filename = item["filename"] if candidate == source else str(path)
            src.write_bytes(linked.diagnostic_marker(source, filename, "preserve-genksyms")+raw)
            opts = [] if candidate in (None, source) else overlay(
                Path(work), original/"tree", candidate, mappings[candidate])
            cmd = [original/"bin/kr-trial-cc", *args, *opts, "-Rpass=inline", "-c", "-o", output, src]
            proc = subprocess.run(cmd, cwd=out, env=env, capture_output=True)
            require(not proc.returncode, proc.stderr.decode(errors="replace")[-1000:])
            sample = samples[candidate] = bodies(output)
            verdicts[candidate] = compare_sample(output, sample, gains, (images[0], images[index+1]), contexts[index])
            if candidate:
                trace = proc.stderr.decode(errors="replace").replace(work, ".")
                sites = source_trial.inline_sites({source: trace}, {})
                for site in sites:
                    caller = site["caller"]
                    if selected.get(caller) == candidate:
                        inline.setdefault(caller, []).append({k: site[k] for k in ("callee", "file", "line", "column")})
    before = samples[None]
    require(before == old, f"control fails to reproduce {source}")
    results = {}
    for row in gains:
        name = row["symbol"]
        pos = int(row["offset"])
        visible = images[0].rows[pos]
        require(row["status"] == "linked-verified" and visible["symbol"] == name
                and visible["size"] == int(row["size"]) and visible["status"] == "open",
                f"unexpected stock identity for {name}")
        candidate = selected[name] or source
        changed = samples[candidate]
        require(all(m.get(name) for m in (before, changed, new)), f"missing probe body for {name}")
        a, b = verdicts[None][name], verdicts[candidate][name]
        same = changed[name] == new[name]
        results[name] = dict(offset=pos, original=a, mapped=b, reproduces_alternate=same,
                             mapped_input=candidate, inline_sites=inline.get(name, []),
                             explained=selected[name] is not None and a["stock"] == "target-diff" and a["linked"] == "agree"
                             and b["stock"] == b["linked"] == "agree" and same and before[name] != changed[name])
    return dict(command_sha256=pin, filename=item["filename"], original_sha256=item["original_sha256"],
                emitted=len(before), reproduces_alternate_unit=samples[source] == new,
                headers={h: mappings[h] for h in samples if h and h != source},
                explained=sum(r["explained"] for r in results.values()), gains=results)


def run(dev, primary, alternate, check=False):
    primary, alternate = identifier(primary), identifier(alternate)
    pins = dev.raw.get("corpus", {}).get("filename_probes", {}).get(primary, {})
    require(pins and alternate in dev.raw["corpus"]["linked_controls"][primary],
            "configure filename_probes and a linked control for the primary run")
    folder = dev.reports/"corpus"/primary
    summary = json.loads((folder/"summary.json").read_bytes())
    require(summary["run"] == primary and summary["stock_sha256"] == build.digest(dev.stock_kernel),
            "filename probe stock inventory differs")
    roots = [linked.location(dev, n) for n in (primary, alternate)]
    manifests, images = [], [Image(stock.kernel_bytes(dev.stock_kernel))]
    for run_name in (primary, alternate):
        _, record, _, data = linked.artifacts(dev, run_name)
        manifests.append(record)
        images.append(Image(data))
    check_control(*(root/"out/kernel" for root in roots), *manifests)
    contexts = []
    for root, donor in zip(roots, images[1:]):
        elf = root/"out/kernel/vmlinux"
        regions = corpus_data.regions(images[0], donor, corpus_data.projections(elf, donor))
        layout = corpus_extents.symbols(elf)
        window = corpus_extents.bss_window((images[0], donor), layout)
        if window:
            regions[".bss"] = window
        contexts.append((regions, layout))
    for root, key in zip(roots, ("linked.json", alternate+"/linked.json")):
        checked_file(root/"linked.json", summary["inputs"][key])

    def table(name):
        checked_file(folder/name, summary["reports"][name])
        with (folder/name).open(encoding="utf-8", newline="") as f:
            return list(csv.DictReader(f, delimiter="\t"))

    units = [{r["source"]: r for r in table(filename)}
             for filename in ("objects.tsv", f"objects-{alternate}.tsv")]
    gains = [r for r in table("functions.tsv") if r["scope"] == "builtin" and r["linked_gain"] == alternate]
    records = {}
    for name, pin in pins.items():
        source = native.relative(name)
        rows = [r for r in gains if r["source"] == source]
        require(rows, f"no new agreements for {source}")
        records[source] = probe(dev, source, pin, [u[source] for u in units], rows, roots, manifests, images, contexts)
    result = dict(primary=primary, alternate=alternate, stock_sha256=summary["stock_sha256"],
                  summary_sha256=build.digest(folder/"summary.json"), sources=records,
                  explained=sum(r["explained"] for r in records.values()),
                  scope="Diagnostic attribution of existing gains only. No new verification credit.")
    filename = f"filename-probes-{alternate}.json"
    save(folder, {filename: json.dumps(result, indent=2, sort_keys=True)+"\n"}, check)
    return result

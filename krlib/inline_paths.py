"""Check whether a mapped diagnostic filename alone restores a donor inline body."""
import csv
from hashlib import sha256
import json
from pathlib import Path
import tempfile

from . import build, corpus_diagnostics, corpus_inline, driver, inline_variants, linked, source_trial, stock
from .corpus_profile import Image, check_control, checked_file, require, save
from .workspace import identifier


def eligible(row, paths):
    """Propose only observed __FILE__ differences in previously elided functions."""
    src = row["source"]
    path = paths.get(src)
    if (not path or row.get("original_emitted", True) or not row.get("inline_sites")
            or row.get("status") != "target-diff" or row["comparison"].get("target") != repr(src.encode())):
        return
    filename = path["filename"]
    require(path["original_sha256"] == row["source_sha256"] and filename.endswith("/"+src),
            "source differs from diagnostic control")
    return filename


def run(dev, primary, trial, check=False):
    primary, trial = identifier(primary), identifier(trial)
    folder = dev.reports/"corpus"/primary
    meta = json.loads((folder/"summary.json").read_bytes())
    require(trial in dev.raw["corpus"]["linked_controls"][primary], "expected a paired linked control")
    for name in ("objects.tsv", "inline.json"):
        checked_file(folder/name, meta["reports"][name])
    tree = linked.location(dev, primary)/"tree"
    _, a, out, _ = linked.artifacts(dev, primary)
    _, b, alternate, _ = linked.artifacts(dev, trial)
    check_control(out, alternate, a, b)
    for key, prefix in ((primary, ""), (trial, trial+"/")):
        checked_file(linked.location(dev, key)/"linked.json", meta["inputs"][prefix+"linked.json"])
    image = Image(stock.kernel_bytes(dev.stock_kernel))
    with (folder/"objects.tsv").open() as f:
        units = list(csv.DictReader(f, delimiter="\t"))
    search = json.loads((folder/"inline.json").read_bytes())
    results = evaluate(dev, image, tree, out, search, units, b["diagnostic_paths"], check)
    report = dict(primary=primary, trial=trial, inputs={k: meta["reports"][k] for k in ("inline.json", "objects.tsv")},
                  scope="Independent verification. Only a new full inventory can credit these results.", results=results)
    save(folder, {"inline-paths-"+trial+".json": json.dumps(report, sort_keys=True, indent=2)+"\n"}, check)
    return results


def evaluate(dev, image, tree, out, search, units, paths, check):
    """Use either a validated previous inventory or freshly computed control inputs."""
    tc = source_trial.toolchain(dev, dev.raw["corpus"]["inline"])
    require(tc == search["toolchain"], "inline compiler changed")
    results = {}
    for name, prior in sorted(search["results"].items()):
        filename = eligible(prior, paths)
        if not filename:
            continue
        src = prior["source"]
        matches = [u for u in units if u["source"] == src]
        require(len(matches) == 1, "ambiguous inline owner")
        unit, = matches
        checked_file(tree/src, unit["source_sha256"])
        data = (tree/src).read_bytes()
        offset = corpus_inline.declaration(data, name)
        require(offset is not None and unit["source_sha256"] == prior["source_sha256"],
                "changed inline declaration")
        image.validate(name, prior["stock"])
        with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as tmp:
            observed = corpus_inline.probe(dev, tc, image, tree, out, (name, (unit, offset)), check=True)
            require(observed == prior, "previous inline comparison did not reproduce")
            base = Path(tmp)
            opts = dict(tc, flags=tc["flags"]+prior["includes"])
            control = data[:offset]+inline_variants.USED+data[offset:]
            candidate = linked.diagnostic_marker(src, filename, "preserve-genksyms")+control
            def compile_one(label, text):
                artifacts, deps, warnings = source_trial.compile_sources(base/label, {src: text}, opts)
                return artifacts[src], deps, warnings
            original, headers, _ = compile_one("control", control)
            checked_file(original, prior["object_sha256"])
            first, deps, warnings = compile_one("a", candidate)
            second, other, logs = compile_one("b", candidate)
            require(headers == deps == other and logs == warnings and first.read_bytes() == second.read_bytes(),
                    "unstable diagnostic adaptation")
            before, after = (corpus_diagnostics.bodies(p).get(name) for p in (original, first))
            token = corpus_diagnostics.changed_filename(before, after, {(src.encode(), filename.encode()): src})
            if token != src:
                results[name] = dict(status="other-changes")
                continue
            verdict = driver.compare_body(image.data, image.origin, image.spans[name], after, image.addresses)
            results[name] = dict(source=src, filename=filename, comparison=verdict, status=verdict["status"])
            if verdict["status"] != "agree":
                continue
            dest = dev.work/"inline-recovery"/name/sha256(candidate+first.read_bytes()).hexdigest()
            hashes = {}
            for rel, raw in ((src, candidate), (str(Path(src).with_suffix(".o")), first.read_bytes())):
                if not check and not (dest/rel).exists():
                    build.put(dest/rel, raw)
                hashes[rel] = sha256(raw).hexdigest()
                checked_file(dest/rel, hashes[rel])
            results[name].update(archive=str(dest), artifacts=hashes, repeated_builds=2, stock=prior["stock"])
    return results

"""Probe a consistent callee-save preference across whole pinned translation units."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import csv
import json
from pathlib import Path
import subprocess
import tempfile

from . import build, corpus_diagnostics, driver, kernel_trial, linked, native, stock
from .corpus_profile import Image, checked_file, require, save
from .elfmod import Module
from .workspace import identifier


def substitute(args, old, new):
    """Change one existing preference, leaving all other compiler options intact."""
    prefix = "-arm-csr-order="
    sites = [i for i, arg in enumerate(args) if arg.startswith(prefix)]
    if len(sites) != 1 or sites[0] == 0 or args[sites[0]-1] != "-mllvm":
        return
    pos, = sites
    order = args[pos][len(prefix):].split(",")
    if old == new or old not in order or new in order or not all(x.isdigit() for x in [*order, new]):
        return
    changed = [int(new if x == old else x) for x in order]
    flags = kernel_trial.register_flags(dict(arm_csr_order=changed))
    return args[:pos-1]+flags+args[pos+1:]


def compare_unit(root, manifest, image, control, unit, names, tmp):
    out = root/"out/kernel"
    source = root/"tree"/native.relative(unit["source"])
    obj = Path(native.relative(unit["object"]))
    path = out/obj
    checked_file(path, unit["object_sha256"])
    checked_file(source, unit["source_sha256"])
    module = Module(path, named_arm_calls=True)
    before = module.bodies()
    counts = Counter(name for _, name in before)
    groups = defaultdict(dict)
    for name in names:
        body = before.get((".text", name))
        if counts[name] != 1 or not body or control.compare(name, body) != "agree":
            continue
        diff = driver.compare_body(image.data, image.origin, image.spans[name], body, image.addresses)
        change = diff.get("saved_register_difference")
        if change and len(diff["word_offsets"]) == diff["different_words"]:
            groups[change["trial"][1:], change["stock"][1:]][name] = change
    if not groups:
        return []
    cmd = path.with_name("."+path.name+".cmd")
    args = corpus_diagnostics.arguments(cmd.read_bytes(), unit["command_sha256"], source, obj)
    def matches(bodies):
        return {name for (_, name), body in bodies.items()
                if counts[name] == 1 and body and image.compare(name, body) == "agree"}
    original = matches(before)
    experiments = []
    with tempfile.TemporaryDirectory(dir=tmp) as work:
        env = dict(KR_TRIAL_CC=manifest["compiler"], TMPDIR=work, PATH="/usr/bin:/bin", LC_ALL="C")
        dest = Path(work)/obj.name
        for (old, new), hypotheses in sorted(groups.items()):
            opts = substitute(args, old, new)
            if not opts:
                continue
            digests = []
            for _ in range(2):
                p = subprocess.run([root/"bin/kr-trial-cc", *opts, "-c", "-o", dest, source],
                                   cwd=out, env=env, capture_output=True)
                require(p.returncode == 0, f"register probe failed for {source}: {p.stderr[-500:]!r}")
                digests.append(build.digest(dest))
                after = Module(dest, named_arm_calls=True).bodies()
                dest.unlink()
            require(len(set(digests)) == 1, f"unstable register probe for {source}")
            require(before.keys() == after.keys(), f"changed emitted symbols in {source}")
            current = matches(after)
            hits = sorted(current & hypotheses.keys())
            experiments.append(dict(source=unit["source"], replacing="r"+old, preferred="r"+new,
                                    hypotheses=hypotheses, matches=hits, gained=sorted(current-original),
                                    lost=sorted(original-current), before=len(original), after=len(current),
                                    original_sha256=unit["object_sha256"], probe_sha256=digests[0]))
    return experiments


def run(dev, primary, trial, check=False):
    primary, trial = identifier(primary), identifier(trial)
    folder = dev.reports/"corpus"/primary
    summary = json.loads((folder/"summary.json").read_bytes())
    pins = dev.raw.get("corpus", {}).get("branch_trials", {}).get(primary, {})
    require(trial in pins and summary["run"] == primary, "pin the Kbuild inventory before probing")
    root = linked.location(dev, trial)
    _, manifest, _, data = linked.artifacts(dev, trial)
    require(manifest["stock_sha256"] == summary["stock_sha256"], "different stock")
    prefix, suffix = ("", "") if trial == primary else (trial+"/", "-"+trial)
    checked_file(root/"linked.json", summary["inputs"][prefix+"linked.json"])
    def read(name):
        checked_file(folder/name, summary["reports"][name])
        with (folder/name).open(encoding="utf-8") as stream:
            return list(csv.DictReader(stream, delimiter="\t"))
    inventory = "objects"+suffix+".tsv"
    checked_file(folder/inventory, pins[trial])
    units = read(inventory)
    rows = [r for r in read("functions.tsv") if r["scope"] == "builtin"]
    opened = {r["symbol"] for r in rows if r["status"] == "open"}
    # Keep testing hypotheses after a full linked run confirms them.
    # The isolated probe itself never promotes a location.
    confirmed = {}
    for control, order in dev.raw["linked_trial"].get("register_order", {}).items():
        gains = {r["symbol"]: r for r in rows if r.get("linked_gain") == control
                 and control+"/kbuild-repeated" not in r["evidence"].split("|")}
        if not gains or control == trial:
            continue
        for r in read("functions-"+identifier(control)+".tsv"):
            name = r["symbol"]
            if name not in gains:
                continue
            require(r["status"] == "linked-verified" and r["object_status"] == "agree/agree"
                    and all(r[k] == gains[name][k] for k in ("section", "offset", "size", "source")),
                    f"inconsistent linked register evidence for {name}")
            confirmed[name] = (control, order)
    opened.update(confirmed)
    groups = defaultdict(list)
    for row in read("functions"+suffix+".tsv"):
        if row["symbol"] in opened and row["object_status"] == "code-diff/agree":
            groups[row["source"]].append(row["symbol"])
    image, control = Image(stock.kernel_bytes(dev.stock_kernel)), Image(data)
    counts = Counter(u["source"] for u in units)
    def worker(unit):
        return compare_unit(root, manifest, image, control, unit, groups[unit["source"]], dev.work/"tmp")
    jobs = [u for u in units if u["source"] in groups and counts[u["source"]] == 1]
    with ThreadPoolExecutor(max_workers=5) as pool:
        trials = [r for batch in pool.map(worker, jobs) for r in batch]
    linked_hits = {n: confirmed[n][0] for t in trials for n in t["matches"]
                   if n in confirmed and int(t["preferred"][1:]) in confirmed[n][1]
                   and int(t["replacing"][1:]) not in confirmed[n][1]}
    result = dict(trial=trial, summary_sha256=build.digest(folder/"summary.json"),
                  confirmed_by_linked=linked_hits,
                  scope="Isolated compiler tests only. No promotion. Losses compare direct stock matches.",
                  repeated_builds=2, trials=trials,
                  candidates=len({n for r in trials for n in r["hypotheses"]}),
                  reproduced=len({n for r in trials for n in r["matches"]}),
                  regressions=len({n for r in trials for n in r["lost"]}))
    save(folder, {"register-probes-"+trial+".json": json.dumps(result, sort_keys=True, indent=2)+"\n"}, check)
    return result

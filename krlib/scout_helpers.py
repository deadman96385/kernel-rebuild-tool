"""Rank inline helper names by unresolved caller coverage and independent controls."""
import argparse
from collections import defaultdict
import json

from . import corpus_delta, corpus_profile as cp
from .workspace import identifier


def edges(base, trial, report):
    for site in report.get("inline_sites", []):
        caller = site["caller"]
        body = report["functions"].get(caller)
        if not body or "offset" not in body["stock"] or body["sources"] != [site["unit"]]:
            continue
        span = body["stock"]
        row = base["builtin", "kernel", "kallsyms", str(span["offset"])]
        cp.require(row["symbol"] == caller and int(row["size"]) == span["size"], "wrong inline caller")
        if row["status"] == "open" and row["donor"] == "absent" and row["section"] != "likely-init-data":
            role = "open"
        elif body["status"] == site["enclosing_status"] == "agree" and row["status"] in cp.LEVELS:
            role = "control"
        else:
            continue
        yield dict(trial=trial, callee=site["callee"], unit=site["unit"], file=site["file"],
                   line=site["line"], column=site["column"], caller=caller, offset=span["offset"], role=role)


def rank(sites):
    groups = defaultdict(list)
    for row in sites:
        groups[row["trial"], row["callee"]].append(row)
    result = []
    for (trial, name), group in groups.items():
        pending = [r for r in group if r["role"] == "open"]
        if not pending:
            continue
        callers = sorted({r["caller"] for r in pending})
        controls = sorted({r["caller"] for r in group if r["role"] == "control"})
        result.append(dict(trial=trial, callee=name, sites=len(pending), open_callers=len(callers),
                           control_callers=len(controls), targets="|".join(callers), controls="|".join(controls)))
    return sorted(result, key=lambda r: (-r["open_callers"], -r["sites"], r["trial"], r["callee"]))


def run(dev, primary, checkpoint, check=False):
    primary, checkpoint = identifier(primary), identifier(checkpoint)
    _, meta, base = corpus_delta.read(dev.work/"corpus-snapshots"/primary/checkpoint)
    cp.require(meta["device"] == dev.name and meta["run"] == primary, "different checkpoint")
    sites = []
    for name in dev.raw["scout_queue"][checkpoint]["helper_trials"]:
        path = "source-trials/"+identifier(name)+".json"
        cp.checked_file(dev.reports/path, meta["inputs"][path])
        record = json.loads((dev.reports/path).read_bytes())
        cp.require(record["stock_sha256"] == meta["stock_sha256"] and record["repeated_builds"] == 2,
                   "unbound helper report")
        sites.extend(edges(base, name, record))
    groups = rank(sites)
    selected = {(g["trial"], g["callee"]) for g in groups}
    sites = [s for s in sites if (s["trial"], s["callee"]) in selected]
    pending = [s for s in sites if s["role"] == "open"]
    stats = dict(sites=len(pending), open_callers=len({r["offset"] for r in pending}),
                 helpers=len(groups), scope="Compiler observations only. A site earns no independent credit.")
    dest = dev.reports/"corpus"/primary/"scouts"/checkpoint
    cp.save(dest, {"helpers.tsv": cp.tsv(groups, "trial callee sites open_callers control_callers targets controls".split()),
                   "inline-sites.tsv": cp.tsv(sites, "trial callee unit file line column caller offset role".split()),
                   "helpers.json": json.dumps(stats, indent=2, sort_keys=True)+"\n"}, check)
    return stats


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("device")
    p.add_argument("primary")
    p.add_argument("checkpoint")
    p.add_argument("--check", action="store_true")
    a = p.parse_args()
    print(run(cp.Device(a.device), a.primary, a.checkpoint, a.check))

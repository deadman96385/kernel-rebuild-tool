"""Apply the syscall and trace proofs to one standalone kernel, so progress is counted in a single tree."""
import argparse
from collections import Counter, defaultdict
import csv
from hashlib import sha256
import json

from . import build, bundle_audit, corpus_delta, corpus_profile as cp, scout_syscalls, stock, trace_descriptors
from .config import Device
from .workspace import identifier


def load(folder, name, pins):
    path = folder/name
    cp.checked_file(path, pins[name])
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream, delimiter="\t"))


def merge(rows, groups):
    """Each address counts once, only when the ordinary comparison left it open or ambiguous."""
    index, found = {int(r["offset"]): r for r in rows}, {}
    for method, matches in groups.items():
        for match in matches:
            span = match["stock"] if "offset" in match.get("stock", {}) else match
            row = index[span["offset"]]
            cp.require(row["status"] in ("open", "ambiguous") and int(row["size"]) == span["size"] > 0
                       and match["symbol"] == row["symbol"], "wrong supplemental location")
            found.setdefault(span["offset"], dict(symbol=row["symbol"], offset=span["offset"], size=span["size"],
                                                  source=match["source"], method=method))
    return [found[k] for k in sorted(found)]


def run(dev, name, trial, checkpoint, check=False):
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
    tree, out = root/"linked/rebuild/tree", root/"linked/rebuild/out/kernel"
    rows = load(dest, "functions.tsv", report["reports"])
    units = load(dest, "objects.tsv", report["reports"])
    blob, data = stock.kernel_bytes(dev.stock_kernel), paths[bundle_audit.PAYLOAD].read_bytes()
    direct = {tuple(r[k] for k in corpus_delta.IDENTITY[:4]): r for r in rows}

    selected = scout_syscalls.pending(direct, rows)
    results, verdicts, _, _ = scout_syscalls.compare(blob, tree, out, data, selected, units, True)
    groups = {"syscall-pairs": list(results.values())}
    outcomes = {"syscall-pairs": Counter(verdicts.values())}
    objects = defaultdict(list)
    for unit in units:
        objects[unit["source"]].append(unit)
    for method, mixed in (("trace-descriptors", False), ("trace-locals", True)):
        done = {m["offset"] for m in groups.get("trace-descriptors", [])}
        grouped = trace_descriptors.candidates(direct, [r for r in rows if int(r["offset"]) not in done], ())
        # The mixed check reads each Kbuild command, so keep it to files that define trace points.
        counts, matches, _ = trace_descriptors.compare_build(blob, data, tree, out, grouped, objects, mixed, True)
        groups[method], outcomes[method] = matches, counts
    added = merge(rows, groups)
    verified = report["builtin"]["verified"]
    result = dict(bundle=name, trial=trial, checkpoint=checkpoint, profile_sha256=build.digest(dest/"summary.json"),
                  scope="One standalone kernel. A second build of the same tree must agree before release claims.",
                  added=len(added), direct=verified, verified=verified+len(added), total=report["builtin"]["total"],
                  methods=Counter(r["method"] for r in added), outcomes=outcomes)
    table = cp.tsv(added, "symbol offset size source method".split())
    result["table_sha256"] = sha256(table.encode()).hexdigest()
    cp.save(dest, {"supplement.tsv": table, "supplement.json": json.dumps(result, sort_keys=True, indent=2)+"\n"}, check)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("device", "bundle", "trial", "checkpoint"):
        parser.add_argument(key)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    result = run(Device(args.device), args.bundle, args.trial, args.checkpoint, args.check)
    print(f"{result['verified']:,} of {result['total']:,} in one kernel, {result['added']:,} from", dict(result["methods"]))

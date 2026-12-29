"""Reproduce supplemental caller proofs without changing historical direct comparisons."""
import argparse
from hashlib import sha256
import json

from . import build, corpus_delta, corpus_profile as cp, local_branches, scout_owners, trace_descriptors
from .workspace import identifier


def paired(reports):
    """Require both independent object builds and the same data for the same stock caller."""
    cp.require(len(reports) == 2 and len({r["trial"] for r in reports}) == 2
               and len({r["summary"] for r in reports}) == len({r["stock"] for r in reports}) == 1,
               "expected two controls from the same checkpoint")
    a, b = (r["agreements"] for r in reports)
    found = {}

    def identity(record):
        return sorted((t["symbol"], t["size"], t["interval"]["stock"]) for t in record["targets"])

    for name in sorted(a.keys() & b.keys()):
        x, y = a[name], b[name]
        if (x["source"] != y["source"] or x["source_sha256"] != y["source_sha256"]
                or x["object_sha256"] == y["object_sha256"] or not x["targets"]
                or identity(x) != identity(y) or x["checks"]["stock"]["span"] != y["checks"]["stock"]["span"]):
            continue
        found[name] = dict(stock=x["checks"]["stock"]["span"], source=x["source"])
    return found


def paired_scalars(reports):
    """Intersect independently corroborated runs and recheck the common caller set."""
    from .scout_scalars import independent

    cp.require(len(reports) == 2 and len({r["control"] for r in reports}) == 2
               and all(reports[0][k] == reports[1][k] for k in ("run", "checkpoint", "sources"))
               and all(len({r["inputs"][k] for r in reports}) == 1 for k in ("summary", "stock", "inventory"))
               and all(len({r["inputs"][k] for r in reports}) == 2 for k in ("manifest", "vmlinux", "image")),
               "expected different linked builds for the same scalar selection")

    def index(report):
        groups = {}
        for group in report["groups"]:
            target = group["target"]
            key = group["source"], target["section"], target["name"]
            cp.require(key not in groups, "duplicate scalar owner")
            groups[key] = group
        return groups

    a, b = map(index, reports)
    matches, addresses = {}, set()
    for key in sorted(a.keys() & b.keys()):
        x, y = a[key], b[key]
        if (x["unit"]["source_sha256"] != y["unit"]["source_sha256"]
                or any(x["unit"][k] == y["unit"][k] for k in ("object_sha256", "command_sha256"))
                or x["target"] | {"linked": y["target"]["linked"]} != y["target"]):
            continue
        left, right = ({c["symbol"]: c for c in g["callers"]} for g in (x, y))
        cp.require(len(left) == len(x["callers"]) and len(right) == len(y["callers"]), "duplicate scalar caller")
        common = [s for s in sorted(left.keys() & right.keys()) if left[s]["stock"] == right[s]["stock"]]
        if not all(independent([rows[s] for s in common]) for rows in (left, right)):
            continue
        for symbol in common:
            span = left[symbol]["stock"]
            cp.require(symbol not in matches and span["offset"] not in addresses, "reused scalar caller")
            addresses.add(span["offset"])
            matches[symbol] = dict(source=x["source"], stock=span)
    return matches


def run(dev, name, check=False):
    spec = dev.raw["control_evidence"][identifier(name)]
    primary, checkpoint = (identifier(spec[k]) for k in ("primary", "checkpoint"))
    controls = [identifier(c) for c in spec["controls"]]
    folder, dest = corpus_delta.basis(dev, primary, checkpoint)
    raw, summary, rows = corpus_delta.read(folder)
    cp.require(sha256(raw["summary.json"]).hexdigest() == spec["summary_sha256"] and
               summary["run"] == primary and summary["device"] == dev.name and dev.arch == "arm"
               and set(controls) <= {c["run"] for c in summary["linked_controls"]}, "control inventory drift")
    cp.checked_file(dev.stock_kernel, summary["stock_sha256"])
    inputs, attachments = {}, {}
    if spec["method"] == "owner-blocks":
        reports = []
        for trial in controls:
            scout_owners.run(dev, primary, checkpoint, trial, check)
            path = dest/f"owner-blocks-{trial}.json"
            inputs[path.name] = build.digest(path)
            reports.append(json.loads(path.read_bytes()))
        matches = paired(reports)
    elif spec["method"] == "syscall-pairs" and len(controls) == 2:
        from . import syscall_evidence
        matches = syscall_evidence.replay(dev, spec, inputs, attachments)
    elif spec["method"] == "named-constants" and len(controls) == 2:
        from . import scout_named_constants
        matches = scout_named_constants.replay(dev, spec, inputs, attachments)
    elif spec["method"] == "selected-definitions" and len(controls) == 2:
        from . import scout_definitions
        matches = scout_definitions.replay(dev, spec, inputs, attachments)
    elif spec["method"] == "global-calls" and len(controls) == 2:
        from . import scout_global_calls
        matches = scout_global_calls.replay(dev, spec, inputs, attachments)
    elif spec["method"] == "local-sites" and len(controls) == 2:
        from . import scout_local_sites
        matches = scout_local_sites.replay(dev, spec, inputs, attachments)
    elif spec["method"] == "section-units" and len(controls) == 2:
        from . import scout_sections
        matches = scout_sections.replay(dev, spec, inputs, attachments)
    elif spec["method"] == "mov-halves" and len(controls) == 2:
        from . import scout_mov_halves
        matches = scout_mov_halves.replay(dev, spec, inputs, attachments)
    elif spec["method"] == "overlay-locals" and len(controls) == 1:
        from . import overlay_locals
        matches = overlay_locals.replay(dev, spec, inputs, attachments)
    elif spec["method"] == "standalone-pair" and len(controls) == 1:
        from . import bundle_evidence
        matches = bundle_evidence.replay(dev, spec, inputs, rows)
    elif spec["method"] == "unit-relink" and len(controls) == 1:
        from . import unit_relink
        matches = unit_relink.replay(dev, spec, inputs, rows)
    elif spec["method"] == "callback-users" and len(controls) == 2:
        from . import scout_callback_users
        matches = scout_callback_users.replay(dev, spec, inputs, attachments)
    elif spec["method"] == "diagnostic-regions" and len(controls) == 2:
        from . import diagnostic_replay
        matches = diagnostic_replay.replay(dev, spec, inputs, attachments, summary, rows, check)
    elif spec["method"] == "scalar-runs" and len(controls) == 2:
        from . import scout_scalars
        reports = []
        for trial in controls:
            evidence = scout_scalars.run(dev, primary, trial, sources=spec["sources"], checkpoint=checkpoint)
            filename = f"scalars-{trial}.json"
            attachments[filename] = json.dumps(evidence, sort_keys=True, indent=2)+"\n"
            inputs[filename] = sha256(attachments[filename].encode()).hexdigest()
            reports.append(evidence)
        matches = paired_scalars(reports)
    elif spec["method"] in ("trace-descriptors", "trace-locals") and len(controls) == 1:
        mixed = spec["method"] == "trace-locals"
        options = dict(mixed=True, sources=spec["sources"]) if mixed else {}
        evidence = trace_descriptors.replay(dev, primary, controls[0], checkpoint=checkpoint, **options)
        matches = {m["symbol"]: dict(stock=dict(offset=m["offset"], size=m["size"]), source=m["source"])
                   for m in evidence["matches"]}
        cp.require(len(matches) == evidence["agreements"], "duplicate trace caller")
        attachment = "trace-locals.json" if mixed else "trace.json"
        attachments[attachment] = json.dumps(evidence, sort_keys=True, indent=2)+"\n"
        inputs[attachment] = sha256(attachments[attachment].encode()).hexdigest()
    elif spec["method"] == "local-branches" and len(controls) == 1:
        trial, = controls
        local_branches.run(dev, primary, checkpoint, trial, check)
        path = dest/f"local-branches-{trial}.json"
        inputs[path.name] = build.digest(path)
        evidence = json.loads(path.read_bytes())
        cp.require(evidence["repeated_builds"] == 2, "unrepeated split comparison")
        matches = evidence["agreements"]
    else:
        raise cp.ConfigError("unsupported control evidence recipe")

    results = {}
    for symbol, match in matches.items():
        span = match["stock"]
        row = rows["builtin", "kernel", "kallsyms", str(span["offset"])]
        if spec["method"] == "local-sites":
            cp.require(symbol == str(span["offset"]) and row["status"] == "ambiguous"
                       and row["symbol"] == match["symbol"] and not row["aliases"]
                       and int(row["size"]) == span["size"] > 0 and len(span["sha256"]) == 64,
                       "unconfirmed repeated local entry")
            results[symbol] = dict(source=match["source"], symbol=match["symbol"], offset=span["offset"],
                                   size=span["size"], sha256=span["sha256"])
            continue
        if spec["method"] in ("unit-relink", "global-calls"):
            if spec["method"] == "global-calls":
                expected = "ambiguous" if symbol in spec["providers"] else "open"
                cp.require(row["status"] == expected, "unexpected global caller status")
            cp.require(row["status"] in ("open", "ambiguous") and not row["aliases"]
                       and row["symbol"] == symbol and int(row["size"]) == span["size"] > 0
                       and len(span["sha256"]) == 64, "incorrect relinked caller")
            results[symbol] = dict(source=match["source"], offset=span["offset"], size=span["size"],
                                   sha256=span["sha256"])
            continue
        if spec["method"] == "syscall-pairs":
            results[symbol] = dict(**span, source=match["source"], alias=match["alias"], slot=match["slot"])
            syscall_evidence.check_row(row, symbol, results[symbol])
            continue
        cp.require(row["status"] == "open" and not row["aliases"] and row["symbol"] == symbol
                   and int(row["size"]) == span["size"] > 0 and match["source"], "wrong caller identity")
        results[symbol] = dict(source=match["source"], offset=span["offset"], size=span["size"])
    report = dict(recipe=spec, inputs=inputs, stock_sha256=summary["stock_sha256"], callers=results)
    attachments["proof.json"] = json.dumps(report, sort_keys=True, indent=2)+"\n"
    cp.save(dev.reports/"control-evidence"/name, attachments, check)
    return report


def merge(dev, primary, image, inputs):
    for name in dev.raw["corpus"].get("control_evidence", []):
        label = "control-evidence/"+identifier(name)
        path = label+"/proof.json"
        cp.require(path not in inputs, "duplicate caller evidence")
        result = run(dev, name, True)
        spec = result["recipe"]
        cp.require(spec["primary"] == primary and all(
            k+"/linked.json" in inputs for k in spec["controls"]), "missing linked control")
        inputs[path] = build.digest(dev.reports/path)
        if spec["method"] == "syscall-pairs":
            from . import syscall_evidence
            syscall_evidence.merge(image, result["callers"], label)
            continue
        for symbol, match in result["callers"].items():
            if spec["method"] in ("unit-relink", "global-calls", "local-sites"):
                if spec["method"] == "local-sites":
                    cp.require(symbol == str(match["offset"]), "incorrect local address")
                    symbol = match["symbol"]
                row = image.validate(symbol, match)
                cp.require(row["symbol"] == symbol and not row["aliases"], "ambiguous unit entry")
                cp.credit(row, "object-verified", match["source"], label)
                continue
            span = image.spans.get(symbol, {})
            cp.require(span.get("offset") == match["offset"] and span.get("size") == match["size"],
                       "changed caller extent")
            cp.credit(image.validate(symbol, span), "object-verified", match["source"], label)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("name")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    print(len(run(cp.Device(args.device), args.name, args.check)["callers"]))

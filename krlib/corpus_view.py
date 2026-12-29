"""Build a local HTML explorer from the exact stock function inventory."""
import csv
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path

from . import build
from .config import ConfigError


def write(folder, device, run, check=False):
    raw = (folder/"functions.tsv").read_bytes()
    rows = csv.reader(raw.decode("utf-8").splitlines(keepends=True), delimiter="\t")
    columns = next(rows, [])
    required = {"scope", "image", "section", "offset", "size", "symbol", "aliases",
                "status", "donor", "object_status", "source", "evidence", "area"}
    if not required.issubset(columns) or len(columns) != len(set(columns)):
        raise ConfigError("incomplete or ambiguous corpus columns")
    records = list(rows)
    if not records or any(len(r) != len(columns) for r in records):
        raise ConfigError("empty or malformed function inventory")
    summary = json.loads((folder/"summary.json").read_text(encoding="utf-8"))
    if summary.get("run") != run:
        raise ConfigError("profile run differs from the selected run")
    if "reports" in summary and sha256(raw).hexdigest() != summary["reports"].get("functions.tsv"):
        raise ConfigError("function inventory digest differs")
    by_scope = {"builtin": Counter(), "module": Counter(), "overall": Counter()}
    status, scope = columns.index("status"), columns.index("scope")
    for row in records:
        if row[scope] not in ("builtin", "module"):
            raise ConfigError("unknown inventory scope")
        by_scope[row[scope]][row[status]] += 1
        by_scope["overall"][row[status]] += 1
    for group, counts in by_scope.items():
        totals = summary[group]
        verified = sum(counts[s] for s in ("linked-verified", "object-verified", "isolated-verified"))
        if (counts != Counter(totals["status"]) or verified != totals["verified"] or
                sum(counts.values()) != totals["total"] or totals["total"]-verified != totals["remaining"]):
            raise ConfigError(f"corpus counts disagree with the {group} summary")
    module_rows = []
    if "callback_targets" in summary:
        if "referenced_by" not in columns:
            raise ConfigError("missing local pointer evidence")
        evidence = (folder/"callbacks.tsv").read_bytes()
        if sha256(evidence).hexdigest() != summary["reports"]["callbacks.tsv"]:
            raise ConfigError("callback inventory digest differs")
        symbol, offset, size, refs = map(columns.index, ("symbol", "offset", "size", "referenced_by"))
        kernel = {r[offset]: r for r in records if r[scope] == "builtin"}
        pointers = defaultdict(set)
        for pair in csv.DictReader(evidence.decode().splitlines(), delimiter="\t"):
            caller, target = kernel.get(pair["caller_offset"]), kernel.get(pair["target_offset"])
            if (not caller or not target or caller[symbol] != pair["caller"] or caller[status] != "linked-verified"
                    or target[symbol] != pair["target"] or target[size] != pair["target_size"]
                    or target[status] != pair["target_status"]):
                raise ConfigError("callback evidence differs from the function inventory")
            pointers[target[offset]].add(caller[symbol])
        displayed = {r[offset]: r[refs] for r in kernel.values() if r[refs]}
        pending = sum(not kernel[p][status].endswith("-verified") for p in pointers)
        if (displayed != {p: "|".join(sorted(v)) for p, v in pointers.items()}
                or len(pointers) != summary["callback_targets"] or pending != summary["open_callbacks"]):
            raise ConfigError("local function pointer counts disagree")
    controls = summary.get("linked_controls", [])
    if controls:
        if "linked_gain" not in columns:
            raise ConfigError("missing linked control column")
        gained = Counter()
        gain, evidence = columns.index("linked_gain"), columns.index("evidence")
        for row in records:
            name = row[gain]
            if not name:
                continue
            methods = set(row[evidence].split("|"))
            valid = {name+"/"+kind for kind in ("kbuild", "kbuild-locals", "kbuild-repeated", "kbuild-nested")}
            if row[scope] != "builtin" or row[status] != "linked-verified" or not methods.intersection(valid):
                raise ConfigError("invalid linked control evidence")
            gained[name] += 1
        expected = {r["run"]: r["added"] for r in controls}
        if len(expected) != len(controls) or gained != Counter(expected):
            raise ConfigError("linked control counts disagree")
    if summary.get("paired_modules"):
        from . import module_graph
        raw_modules = (folder/"modules.tsv").read_bytes()
        if sha256(raw_modules).hexdigest() != summary["reports"]["modules.tsv"]:
            raise ConfigError("module inventory digest differs")
        module_rows = list(csv.DictReader(raw_modules.decode().splitlines(), delimiter="\t"))
        callbacks = module_graph.augment(folder, summary, columns, records)
        target = folder/"module-callbacks.tsv"
        if check:
            if not target.is_file() or target.read_bytes() != callbacks:
                raise ConfigError("module callback replay differs")
        else:
            build.put(target, callbacks)
    data = json.dumps(dict(device=device, run=run, digest=sha256(raw).hexdigest(),
                           alternatives=summary.get("alternate_modules", []), controls=controls,
                           moduleRows=module_rows, warnings=summary.get("module_warnings", []),
                           builtin=summary["builtin"], module=summary["module"],
                           units=summary.get("c_units", 0), covered=summary.get("covered_units", 0),
                           coveredBodies=summary.get("covered_bodies", 0),
                           columns=columns, rows=records), separators=(",", ":"))
    template = Path(__file__).with_suffix(".html").read_text(encoding="utf-8")
    if template.count("@@CORPUS@@") != 1:
        raise ConfigError("missing or repeated explorer data slot")
    html = template.replace("@@CORPUS@@", data.replace("<", r"\u003c")).encode()
    path = folder/"index.html"
    if check:
        if not path.is_file() or path.read_bytes() != html:
            raise ConfigError(f"corpus explorer replay differs from {path}")
    else:
        build.put(path, html)
    return path

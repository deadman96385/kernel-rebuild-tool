"""Independent whole-object checks of private linked control sources."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path

from . import build, builtins, kernel_trial, link_audit, linked, stock
from .config import ConfigError
from .elfmod import Module


def embedded_heads(section, start, size, refs):
    """Find two adjacent ABS32 pointers back to the same interior list head."""
    for (pos, kind), targets in refs.items():
        if (kind == 2 and pos % 4 == 0 and start < pos <= start+size-8
                and targets == ((section, 0, pos),) and refs.get((pos+4, 2)) == targets):
            yield pos


def check_lists(module, entries, tables, data, origin, addresses, unique):
    proofs = {}
    for (section, _, start), (name, size) in entries.items():
        if section != ".data" or tables.get(name) != dict(status="unresolved"):
            continue
        if name not in unique or len(addresses.get(name, ())) != 1:
            continue
        keys = sorted(embedded_heads(section, start, size, module.sections[section][1]))
        if not keys or any((section, 0, k) in entries for k in keys):
            continue
        locs, labels = entries.copy(), addresses.copy()
        for pos in keys:
            label = f"{name}+{pos-start}"
            if label in labels or any(n == label for n, _ in entries.values()):
                raise ConfigError("ambiguous embedded list label")
            locs[section, 0, pos] = (label, 8)
            labels[label] = {next(iter(addresses[name]))+pos-start}
        result = kernel_trial.compare_tables(module, locs, dict(tables={name: size}), data, origin, labels)[name]
        proofs[name] = dict(offsets=[pos-start for pos in keys], comparison=result)
        if result["status"] == "agree":
            tables[name] = result
    return proofs


def constant_tail(module, entries, tables, data, origin, addresses, unique):
    """Check a named table, the gap and one hidden constant through the next symbol."""
    if ".rodata" not in module.sections:
        return
    buf, refs = module.sections[".rodata"]
    rows = sorted((at, name, size) for (sec, _, at), (name, size) in entries.items() if sec == ".rodata")
    if len(rows) != 2:
        return
    (start, name, size), (pos, local, length) = rows
    row = tables.get(name, {})
    if (start or name not in unique or row.get("status") != "extent-diff"
            or row["image"][0] not in ("r", "d") or row["image"][1] != len(buf)
            or not local.startswith(".L__const.") or local in addresses or not 0 < size <= pos
            or pos+length != len(buf) or any(at+4 > size for at, _ in refs)):
        return
    address, = addresses[name]
    off = address-origin
    if not 0 <= off <= len(data)-len(buf) or data[off+size:off+len(buf)] != buf[size:]:
        return
    result = kernel_trial.compare_tables(module, entries, dict(tables={name: size}), data, origin, addresses)[name]
    if result["status"] != "agree":
        return
    tables[name] = dict(result, original=row)
    tables[local] = dict(status="agree", size=length)
    addresses[local] = {address+pos}
    return dict(anchor=name, local=local, offset=pos, extent=len(buf), tail_sha256=sha256(buf[size:]).hexdigest())


def inspect(data, objects):
    origin, table = builtins.symbol_table(data)
    addresses = defaultdict(set)
    for off, _, name in table:
        addresses[name].add(off+origin)
    starts = Counter(off for off, _, _ in table)
    labels = Counter(n for _, _, n in table)
    unique = {n for off, _, n in table if starts[off] == labels[n] == 1}
    spans = builtins.text_spans(data, None, table)
    units = link_audit.imported_functions(data, origin, addresses, table, objects, check_bss=True)
    for source, path in objects.items():
        unit = units[source]
        module = Module(path, named_arm_calls=True)
        entries = kernel_trial.layout(path)
        tables = unit["tables"]
        locs = addresses.copy()
        unit["lists"] = check_lists(module, entries, tables, data, origin, locs, unique)
        unit["constant_tail"] = constant_tail(module, entries, tables, data, origin, locs, unique)
        selected = {n: spans.get(n, dict(reason="missing")) for n in unit["functions"]}
        meta = dict(verified_bss_bases=unit["bss_bases"])
        checks = kernel_trial.compare_functions(module, entries, tables, meta, data, origin, locs, selected)
        for name, old in unit["functions"].items():
            if old["status"] == "agree" and checks[name] != old:
                raise ConfigError(f"changed earlier control agreement for {name}")
            if old["status"] == "unresolved" and checks[name] != old:
                unit["functions"][name] = dict(checks[name], original=old)
    return units


def audit(dev, run, check=False):
    cfg, manifest, out, image = linked.artifacts(dev, run)
    objects = {}
    for item in cfg.get("control", []):
        src = item["source"]
        obj = str(Path(src).with_suffix(".o"))
        if src not in manifest["edits"] or obj not in manifest["artifacts"] or src in objects:
            raise ConfigError(f"missing or duplicate linked control object for {src}")
        objects[src] = out/obj
    if not objects:
        raise ConfigError("configure linked_trial.control sources first")
    left = inspect(stock.kernel_bytes(dev.stock_kernel), objects)
    right = inspect(image, objects)
    functions = link_audit.compare_imports(left, right, "functions")
    report = dict(run=run, inputs=manifest, stock=left, linked=right, functions=functions,
                  scope="Object code and references only. No runtime or data ownership claims.")
    dest = dev.reports/"linked"/run/"controls.json"
    serialized = json.dumps(report, sort_keys=True, indent=2)+"\n"
    if check:
        if not dest.is_file() or dest.read_text() != serialized:
            raise ConfigError(f"linked control replay differs from {dest}")
    else:
        build.put(dest, serialized)
    print(dest, functions["counts"])
    return report

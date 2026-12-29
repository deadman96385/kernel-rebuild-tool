"""Recheck pending FocalTech calls and diagnostics after proving the shared state."""
import argparse
from pathlib import Path
import json
import re
import tempfile

from . import (build, builtins, corpus_profile as cp, corpus_sections, driver, focaltech,
               kernel_trial, source_trial, state_link, stock)
from .config import Device
from .elfmod import Module
from .workspace import identifier


def bind(body, labels):
    """Substitute only proven base addresses in MOVW/MOVT references."""
    code, refs = body
    return code, {k: (("external", labels[v[0]], 0),)
                  if k[1] in (43, 44) and len(v) == 1 and v[0] in labels else v for k, v in refs.items()}


def same_except_calls(before, after, calls):
    """The only new relocations must be the independent witnesses for local calls."""
    a, original = before
    b, split = after
    offsets = {item["offset"] for item in calls}
    return (len(a) == len(b) and len(a) % 4 == 0 and len(offsets) == len(calls)
            and split.keys() - original.keys() == {(c["offset"], c["relocation"]) for c in calls}
            and all(split.get(k) == v for k, v in original.items())
            and all(a[i:i+4] == b[i:i+4] for i in range(0, len(a), 4) if i not in offsets))


def calls(image, ordinary, split, report, arrays):
    src = focaltech.FLASH
    unit = report["units"][src]
    a, b = (Module(obj, named_arm_calls=True) for obj in (ordinary, split))
    cp.require(a.sections[".data"] == b.sections[".data"] and
               state_link.section(ordinary) == state_link.section(split), "split changes shared data")
    labels = {(".bss", 0, 0): "fwupgrade", (".data", 0, 0): "module_list"}
    table = unit["tables"]["module_list"]
    cp.require(table["status"] == "agree" and table["checked_targets"] == arrays, "unverified module list")
    for obj in (ordinary, split):
        layout = kernel_trial.layout(obj)
        for key, label in labels.items():
            length = 4 if key[0] == ".bss" else table["size"]
            cp.require(layout.get(key) == (label, length) and len(image.addresses[label]) == 1,
                       "incorrect data binding")
    entries = corpus_sections.entry_map(a)
    left, right = a.bodies(), b.bodies()
    results = {}
    for name in report["state_link"]["firmware"]["separate"]["pending"]:
        info = report["functions"][name]
        section = ".text."+name
        if (info["sources"] != [src] or image.spans.get(name) != info["stock"]
                or not right.get((section, name)) or not left.get((".text", name))):
            continue
        before = bind(left[".text", name], labels)
        after = bind(right[section, name], labels)
        row = driver.compare_body(image.data, image.origin, info["stock"], before, image.addresses)
        if row["status"] != "code-diff" or b.functions[section, name] != [(0, len(after[0]))]:
            continue
        checks = corpus_sections.branches(name, before, after, entries, image.spans, image.data, row)
        if not checks or not same_except_calls(before, after, checks):
            continue
        if any(unit["functions"].get(c["target"], {}).get("status") != "agree" for c in checks):
            continue
        result = driver.compare_body(image.data, image.origin, info["stock"], after, image.addresses)
        if result["status"] == "agree":
            results[name] = dict(control=row, calls=checks, split=result)
    return results


def run(dev, name, check=False):
    path = dev.reports/"source-trials"/(identifier(name)+".json")
    trial = json.loads(path.read_bytes())
    cp.validate_trial(dev, trial)
    cfg = dev.raw["source_trial"][name]
    tc = source_trial.toolchain(dev, cfg)
    cp.require(trial["recipe"] == cfg and tc == trial["toolchain"] and "-ffunction-sections" not in tc["flags"]
               and build.digest(dev.stock_kernel) == trial["stock_sha256"], "stale trial")
    arrays = cfg["infer"]["focaltech"]["flash"]["arrays"]
    src = focaltech.FLASH
    archive = Path(trial["archive"])
    files = {p: (archive/p).read_bytes() for p in trial["artifacts"] if p.endswith((".c", ".h"))}
    objects = {p: (archive/p).with_suffix(".o") for p in files if p.endswith(".c")}
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, table = builtins.symbol_table(data)
    image = cp.Image(data, (origin, table))
    control = source_trial.compare(dev, cfg, files, objects)
    firmware = control["state_link"]["firmware"]
    cp.require(firmware == trial["state_link"]["firmware"], "stale pointer or table evidence")
    macros = {m for raw in files.values() for m in re.findall(
        rb"^#define\s+(\w+)\([^\n]*\b__LINE__\b", raw.replace(b"\\\n", b" "), re.M)}
    bodies = Module(objects[src], named_arm_calls=True).bodies()
    leads = {}
    for symbol, row in firmware["separate"]["pending"].items():
        info = control["functions"][symbol]
        if info["sources"] != [src] or row["status"] != "code-diff":
            continue
        span = info["stock"]
        at = span["offset"]
        hint = row.copy()
        source_trial.line_hint(hint, data[at:at+span["size"]], bodies[".text", symbol][0], files[src], macros)
        if "source_line_lead" in hint:
            leads[symbol] = hint
    subset = dict(functions={s: dict(control["functions"][s], status="code-diff") for s in leads},
                  units={src: dict(functions=leads)})
    edits = source_trial.recover_log_lines(files, subset, data, origin, table) if leads else {}
    with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as tmp:
        paths = []
        for kind, flags in (("plain", tc), ("split", dict(tc, flags=tc["flags"]+["-ffunction-sections"]))):
            attempts = []
            for i in range(2):
                folder = Path(tmp)/(kind+str(i))
                objs, headers, warnings = source_trial.compile_sources(folder, files, flags)
                cp.require(headers == trial["headers"], "header drift")
                attempts.append((source_trial.inventory(folder), warnings))
            cp.require(attempts[0] == attempts[1], "source trial did not reproduce")
            paths.append(objs)
        plain, split = paths
        report = source_trial.compare(dev, cfg, files, plain)
        now = report["state_link"]["firmware"]
        cp.require(firmware["address"] == now["address"] and all(
            report["units"][src][group][s]["status"] == "agree"
            for group in ("tables", "functions") for s, r in control["units"][src][group].items()
            if r["status"] == "agree"), "earlier flash evidence lost")
        cp.require(edits.keys() <= now["linked"]["functions"].keys(), "unverified log changes")
        branches = calls(image, plain[src], split[src], report, arrays)
        result = dict(source_trial_sha256=build.digest(path), stock_sha256=trial["stock_sha256"],
                      repeated_builds=2, edits=edits, firmware=now, calls=branches,
                      tables=report["units"][src]["tables"], objects=[build.digest(p[src]) for p in paths],
                      flag="-ffunction-sections", source_sha256=build.digest(plain[src].with_suffix(".c")))
    cp.save(dev.reports/"unit-probes", {name+"-flash.json": json.dumps(result, sort_keys=True, indent=2)+"\n",
                                       name+"-flash.c": files[src].decode()}, check)
    return sorted(set(branches) | edits.keys())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("trial")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    print(run(Device(args.device), args.trial, args.check))

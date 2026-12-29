"""Combine proven state, initialized tables and callbacks for complete driver bodies."""
from pathlib import Path
import subprocess

from . import corpus_profile as cp, driver, focaltech, kernel_trial, source_trial
from .elfmod import Module
from .source_infer import branch, words


def bind(refs, layout, targets):
    """Only exact entries with the same class and extent can supply MOV pairs."""
    bound, used = dict(refs), set()
    for key, values in refs.items():
        if key[1] not in (43, 44) or len(values) != 1 or values[0] not in layout:
            continue
        target, = values
        name, size = layout[target]
        if name in targets:
            cp.require(targets[name] == (target[0], size), "wrong local target extent")
            bound[key] = (("external", name, 0),)
            used.add(name)
    cp.require(used == targets.keys(), "missing required local binding")
    return bound


def body(obj, layout, section, name, targets, image):
    code, refs = obj.bodies()[section, name]
    span = image.spans[name]
    entries = [(p, n) for (sec, _, p), (label, n) in layout.items() if sec == section and label == name]
    cp.require(len(entries) == 1 and entries[0][1] == len(code) == span["size"]
               and obj.functions[section, name] == entries, "wrong callback owner")
    bound = bind(refs, layout, targets)
    result = driver.compare_body(image.data, image.origin, span, (code, bound), image.addresses)
    cp.require(result["status"] == "agree" and set(targets) <= set(result["checked_targets"]),
               "bound driver mismatch")
    start = entries[0][0]
    calls = []
    ins = words(code, 0, len(code))
    for i, op in enumerate(ins):
        if op >> 24 != 0xeb or (4*i, 28) in refs:
            continue
        dest = branch(ins, start, i)
        target, size = layout.get((section, 0, dest), (None, None))
        cp.require(target and obj.functions.get((section, target)) == [(dest, size)]
                   and image.addresses.get(target) == {image.origin+span["offset"]+dest-start},
                   "unverified bound call")
        calls.append(dict(offset=i*4, target=target))
    return dict(**result, local_calls=calls)


def firmware(cfg, image, report, first, split, root):
    """Repeat a measured firmware pointer proof after changing its section offset."""
    unit = focaltech.FLASH
    state = report["state_link"]["firmware"]
    cp.require(state["separate"] == state["linked"] and
               image.addresses["fwupgrade"] == {state["address"]}, "missing firmware lifecycle")
    tables = report["units"][unit]["tables"]
    expected = {n: tables[n]["size"] for n in ("module_list", "upgrade_setting_list")}
    cp.require(all(tables[n]["status"] == "agree" for n in expected), "unproven firmware tables")
    linker = Path(cfg["state_link"]["linker"])
    cp.checked_file(linker, cfg["state_link"]["sha256"])
    linked = root/"firmware-linked.o"
    subprocess.run([linker, "-r", "-o", linked, first[focaltech.TEST], first[focaltech.INI], first[unit]],
                   check=True)
    cp.checked_file(linked, state["sha256"])
    results = {}
    work, init = "fts_fwupg_work", "fts_fwupg_init"
    for mode, path in (("regular", first[unit]), ("linked", linked), ("split", split[unit])):
        layout = kernel_trial.layout(path)
        obj = Module(path, named_arm_calls=True)
        loc = 4 if mode == "linked" else 0
        cp.require(layout.get((".bss", 0, loc)) == ("fwupgrade", 4), "wrong pointer placement")
        meta = dict(tables=expected, external_callbacks=sorted(obj.imports))
        checked = kernel_trial.compare_tables(obj, layout, meta, image.data, image.origin, image.addresses)
        cp.require(all(checked[n] == tables[n] for n in expected), "firmware table changed")
        sections = {n: ".text."+n if mode == "split" else ".text" for n in (work, init)}
        slot = {"fwupgrade": (".bss", 4)}
        worker = body(obj, layout, sections[work], work,
                      dict(slot, module_list=(".data", expected["module_list"])), image)
        caller = body(obj, layout, sections[init], init,
                      dict(slot, upgrade_setting_list=(".data", expected["upgrade_setting_list"]),
                           fts_fwupg_work=(sections[work], worker["size"])), image)
        results[mode] = {work: worker, init: caller}
    cp.require(results["linked"] == results["regular"], "different linked driver comparisons")
    for name, checked in results["regular"].items():
        row = report["functions"][name]
        entries = report["units"][unit]["functions"]
        cp.require(row["sources"] == [unit] and row["status"] == entries[name]["status"] == "unresolved"
                   and name in state["separate"]["pending"] and image.validate(name, row["stock"]),
                   "wrong pending firmware caller")
        row["status"] = "agree"
        entries[name] = dict(**checked, original=entries[name], linked_bss=["fwupgrade"])
    report.update(source_trial.summarize(report["functions"], report["units"]))
    return results

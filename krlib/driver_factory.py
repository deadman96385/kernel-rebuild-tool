"""Require explicit evidence for an empty factory lookup table and the complete inlined parser."""
from collections import ChainMap
from copy import deepcopy
from pathlib import Path
import subprocess

from elftools.elf.elffile import ELFFile

from . import (arm_differences, build, corpus_branches, corpus_constants, corpus_data, corpus_locals,
               corpus_sections, driver, focaltech as ft, kernel_trial, source_trial, state_link)
from .corpus_profile import checked_file, require
from .elfmod import Module


def placement(size, alignment, rows, alias):
    expected = [(0, "fts_ftest", 4), (4, "fwupgrade", 4), (4, alias, 0)]
    require(size == 8 and alignment == 4 and sorted(rows) == sorted(expected)
            and len(set(name for p, name, length in rows)) == 3, "unexpected factory BSS layout")


def link(cfg, objects, root, alias):
    linker = Path(cfg["state_link"]["linker"])
    checked_file(linker, cfg["state_link"]["sha256"])
    output = root/"factory.o"
    subprocess.run([linker, "-r", "-o", output, objects[ft.TEST], objects[ft.INI], objects[ft.FLASH]], check=True)
    with output.open("rb") as stream:
        elf = ELFFile(stream)
        sections = [(i, s) for i, s in enumerate(elf.iter_sections()) if s.name == ".bss"]
        require(len(sections) == 1 and sections[0][1]["sh_type"] == "SHT_NOBITS", "expected one BSS")
        i, section = sections[0]
        rows = []
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_shndx"] != i or sym["st_info"]["type"] == "STT_SECTION":
                continue
            if (sym.name == "$d" and sym["st_info"]["type"] == "STT_NOTYPE"
                    and sym["st_info"]["bind"] == "STB_LOCAL" and not sym["st_size"]):
                continue
            require(sym["st_info"]["type"] == "STT_OBJECT" and sym["st_info"]["bind"] == "STB_GLOBAL",
                    "unexpected factory symbol")
            rows.append((sym["st_value"], sym.name, sym["st_size"]))
        placement(section["sh_size"], section["sh_addralign"], rows, alias)
    return output


def compare(dev, cfg, files, objects, image, table, root):
    # Run the baseline state and chip proofs. The firmware proof below also validates
    # the zero-size alias which the general BSS verifier correctly refuses.
    options = deepcopy(cfg)
    alias = options["infer"]["focaltech"].pop("flash")["alias"]
    result = source_trial.compare(dev, options, files, objects)
    slot = ft.pointer_slot(table, image.origin, alias)
    require(image.addresses["fwupgrade"] == image.addresses[alias] == {slot}
            and state_link.section(objects[ft.FLASH]) == (4, 4, [(0, "fwupgrade", 4)]),
            "different stock slot")
    output = link(cfg, objects, root, alias)
    unit = result["units"][ft.FLASH]
    require(all(unit["tables"][n]["status"] == "agree" for n in ("module_list", "upgrade_setting_list")),
            "different firmware descriptors or upgrade settings")
    args = slot, image.data, image.origin, table, image.addresses, cfg["infer"]["selector"], unit
    separate = ft.compare_slot(objects[ft.FLASH], 0, *args)
    linked = ft.compare_slot(output, 4, *args)
    require(linked == separate, "different linked slot access")
    for name, row in linked["functions"].items():
        unit["functions"][name] = dict(**row, original=unit["functions"][name], linked_bss=["fwupgrade"])
    result["state_link"]["firmware"] = dict(address=slot, separate=separate, linked=linked,
                                             empty_table=alias, sha256=build.digest(output))
    selected = {n: r["stock"] for n, r in result["functions"].items()}
    result["functions"] = source_trial.coverage(selected, result["units"])
    result.update(source_trial.summarize(result["functions"], result["units"]))
    return result


def verify_calls(image, name, regular, split, entries, mapping):
    start, size = entries[name]
    here = image.spans[name]["offset"]
    require(size == len(regular[0]) == len(split[0]), "different parser extent")
    calls = []
    for (off, kind), targets in sorted(split[1].items()):
        if (off, kind) in regular[1]:
            continue
        require(kind in (28, 29) and len(targets) == 1 and targets[0][0] == "function"
                and targets[0][2] == -8 and corpus_branches.mapped(mapping, start+off), "unexpected local call")
        label = targets[0][1]
        target, extent = entries[label]
        op = int.from_bytes(regular[0][off:off+4], "little")
        require(op >> 24 == split[0][off+3] and op >> 28 != 15 and op >> 25 & 7 == 5
                and (op >> 24 & 1) == (kind == 28) and arm_differences.destination(op, start+off) == target
                and image.bases.get(label) == ("t", extent)
                and image.addresses[label] == {image.origin+here+target-start}, "different parser call")
        calls.append((off, label))
    require(calls, "missing split witnesses")
    return calls


def parser(image, report, objects, split, cfg, root, spec):
    name, anchor = spec["parser"], spec["neighbor"]
    a, b = objects[ft.INI], split[ft.INI]
    chip = objects[spec["neighbor_source"]]
    linker = Path(cfg["state_link"]["linker"])
    out = root/"factory-data.o"
    subprocess.run([linker, "-r", "-o", out, a, chip], check=True)
    placed = kernel_trial.layout(out)
    linked = Module(out, named_arm_calls=True)
    with chip.open("rb") as stream:
        align = ELFFile(stream).get_section_by_name(".data")["sh_addralign"]
    require(align == 4 and kernel_trial.layout(chip).get((".data", 0, 0)) == (anchor, spec["neighbor_size"]),
            "different factory neighbor")
    left = Module(a, named_arm_calls=True)
    full = left.bodies()[".text", name]
    right = Module(b, named_arm_calls=True)
    other = corpus_branches.split_body(name, right, right.bodies(), full)
    require(other, "invalid split parser")
    calls = verify_calls(image, name, full, other, corpus_sections.entry_map(left), arm_differences.arm_ranges(a))
    bounds = tuple(corpus_data.address(image, k) for k in corpus_data.REGIONS[".rodata"][1:3])
    proofs = {}
    for mode, path, obj, body in (("regular", a, left, full), ("split", b, right, other)):
        layout = kernel_trial.layout(path)
        bases, private, tables = {}, {}, {}
        for (_, kind), refs in body[1].items():
            if kind not in (43, 44) or len(refs) != 1 or refs[0] not in layout:
                continue
            target, = refs
            label, size = layout[target]
            section, which, pos = target
            require(not which and size > 0 and section in (".rodata", ".data"), "invalid parser reference")
            if section == ".rodata":
                buf, rel = obj.sections[section]
                require(not image.addresses.get(label) and pos+size <= len(buf)
                        and not any(p < pos+size and p+4 > pos for p, _ in rel), "invalid parser literal")
                hit = corpus_constants.locate(image, bounds, buf[pos:pos+size], {})
                require(hit, "nonunique parser literal")
                private[label] = {hit[0]}
            else:
                tables[label] = size
            bases[target] = label, size
        require(tables == spec["tables"] and len(private) == spec["literals"], "parser tables changed")
        tested = kernel_trial.compare_tables(obj, layout, dict(tables=tables), image.data,
                                             image.origin, image.addresses)
        require(all(tested[k]["status"] == "agree" for k in tables), "changed parser table")
        end = None
        for target, (label, size) in sorted(bases.items()):
            if target[0] != ".data":
                continue
            address = corpus_data.address(image, label)
            require(address is not None and placed.get(target) == (label, size)
                    and (end is None or address == end), "noncontiguous parser data")
            end = address+size
            stop = target[2]+size
        aligned = (stop+align-1)//align*align
        gap = aligned-stop
        require(placed.get((".data", 0, aligned)) == (anchor, spec["neighbor_size"])
                and image.bases.get(anchor) == ("d", spec["neighbor_size"])
                and image.addresses[anchor] == {end+gap} and (end+gap) % align == 0
                and image.data[end-image.origin:end-image.origin+gap]
                == linked.sections[".data"][0][stop:aligned] == bytes(gap), "wrong parser boundary")
        rewritten, used = corpus_locals.rewrite(body, bases)
        check = driver.compare_body(image.data, image.origin, image.spans[name], rewritten,
                                    ChainMap(private, image.addresses))
        require(used == bases.keys() and check["status"] == "agree"
                and tables.keys() | private.keys() <= set(check["checked_targets"]), "parser mismatch")
        proofs[mode] = dict(result=check, literals={k: min(v) for k, v in private.items()}, tables=tested)
    require(proofs["regular"]["literals"] == proofs["split"]["literals"], "changed literal set")
    row = report["functions"][name]
    entries = report["units"][ft.INI]["functions"]
    require(row["sources"] == [ft.INI] and image.validate(name, row["stock"]), "invalid parser owner")
    entries[name] = dict(**proofs["regular"]["result"], original=entries[name])
    row["status"] = "agree"
    report.update(source_trial.summarize(report["functions"], report["units"]))
    return dict(proofs=proofs, local_calls=calls, partial_link=build.digest(out))

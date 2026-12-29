"""Verify self-referential data and callback users in an existing paired overlay."""
from collections import ChainMap
from hashlib import sha256
import json
from pathlib import Path
import struct

from . import arm_differences, build, corpus_branches as branches, corpus_data, corpus_locals
from . import corpus_profile as cp, corpus_sections, driver, kernel_trial, local_branches, overlay_trial, stock
from .elfmod import Module
from .workspace import identifier


def bound_data(obj, module, image, expected):
    entries = kernel_trial.layout(obj)
    tables, zeroes = {}, {}
    bindings = {}
    for key, (name, size) in entries.items():
        section, which, _ = key
        if name not in expected:
            continue
        kinds = {".data": "d", ".rodata": "r", ".bss": "b"}
        cp.require(section in kinds and which == 0 and size == expected[name] > 0 and
                   image.bases.get(name) == (kinds[section], size), f"unproved data extent for {name}")
        if section == ".bss":
            cp.require(key[2]+size <= module.sections[section][1]["size", 0], "outside zero-initialized section")
            zeroes[name] = size
        else:
            tables[name] = size
        bindings[key] = (name, size)
    cp.require(tables and tables | zeroes == expected, "missing or ambiguous data")
    view, pointers = corpus_data.relocate_self(module, entries, tables, image)
    results = kernel_trial.compare_tables(view, entries, dict(tables=tables, external_callbacks=sorted(module.imports)),
                                         image.data, image.origin, image.addresses)
    cp.require(pointers and all(record["status"] == "agree" for record in results.values()),
               "unverified local data or self references")
    return bindings, dict(tables=results, zero_initialized=zeroes, pointers=pointers)


def verify_calls(name, normal, piece, entries, image, old, mapping, maps, split):
    if old["status"] == "agree" and normal == piece:
        return []
    proof = []
    if old["status"] != "agree":
        proof = corpus_sections.branches(name, normal, piece, entries, image.spans, image.data, old)
        cp.require(old["status"] == "code-diff" and proof and len(proof) == old["different_words"]
                   and [p["offset"] for p in proof] == old["word_offsets"], "unexplained regular body")
    caller = ".text."+name
    extra = piece[1].keys()-normal[1].keys()
    cp.require(extra and len({p for p, _ in piece[1]}) == len(piece[1])
               and all(piece[1].get(k) == v for k, v in normal[1].items()), "different split references")
    calls = []
    for pos, kind in sorted(extra):
        refs = piece[1][pos, kind]
        cp.require(len(refs) == 1 and len(refs[0]) == 3 and refs[0][0] == "function" and refs[0][2] == -8
                   and 0 <= pos <= len(normal[0])-4 and pos % 4 == 0, "invalid split branch")
        target = refs[0][1]
        cp.require(target in entries, "unknown local destination")
        section = ".text."+target
        base, size = entries[target]
        high = normal[0][pos+3]
        word = int.from_bytes(normal[0][pos:pos+4], "little")
        stock_pos = image.spans[name]["offset"]+pos
        actual = int.from_bytes(image.data[stock_pos:stock_pos+4], "little")
        cp.require(name != target and kind == (28 if high == 0xeb else 29) and high >> 4 != 15
                   and high & 14 == 10 and high == actual >> 24 == piece[0][pos+3]
                   and arm_differences.destination(word, entries[name][0]+pos) == base
                   and local_branches.extent(image, target, size)
                   and arm_differences.destination(actual, stock_pos) == image.spans[target]["offset"]
                   and branches.mapped(mapping, entries[name][0]+pos) and branches.mapped(mapping, base)
                   and caller in maps and section in maps and branches.mapped(maps[caller], pos)
                   and branches.mapped(maps[section], 0) and section+"#1" not in split.sections
                   and split.functions.get((section, target)) == [(0, size)]
                   and len(split.sections[section][0]) == size
                   and sum(s == section or n == target for s, n in split.functions) == 1,
                   "changed local destination")
        calls.append(dict(offset=pos, target=target, relocation=kind, condition=high >> 4,
                          link=bool(high & 1), changed=word != actual))
    cp.require([(p["offset"], p["target"]) for p in proof] ==
               [(p["offset"], p["target"]) for p in calls if p["changed"]], "unaccounted branch change")
    return calls


def section_bindings(obj, module, image, symbols, spec):
    """Prove complete read-only and zero-initialized units from surrounding named entries."""
    from .unit_relink import contiguous, entry
    layout = kernel_trial.layout(obj)
    private, bindings, report = {}, {}, {}
    for section, kind in ((".rodata", "r"), (".bss", "b")):
        fields = {n: (pos, size) for (s, i, pos), (n, size) in layout.items() if s == section and not i}
        raw, refs = module.sections[section]
        total = len(raw) if kind == "r" else refs["size", 0]
        rows = contiguous(fields, total)
        cp.require(len(rows) >= 5 and [n for _, n, _ in rows] == spec[section], "changed section members")
        base = entry(image, rows[1][1])-rows[1][0]
        offset = base-image.origin
        start = 1 if kind == "r" else 0
        labels = [(pos-offset, name) for pos, cls, name in symbols if offset <= pos < offset+total]
        cp.require(labels == [(pos, name) for pos, name, size in rows[start:]], "changed stock section order")
        for idx, (pos, name, size) in enumerate(rows):
            key = section, 0, pos
            bindings[key] = name, size
            address = base+pos
            if kind == "r" and idx == 0:
                cp.require(name.startswith(".L") and size >= 16 and not image.addresses.get(name)
                           and not any(p < size for p, _ in refs) and image.data.count(raw[:size]) == 1 and
                           image.data.startswith(raw[:size], offset), "ambiguous read-only prefix")
                private[name] = {address}
            elif kind == "r" and idx == len(rows)-1:
                tail = spec["following_literal"].encode("ascii")+b"\0"
                cp.require(entry(image, name) == address and image.bases[name] == ("r", size+len(tail))
                           and entry(image, spec["following_symbol"]) == address+size+len(tail)
                           and image.data.startswith(tail, offset+total), "unproved read-only boundary")
            elif kind == "b" and name == spec["repeated"]:
                cp.require(2 <= idx < len(rows)-2 and image.repeated_sites.get((name, address)) == ("b", size),
                           "unproved repeated BSS position")
                private[name] = {address}
            else:
                cp.require(entry(image, name) == address and image.bases.get(name) == (kind, size),
                           "changed section anchor")
        report[section] = dict(offset=offset, size=total, members=rows)
        if kind == "r":
            cp.require(entry(image, "__start_rodata") <= base < base+total <= entry(image, "__start_data_ro_after_init"),
                       "outside read-only region")
            tables = {n: size for pos, n, size in rows[1:]}
            checked = kernel_trial.compare_tables(module, layout, dict(tables=tables,
                                                  external_callbacks=sorted(module.imports)), image.data,
                                                  image.origin, image.addresses)
            cp.require(all(t["status"] == "agree" for t in checked.values()), "changed read-only tables")
            report[section]["tables"] = checked
    cp.require(spec["repeated"] in private, "missing repeated object")
    return bindings, private, report


def imported_entry(image, symbols, name, category):
    """Use the actual export table to distinguish a global import from a static namesake."""
    from . import bundle_audit
    from .unit_relink import entry
    exports = bundle_audit.tables(image.data, image.origin, symbols)
    cp.require(category in ("EXPORT_SYMBOL", "EXPORT_SYMBOL_GPL") and
               exports.get(name, (None,))[0] == category, "missing or wrong export class")
    suffix = "_gpl" if category == "EXPORT_SYMBOL_GPL" else ""
    start = entry(image, "__start___ksymtab"+suffix)
    end = entry(image, "__stop___ksymtab"+suffix)
    site = entry(image, "__ksymtab_"+name)
    cp.require(start <= site <= end-8 and not (site-start) % 8, "invalid export record")
    addr, label = struct.unpack_from("<II", image.data, site-image.origin)
    choices = image.addresses[name]
    cp.require(len(choices) > 1 and [(pos+image.origin) for pos, cls, n in symbols
               if cls == "T" and n == name] == [addr] and (name, addr) in image.repeated_sites and
               0 <= label-image.origin < len(image.data) and
               image.data.startswith(name.encode("ascii")+b"\0", label-image.origin), "ambiguous external name")
    return addr


def inspect(image, paths, tables, names, *, symbols=None, sections=None, imports=None):
    modules = [Module(p, named_arm_calls=True) for p in paths]
    mono, split = modules
    ordinary, separate = [m.bodies() for m in modules]
    entries = corpus_sections.entry_map(mono)
    a, b = [bound_data(p, m, image, tables) for p, m in zip(paths, modules)]
    cp.require(a == b, "split data disagreement")
    bases, evidence = a
    private = {}
    if sections:
        first, second = [section_bindings(path, mod, image, symbols, sections)
                         for path, mod in zip(paths, modules)]
        cp.require(first == second, "different private section bindings")
        extra, private, evidence["sections"] = first
        cp.require(all(bases.get(k, v) == v for k, v in extra.items()), "conflicting section bindings")
        bases.update(extra)
    mapping = arm_differences.arm_ranges(paths[0])
    maps = local_branches.mappings(paths[1])
    records = {}
    for name in names:
        cp.require(name in entries and local_branches.extent(image, name, entries[name][1]),
                   f"ambiguous caller {name}")
        body = ordinary[".text", name]
        fresh = branches.split_body(name, split, separate, body)
        cp.require(fresh and len(fresh[0]) == len(body[0]), "missing split caller")
        body, fresh, callbacks = local_branches.split_callbacks(name, body, fresh, entries, (image,), split,
                                                               mapping, maps)
        body, uses = corpus_locals.rewrite(body, bases)
        fresh, others = corpus_locals.rewrite(fresh, bases)
        override = {}
        if imports and name in imports:
            for target, category in imports[name].items():
                cp.require(target not in entries and all(target in m.imports for m in modules) and
                           all((("external", target, -8),) in part[1].values() for part in (body, fresh)),
                           "missing imported call")
                override[target] = {imported_entry(image, symbols, target, category)}
        cp.require(uses == others and (uses or callbacks or override), "different or unused bindings")
        labels = {bases[k][0] for k in uses} | {p["target"] for p in callbacks}
        labels.update(override)
        span = image.spans[name]
        addresses = ChainMap(override, private, image.addresses)
        old, new = [driver.compare_body(image.data, image.origin, span, item, addresses)
                    for item in (body, fresh)]
        cp.require(new["status"] == "agree" and
                   all(labels <= set(rec.get("checked_targets", ())) for rec in (old, new)),
                   f"unproved overlay caller {name}: {old['status']}/{new['status']}")
        proof = verify_calls(name, body, fresh, entries, image, old, mapping, maps, split)
        records[name] = dict(stock=span, ordinary=old, split=new, calls=proof, callbacks=callbacks,
                             data=sorted(uses))
        for label in sorted(labels.intersection(override.keys() | private.keys())):
            chosen, = addresses[label]
            alternatives = sorted((image.addresses.get(label, set()) | {chosen+4})-{chosen})
            for value in alternatives:
                wrong = ChainMap({label: {value}}, addresses)
                cp.require(driver.compare_body(image.data, image.origin, span, fresh, wrong)["status"] != "agree",
                           "incorrect alternative accepted")
            records[name].setdefault("private", {})[label] = dict(address=chosen, rejected=alternatives)
    return dict(data=evidence, callers=records)


def replay(dev, spec, inputs, attachments):
    name = identifier(spec["overlay"])
    report = overlay_trial.run(dev, name, check=True)
    src = spec["source"]
    path = dev.reports/"overlays"/name/"proof.json"
    cp.checked_file(path, spec["proof_sha256"])
    inputs["overlays/"+name+"/proof.json"] = build.digest(path)
    cp.require([report["recipe"]["run"]] == spec["controls"] and report["repeated_builds"] == 2,
               "different overlay parent")
    units = [u["source"] for u in report["recipe"]["units"]]
    cp.require(units.count(src) == 1, "incorrect source owner")
    index = units.index(src)
    paths = [Path(report["archive"])/f"{index}-candidate{suffix}.o" for suffix in ("", "-split")]
    for obj in paths:
        cp.checked_file(obj, report["artifacts"][obj.name])
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, symbols = cp.builtins.symbol_table(data)
    image = cp.Image(data, (origin, symbols))
    names = spec["callers"]
    cp.require(names and len(names) == len(set(names)), "missing or duplicate caller")
    result = inspect(image, paths, spec["tables"], names, symbols=symbols, sections=spec.get("sections"),
                     imports=spec.get("imports"))
    attachments["bindings.json"] = json.dumps(result, sort_keys=True, indent=2)+"\n"
    inputs["bindings.json"] = sha256(attachments["bindings.json"].encode()).hexdigest()
    return {n: dict(stock=rec["stock"], source=src) for n, rec in result["callers"].items()}

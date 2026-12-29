"""Resolve a repeated read-only string table after a verified, unique anchor."""
from collections import ChainMap, Counter
from elftools.elf.elffile import ELFFile

from . import kernel_trial


def isolated_pair(path, entries):
    """Reject aliases and interior labels even when layout() omitted them."""
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        matches = [(i, sec) for i, sec in enumerate(elf.iter_sections()) if sec.name == ".rodata"]
        if len(matches) != 1:
            return False
        sid, sec = matches[0]
        if sec["sh_type"] != "SHT_PROGBITS" or sec["sh_flags"] != 2:
            return False
        objects = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                   if s["st_shndx"] == sid and s["st_info"]["type"] != "STT_SECTION"
                   and not (s.name == "$d" and s["st_info"]["type"] == "STT_NOTYPE"
                            and s["st_info"]["bind"] == "STB_LOCAL" and not s["st_size"]
                            and not s["st_value"])]
        return len(objects) == 2 and all(
            s["st_info"]["type"] == "STT_OBJECT" and s["st_info"]["bind"] == "STB_LOCAL"
            and entries.get((".rodata", 0, s["st_value"])) == (s.name, s["st_size"]) for s in objects)


def adjacent(module, entries, tables, table, buf, origin, addresses):
    """Use ELF layout and the stock table labels before inspecting any caller.

    Only accept an entire contiguous pair. The first table was independently
    checked, and every pointer in the second must resolve to a C string.
    """
    raw, refs = module.sections.get(".rodata", (b"", {}))
    if not raw or ".rodata#1" in module.sections:
        return {}
    starts = Counter(pos for pos, _, _ in table)
    bounds = {(name, pos+origin): end-pos
              for (pos, kind, name), (end, _, _) in zip(table, table[1:])
              if kind in "rR" and starts[pos] == 1 and end > pos}
    result = {}
    for (section, which, offset), (anchor, size) in entries.items():
        if section != ".rodata" or which or offset or size <= 0 or size % 4:
            continue
        if tables.get(anchor, {}).get("status") != "agree" or len(addresses.get(anchor, ())) != 1:
            continue
        start, = addresses[anchor]
        target = (section, 0, size)
        if target not in entries or bounds.get((anchor, start)) != size:
            continue
        name, length = entries[target]
        site = start+size
        if (length < 8 or length % 4 or size+length != len(raw) or
                tables.get(name, {}).get("status") != "ambiguous" or
                name.startswith(".L") or len(addresses.get(name, ())) < 2 or
                site not in addresses[name] or bounds.get((name, site)) != length or
                not origin <= start < site < site+length <= origin+len(buf)):
            continue
        if sum(s == section for s, _, _ in entries) != 2:
            continue
        if set(refs) != {(p, 2) for p in range(size, size+length, 4)}:
            continue
        if not all(len(v) == 1 and v[0][0] == "string" for v in refs.values()):
            continue
        # Scope only this ET_REL location, never all uses of the name.
        private = ChainMap({name: {site}}, addresses)
        meta = dict(tables={anchor: size, name: length})
        checks = kernel_trial.compare_tables(module, entries, meta, buf, origin, private)
        if all(r["status"] == "agree" for r in checks.values()):
            result[target] = dict(checks[name], anchor=anchor, anchor_address=start, address=site,
                                  anchor_size=size, name=name)
    return result


def compare(module, entries, tables, meta, buf, origin, table, addresses, selected):
    proofs = adjacent(module, entries, tables, table, buf, origin, addresses)
    if not proofs:
        return {}, {}
    aliases, local, extra, evidence = {}, {}, {}, {}
    for loc, proof in proofs.items():
        name = proof["name"]
        alias = "\0rodata:" + name
        aliases[loc] = (alias, proof["size"])
        local[alias] = {proof["address"]}
        extra[alias] = proof
        evidence[name] = proof
    rows = kernel_trial.compare_functions(module, entries | aliases, tables | extra, meta,
                                          buf, origin, ChainMap(local, addresses), selected)
    for row in rows.values():
        if "checked_targets" in row:
            row["checked_targets"] = [label.removeprefix("\0rodata:") for label in row["checked_targets"]]
    return evidence, rows


def retry(path, result, data, origin, table, addresses, spans):
    """Apply the extra proof only to the selected unit and retain all ordinary checks."""
    from .elfmod import Module
    entries = kernel_trial.layout(path)
    if not isolated_pair(path, entries):
        return
    module = Module(path, named_arm_calls=True)
    selected = {name: spans[name] for _, name in module.functions if "offset" in spans.get(name, {})}
    tables = result["tables"]
    meta = dict(tables={n: v["size"] for n, v in tables.items() if v["status"] == "agree"},
                state_symbols=[], external_callbacks=sorted(module.imports),
                verified_bss_bases=result["bss_bases"])
    proofs, candidates = compare(module, entries, tables, meta, data, origin, table, addresses, selected)
    tables.update(proofs)
    for name, row in candidates.items():
        if name in selected and row["status"] == "agree":
            result["functions"][name] = row

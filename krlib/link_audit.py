"""Independent control comparisons and ARM data-reference leads for a linked trial."""
from bisect import bisect_right
from collections import Counter, defaultdict
from copy import copy
from difflib import SequenceMatcher
import json
from pathlib import Path
import re
import struct

from . import build, builtins, kernel_trial, linked, native, stock
from .config import ConfigError
from .elfmod import Module


def references(data, origin, table, globals_):
    """Find contiguous A32 MOVW/MOVT data flow and aligned literal references.

    These are static leads only. A missing hit cannot exclude another addressing mode.
    """
    try:
        import capstone
        from capstone import arm
    except ImportError:
        raise ConfigError("global references need capstone")
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    cs.detail = True
    offsets = [p for p, _, _ in table]
    results = {}
    for name in globals_:
        found = [origin+p for p, k, s in table if s == name and k in "dDbBrR"]
        if len(found) != 1:
            results[name] = dict(status="ambiguous" if found else "missing")
            continue
        addr = found[0]
        refs = []
        # Match the exact unconditional low half in any general register.
        low = 0xe3000000 | ((addr & 0xf000) << 4) | (addr & 0xfff)
        for reg in range(15):
            for match in re.finditer(re.escape(struct.pack("<I", low | (reg << 12))), data):
                pos = match.start()
                idx = bisect_right(offsets, pos)-1
                if pos % 4 or idx < 0 or idx+1 >= len(table) or table[idx][1] not in "TtWw":
                    continue
                base, _, owner = table[idx]
                stop = min(pos+64, offsets[idx+1])
                target, record = None, None
                for ins in cs.disasm(data[pos:stop], origin+pos):
                    ops = ins.operands
                    if ins.address == origin+pos:
                        if ins.mnemonic != "movw" or len(ops) != 2:
                            break
                        target = ops[0].reg
                        continue
                    if ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL):
                        break
                    if record is None and ins.mnemonic == "movt" and ops[0].reg == target:
                        if ops[1].imm != addr >> 16:
                            break
                        record = dict(owner=owner, offset=pos-base, high_offset=ins.address-origin-base, kind="address")
                        refs.append(record)
                        continue
                    if (record and ins.mnemonic in ("ldr", "str") and len(ops) == 2 and
                            ops[1].type == arm.ARM_OP_MEM and ops[1].mem.base == target
                            and not ops[1].mem.index and not ops[1].mem.disp and not ins.writeback):
                        record.update(kind="read" if ins.mnemonic == "ldr" else "write", access=ins.address-origin-base)
                        break
                    if target in ins.regs_access()[1]:
                        break
        for match in re.finditer(re.escape(struct.pack("<I", addr)), data):
            pos = match.start()
            idx = bisect_right(offsets, pos)-1
            if idx >= 0 and pos % 4 == 0 and table[idx][1] in "DdRr":
                refs.append(dict(owner=table[idx][2], offset=pos-offsets[idx], kind="pointer"))
        results[name] = dict(status="observed", address=addr, references=sorted(refs, key=lambda x: (x["owner"], x["offset"])))
    return results


def registrations(data, origin, table):
    """Find named initcalls with direct ARM branches to driver registration APIs.

    This is a discovery pass. Wrappers and indirect calls can hide registrations.
    A literal pool can also resemble a branch. Follow up with the driver inspection.
    """
    labels, entries, unique, services = defaultdict(list), defaultdict(list), Counter(), defaultdict(list)
    for i, (pos, kind, name) in enumerate(table):
        if name.startswith("__initcall"):
            labels[name].append(pos)
        if kind in "tTwW":
            unique[name] += 1
            entries[origin+pos].append((i, name))
            if re.fullmatch(r"(?:\w+_)?(?:register_drivers?|driver_register)", name):
                services[origin+pos].append(name)
    bounds = [labels[n] for n in ("__initcall_start", "__initcall_end")]
    if any(len(v) != 1 for v in bounds):
        return dict(status="unresolved")
    start, stop = (v[0] for v in bounds)
    if not 0 <= start < stop <= len(data) or start % 4 or stop % 4:
        return dict(status="unresolved")
    calls = {}
    for label, offsets in labels.items():
        if not label.startswith("__initcall_") or len(offsets) != 1:
            continue
        pos = offsets[0]
        if not start <= pos <= stop-4 or pos % 4:
            continue
        pointer, = struct.unpack_from("<I", data, pos)
        candidates = [(i, name) for i, name in entries.get(pointer, ())
                      if unique[name] == 1 and label.startswith("__initcall_"+name)]
        if len(candidates) != 1:
            continue
        index, name = candidates[0]
        if not re.fullmatch(r"(?:early|rootfs|[0-7]s?)", label[len("__initcall_"+name):]):
            continue
        begin = pointer-origin
        end = next((table[j][0] for j in range(index+1, len(table)) if table[j][0] > begin), None)
        if end is None or not 0 <= begin < end <= len(data) or begin % 4 or end % 4:
            continue
        targets = []
        for off in range(begin, end, 4):
            word, = struct.unpack_from("<I", data, off)
            if word >> 28 == 15 or (word >> 25) & 7 != 5:
                continue
            displacement = ((word & 0x7fffff)-(word & 0x800000))*4
            address = origin+off+8+displacement
            names = services.get(address, ())
            if len(names) == 1 and unique[names[0]] == 1:
                targets.append(dict(api=names[0], offset=off-begin, kind="call" if word & (1 << 24) else "branch"))
        if targets:
            calls[name] = dict(slot=label, targets=targets)
    return dict(status="observed", calls=calls)


def registration_changes(left, right):
    if any(item["status"] != "observed" for item in (left, right)):
        return dict(status="unresolved")
    a, b = left["calls"], right["calls"]
    changes = {}
    for name in sorted(a.keys() & b.keys()):
        before, after = ([record["api"] for record in item[name]["targets"]] for item in (a, b))
        if before != after:
            changes[name] = dict(stock=before, linked=after)
    return dict(status="observed", changed=changes, stock_only=sorted(a.keys()-b.keys()),
                linked_only=sorted(b.keys()-a.keys()))


def device_initcalls(data, origin, table):
    """Read all level-six slots, including the sync subsection, without dropping holes."""
    bounds, labels, targets = defaultdict(list), defaultdict(list), defaultdict(list)
    for pos, kind, name in table:
        if name in ("__initcall6_start", "__initcall7_start"):
            bounds[name].append(pos)
        elif name.startswith("__initcall_"):
            labels[pos].append(name)
        elif kind in "tTwW":
            targets[origin+pos].append(name)
    if len(bounds) != 2 or any(len(v) != 1 for v in bounds.values()):
        return dict(status="unresolved")
    start, stop = bounds["__initcall6_start"][0], bounds["__initcall7_start"][0]
    if not 0 <= start < stop <= len(data) or start % 4 or stop % 4:
        return dict(status="unresolved")
    order, issues = [], []
    for index, pos in enumerate(range(start, stop, 4)):
        pointer, = struct.unpack_from("<I", data, pos)
        names = labels[pos]
        order.append(names[0] if len(names) == 1 else None)
        valid = ["__initcall_"+name+suffix for name in targets[pointer] for suffix in ("6", "6s")]
        if len(names) != 1 or names[0] not in valid:
            issues.append(dict(index=index, labels=names, pointer=pointer, targets=targets[pointer]))
    return dict(status="observed", start=start, stop=stop, order=order, unresolved=issues)


def compare_order(stock_order, trial_order):
    if any("order" not in item for item in (stock_order, trial_order)):
        return dict(status="unresolved")
    a, b = stock_order["order"], trial_order["order"]
    changes = [dict(stock_index=i, linked_index=k, stock=a[i:j], linked=b[k:l])
               for op, i, j, k, l in SequenceMatcher(None, a, b, autojunk=False).get_opcodes() if op != "equal"]
    status = "different" if changes else "unresolved" if stock_order["unresolved"] or trial_order["unresolved"] else "agree"
    return dict(status=status, changes=changes, stock_count=len(a), linked_count=len(b))


def imported_objects(out, manifest):
    objects = {}
    for base, item in manifest.get("imports", {}).items():
        for name in item["files"]:
            if not name.endswith(".c"):
                continue
            src = native.relative(base+"/"+name)
            obj = str(Path(src).with_suffix(".o"))
            if obj not in manifest["artifacts"]:
                raise ConfigError(f"missing imported object for {src}")
            objects[src] = out/obj
    return objects


def bss_bases(obj, entries, tables, unique):
    """Resolve only named, unaliased NOBITS object starts. No inference about fields."""
    from elftools.elf.elffile import ELFFile
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        section = elf.get_section_by_name(".bss")
        if section is None or section["sh_type"] != "SHT_NOBITS":
            return []
        return sorted(name for (sec, _, offset), (name, length) in entries.items()
                      if sec == ".bss" and name in unique and 0 <= offset < offset+length <= section["sh_size"]
                      and tables.get(name) == dict(status="bss-extent", size=length))


def imported_functions(buf, origin, addresses, table, objects, *, check_bss=False):
    if not objects:
        return {}
    spans = builtins.text_spans(buf, None, table)
    if check_bss:
        labels = Counter(name for _, _, name in table)
        starts = Counter(off for off, _, _ in table)
        unique = {name for off, kind, name in table if kind in "Bb" and starts[off] == labels[name] == 1}
    data_spans = defaultdict(list)
    for (off, kind, label), (end, _, _) in zip(table, table[1:]):
        if kind in "DdRrBb" and end > off:
            data_spans[label].append((kind.lower(), end-off))
    results = {}
    for src, obj in objects.items():
        module = Module(obj, named_arm_calls=True)
        entries = kernel_trial.layout(obj)
        tables, exact, states = {}, {}, []
        for (section, _, _), (name, length) in entries.items():
            kind = {".rodata": "r", ".data": "d", ".bss": "b"}.get(section)
            if not kind or name.startswith(".L"):
                continue
            locations = data_spans.get(name, [])
            if len(locations) != 1 or len(addresses.get(name, [])) != 1:
                tables[name] = dict(status="ambiguous" if locations else "missing")
            elif locations[0] != (kind, length):
                tables[name] = dict(status="extent-diff", image=locations[0], section=section, size=length)
            elif kind == "b":
                tables[name] = dict(status="bss-extent", size=length)
                if length == 4:
                    states.append(name)
            else:
                exact[name] = length
        meta = dict(tables=exact, state_symbols=states, external_callbacks=sorted(module.imports))
        if check_bss:
            meta.update(state_symbols=[], verified_bss_bases=bss_bases(obj, entries, tables, unique))
        if exact:
            tables.update(kernel_trial.compare_tables(module, entries, meta, buf, origin, addresses))
        selected = {n: spans.get(n, dict(reason="missing")) for _, n in module.functions}
        comparisons = kernel_trial.compare_functions(module, entries, tables, meta, buf, origin, addresses, selected)
        for name, span in selected.items():
            if "reason" in span:
                comparisons[name] = dict(status=span["reason"])
        results[src] = dict(functions=comparisons, tables=tables)
        if check_bss:
            results[src]["bss_bases"] = meta["verified_bss_bases"]
    return results


def compare_imports(left, right, category):
    counts = Counter()
    matches = []
    if left.keys() != right.keys():
        raise ConfigError("imported object coverage changed")
    for source, items in left.items():
        rows = items[category]
        if rows.keys() != right[source][category].keys():
            raise ConfigError("imported comparison coverage changed")
        for name, row in rows.items():
            stock_status = row["status"]
            trial_status = right[source][category][name]["status"]
            counts[stock_status+"/"+trial_status] += 1
            if stock_status == trial_status == "agree":
                matches.append(dict(source=source, symbol=name, size=row["size"]))
    return dict(total=sum(counts.values()), counts=dict(counts), matches=matches)


def inspect(buf, cfg, out, manifest, unresolved):
    origin, table = builtins.symbol_table(buf)
    addresses = defaultdict(set)
    for pos, _, name in table:
        addresses[name].add(pos+origin)
    controls = {}
    for entry in cfg.get("control", []):
        src = native.relative(entry["source"])
        obj = str(Path(src).with_suffix(".o"))
        if src not in manifest["edits"] or obj not in manifest["artifacts"]:
            raise ConfigError(f"control source missing from linked build: {src}")
        spans = builtins.text_spans(buf, entry["functions"], table)
        for name in entry["functions"]:
            spans.setdefault(name, dict(reason="missing"))
        controls[src] = kernel_trial.compare(out/obj, dict(tables=entry["tables"]), buf, origin, addresses, spans)
    return dict(controls=controls, globals=references(buf, origin, table, cfg.get("globals", [])),
                device_initcalls=device_initcalls(buf, origin, table),
                registrations=registrations(buf, origin, table),
                imported=imported_functions(buf, origin, addresses, table, imported_objects(out, manifest)),
                unresolved_names_in_kallsyms={name: sorted(addresses[name]) for name in unresolved})


def versions(dev, out, rows, parsed, previous=()):
    other = copy(dev)
    other.out = out
    base, _ = stock.symvers(other)
    vendor, conflicts = stock.vendor_exports(rows, parsed, base)
    counts, issues = stock.audit(rows, parsed, base, vendor)
    resolved = [dict(file=row["file"], symbol=row["symbol"], previous=row["built"], matched=row["stock"])
                for row in previous if row["result"] == "mismatch" and
                base.get(row["symbol"]) == int(row["stock"], 16)]
    return dict(counts={group+"."+kind: n for (group, kind), n in counts.items()}, issues=issues,
                resolved_base_versions=resolved,
                conflicts=conflicts, module_layout=base.get("module_layout"), symvers_sha256=build.digest(out/"Module.symvers"))


def audit(dev, run, check=False):
    cfg, manifest, out, data = linked.artifacts(dev, run)
    rows, parsed, _ = stock.inventory(dev)
    before = versions(dev, dev.out, rows, parsed)
    after = versions(dev, out, rows, parsed, before["issues"])
    names = {row["symbol"] for row in after["issues"] if row["result"] == "unresolved"}
    stock_info, _ = stock.kernel_facts(dev.stock_kernel)
    trial_info, _ = stock.kernel_facts(out/"arch/arm/boot/zImage")
    result = dict(run=run, inputs=manifest, baseline=before, trial=after, hardware="never booted",
                  modules={row["file"]: row["sha256"] for row in rows}, stock_info=stock_info, trial_info=trial_info,
                  config_drift=sorted(stock.options(stock.config_bytes(dev)) ^ stock.options((out/".config").read_bytes())),
                  stock=inspect(stock.kernel_bytes(dev.stock_kernel), cfg, out, manifest, names),
                  linked=inspect(data, cfg, out, manifest, names),
                  scope="Diagnostic only. Control tables cover declared prefixes. Global references are static leads.")
    result["initcall_comparison"] = compare_order(result["stock"]["device_initcalls"], result["linked"]["device_initcalls"])
    result["registration_changes"] = registration_changes(result["stock"]["registrations"], result["linked"]["registrations"])
    result["import_comparison"] = {category: compare_imports(result["stock"]["imported"], result["linked"]["imported"], category)
                                   for category in ("functions", "tables")}
    dest = dev.reports/"linked"/run/"audit.json"
    serialized = json.dumps(result, sort_keys=True, indent=2)+"\n"
    if check:
        if not dest.is_file() or dest.read_text() != serialized:
            raise ConfigError(f"linked audit replay differs from {dest}")
    else:
        build.put(dest, serialized)
    print(dest, after["counts"], len(result["config_drift"]), "config lines differ")
    return result

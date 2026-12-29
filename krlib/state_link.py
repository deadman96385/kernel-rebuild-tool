"""A32 donor BSS placement proof using an actual partial link and stock accesses."""
from collections import Counter, defaultdict
from pathlib import Path
import struct
import subprocess

from elftools.elf.elffile import ELFFile

from . import build, driver, kernel_trial
from .config import ConfigError
from .elfmod import Module


def section(obj):
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        sections = [(i, s) for i, s in enumerate(elf.iter_sections()) if s.name == ".bss"]
        if len(sections) != 1 or sections[0][1]["sh_type"] != "SHT_NOBITS":
            raise ConfigError(f"expected one NOBITS .bss in {obj}")
        idx, sec = sections[0]
        entries = []
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_shndx"] != idx or sym["st_info"]["type"] == "STT_SECTION":
                continue
            if (sym.name == "$d" and sym["st_info"]["type"] == "STT_NOTYPE"
                    and sym["st_info"]["bind"] == "STB_LOCAL" and not sym["st_size"]):
                continue  # ARM data mapping symbol
            if not sym.name or not sym["st_size"] or sym["st_info"]["type"] != "STT_OBJECT":
                raise ConfigError("ambiguous BSS entry")
            entries.append((sym["st_value"], sym.name, sym["st_size"]))
        return sec["sh_addralign"], sec["sh_size"], sorted(entries)


def placement(inputs, combined, table, origin, *, neighbor=None):
    """Require every object, relative offset, alignment gap and both boundaries."""
    cursor, expected, sources, boundaries = 0, [], {}, {}
    for src, (align, length, fields) in inputs.items():
        if not align or not fields or fields[0][0] != 0:
            raise ConfigError("unbounded BSS input")
        cursor = (cursor+align-1)//align*align
        boundaries[cursor] = align
        end = 0
        for pos, name, size in fields:
            if name in sources or size <= 0 or pos < end or pos+size > length:
                raise ConfigError("duplicate or overlapping BSS entry")
            expected.append((cursor+pos, name, size))
            sources[name] = src
            end = pos+size
        if end != length:
            raise ConfigError("unknown end of BSS input")
        cursor += length
    alignment, size, actual = combined
    count = len(expected)
    if neighbor is not None:
        align, extent, fields = neighbor
        if (not fields or fields[0][0] != 0 or align != 4 or extent <= 0
                or fields[-1][0]+fields[-1][2] != extent):
            raise ConfigError("unbounded neighboring BSS object")
        cursor = (cursor+align-1)//align*align
        boundaries[cursor] = align
        end = 0
        for pos, name, length in fields:
            if pos < end or length <= 0 or name in sources:
                raise ConfigError("invalid neighboring BSS entry")
            end = pos+length
            expected.append((cursor+pos, name, length))
        cursor += extent
    if len(inputs) < 2 or expected != actual or cursor != size or not alignment:
        raise ConfigError("linked BSS placement differs from inputs")
    labels = Counter(name for _, _, name in table)
    starts = Counter(off for off, _, _ in table)
    first = [i for i, (_, _, n) in enumerate(table) if n == actual[0][1]]
    if len(first) != 1 or first[0]+len(actual) >= len(table):
        raise ConfigError("missing or ambiguous stock BSS boundary")
    index = first[0]
    base = table[index][0]
    if (base+origin) % alignment or (neighbor is None and table[index+len(actual)][0] != base+size):
        raise ConfigError("stock BSS range differs")
    if neighbor is not None:
        # Match every name and position in the independent following object.
        # Its private symbols can recur elsewhere and never become resolved bases.
        for j in range(count, len(actual)):
            pos, name, length = actual[j]
            off, kind, label = table[index+j]
            if (kind not in "bB" or label != name or off != base+pos or starts[off] != 1
                    or (j == count and labels[name] != 1) or table[index+j+1][0] < off+length
                    or (origin+off) % boundaries.get(pos, 1)):
                raise ConfigError(f"neighboring BSS mismatch at {name}")
    rows = {}
    for j, (pos, name, length) in enumerate(actual[:count]):
        off, kind, label = table[index+j]
        if (name != label or kind not in "bB" or starts[off] != 1 or labels[name] != 1 or off != base+pos
                or (off+origin) % boundaries.get(pos, 1)):
            raise ConfigError(f"stock BSS symbol differs: {name}")
        distance = table[index+j+1][0]-off
        gap = distance-length
        if gap:
            next_size = actual[j+1][2]
            # A hole is only explained when the immediate successor needs natural
            # word alignment and no additional space remains.
            aligned_input = neighbor is not None and boundaries.get(pos+distance) == 4
            if not (0 < gap < 4 and (next_size % 4 == 0 or aligned_input) and (off+origin+distance) % 4 == 0):
                raise ConfigError("unexplained BSS interval")
        rows[name] = dict(source=sources[name], offset=pos, address=origin+off, size=length,
                          next_symbol_distance=distance, alignment_gap=gap)
    return rows


def mov_imm(word):
    return (word & 0xfff) | ((word >> 4) & 0xf000)


def accesses(data, origin, spans, addresses, records):
    """Recognize byte reads and writes, and fixed-size zero initialization in stock."""
    hits = defaultdict(list)
    targets = {r["address"]: n for n, r in records.items() if r["alignment_gap"]}
    for caller, span in spans.items():
        if "offset" not in span or span["size"] % 4:
            continue
        start = span["offset"]
        code = data[start:start+span["size"]]
        words = [x for x, in struct.iter_unpack("<I", code)]
        for i, low in enumerate(words):
            if low >> 20 != 0xe30:
                continue
            reg = (low >> 12) & 15
            if reg >= 13:
                continue
            for j in (i+1, i+2):
                if j+1 >= len(words) or (words[j] & 0xfff0f000) != (0xe3400000 | (reg << 12)):
                    continue
                address = mov_imm(low) | (mov_imm(words[j]) << 16)
                name = targets.get(address)
                if not name:
                    continue
                inst = words[j+1]
                # movw r0, lo; mov r1, size; movt r0, hi; bl __memzero
                if (reg == 0 and j == i+2 and words[i+1] >> 8 == 0xe3a010 and inst >> 24 == 0xeb
                        and words[i+1] & 255 == records[name]["size"]):
                    target = origin+start+4*(j+1)+8+((inst & 0x7fffff)-(inst & 0x800000))*4
                    if addresses.get("__memzero") == {target}:
                        hits[name].append(dict(function=caller, offset=i*4, kind="zero", size=words[i+1] & 255))
                if records[name]["size"] != 1:
                    continue
                # Allow just an intervening CMP or MOV-immediate to a different register.
                if j == i+2 and words[i+1] & 0xfff0f000 != 0xe3500000:
                    continue
                k = j+1
                if inst >> 20 == 0xe3a and (inst >> 12) & 15 not in (reg, 15):
                    k += 1
                if k < len(words) and (words[k] & 0xffef0fff) == (0xe5c00000 | (reg << 16)):
                    hits[name].append(dict(function=caller, offset=k*4, kind="read" if words[k] & (1 << 20)
                                           else "write", size=1))
    for name in targets.values():
        kinds = {h["kind"] for h in hits[name]}
        if "zero" not in kinds and not {"read", "write"} <= kinds:
            raise ConfigError(f"missing stock access width for {name}")
    return dict(hits)


def compare_linked(obj, records, units, spans, data, origin, addresses, *, source=None, imports=None):
    """Compare whole functions after binding only independently placed bases."""
    module = Module(obj, named_arm_calls=True)
    entries = kernel_trial.layout(obj)
    bodies = module.bodies()
    names = Counter(n for _, n in bodies)
    owners = defaultdict(list)
    for src, unit in units.items():
        for name in unit["functions"]:
            owners[name].append(src)
    resolved = {}
    for (_, name), body in bodies.items():
        if names[name] != 1 or len(owners[name]) != 1 or not body or "offset" not in spans.get(name, {}):
            continue
        src, = owners[name]
        if source is not None and source != src:
            continue
        unit = units[src]
        previous = unit["functions"][name]
        if previous["status"] != "unresolved":
            continue
        code, refs = body
        bound, gaps = {}, set()
        for key, targets in refs.items():
            if key[1] in (43, 44) and len(targets) == 1 and targets[0] in entries:
                sec, _, pos = targets[0]
                label, size = entries[targets[0]]
                state = records.get(label)
                location = "offset" if source is None else "unit_offset"
                imported = (source is None and imports is not None and
                            imports.get((src, name, key)) == label)
                if (sec == ".bss" and state and state["size"] == size and state[location] == pos
                        and (state["source"] == src or imported) and addresses.get(label) == {state["address"]}):
                    if state["alignment_gap"]:
                        gaps.add(label)
                    targets = (("external", label, 0),)
                elif sec in (".data", ".rodata") and unit["tables"].get(label, {}).get("status") == "agree":
                    targets = (("external", label, 0),)
            if source is not None and imports is not None:
                label = imports.get((src, name, key))
                if label in records and records[label]["alignment_gap"]:
                    gaps.add(label)
            bound[key] = targets
        if gaps:
            check = driver.compare_body(data, origin, spans[name], (code, bound), addresses)
            resolved[name] = dict(states=sorted(gaps), comparison=check)
    return resolved


def reconcile(linked, separate, units, evidence):
    """Only credit agreement in both builds. Require agreeing width witnesses."""
    candidates = {name for name, item in linked.items() if item == separate.get(name)
                  and item["comparison"]["status"] == "agree"}
    for state, hits in evidence.items():
        kinds = {hit["kind"] for hit in hits if hit["function"] in candidates
                 and state in linked[hit["function"]]["states"]}
        if "zero" not in kinds and not {"read", "write"} <= kinds:
            raise ConfigError(f"no matching functions establish width for {state}")
    for unit in units.values():
        for name in candidates.intersection(unit["functions"]):
            row = linked[name]
            previous = unit["functions"][name]
            unit["functions"][name] = dict(**row["comparison"], original=previous, linked_bss=row["states"])


def verify(cfg, objects, units, spans, data, origin, table, addresses):
    linker = Path(cfg["linker"])
    sources = cfg["units"]
    if not linker.is_absolute() or not linker.is_file() or build.digest(linker) != cfg["sha256"]:
        raise ConfigError("pin the ARM linker and its digest")
    if len(set(sources)) != len(sources) or not set(sources) <= objects.keys() or len(sources) < 2:
        raise ConfigError("expected distinct built sources in BSS link order")
    inputs = {src: section(objects[src]) for src in sources}
    # Use the disposable first-build directory. The link is evidence only.
    from tempfile import TemporaryDirectory
    with TemporaryDirectory(dir=objects[sources[0]].parent) as folder:
        outputs = [Path(folder)/name for name in ("one.o", "two.o")]
        for out in outputs:
            subprocess.run([linker, "-r", "-o", out, *(objects[s] for s in sources)], check=True)
        if outputs[0].read_bytes() != outputs[1].read_bytes():
            raise ConfigError("BSS partial link did not reproduce")
        records = placement(inputs, section(outputs[0]), table, origin)
        for _, _, fields in inputs.values():
            for offset, name, _ in fields:
                records[name]["unit_offset"] = offset
        evidence = accesses(data, origin, spans, addresses, records)
        linked = compare_linked(outputs[0], records, units, spans, data, origin, addresses)
        separate = {}
        for src in sources:
            separate.update(compare_linked(objects[src], records, units, spans, data, origin, addresses, source=src))
        reconcile(linked, separate, units, evidence)
        return dict(sha256=build.digest(outputs[0]), records=records, accesses=evidence,
                    functions=linked, separate=separate)

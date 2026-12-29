"""Bind repeated Clang byte literals through exact, independently owned A32 references."""
from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import re
import struct

from elftools.elf.elffile import ELFFile

from . import module_locals


_SECTIONS = {".rodata": (2, 0), ".rodata.cst4": (18, 4)}
_NAME = re.compile(r"\.L\.str\.\d+", re.ASCII)


def references(sections, symbols):
    """Enumerate all allocated incoming references, including sections skipped by module reporting."""
    incoming, outgoing = defaultdict(list), defaultdict(list)
    occupied = defaultdict(set)
    for rel in sections:
        if rel["sh_type"] not in ("SHT_REL", "SHT_RELA"):
            continue
        source = sections[rel["sh_info"]]
        if not source["sh_flags"] & 2:
            continue
        if rel["sh_type"] != "SHT_REL" or sections[rel["sh_link"]].name != ".symtab":
            return
        raw, entries = source.data(), rel.data()
        if len(entries) % 8:
            return
        for pos, info in struct.iter_unpack("<II", entries):
            if (info >> 8 >= len(symbols) or pos+4 > len(raw)
                    or source.name == ".text" and pos in occupied[rel["sh_info"]]):
                return
            occupied[rel["sh_info"]].add(pos)
            if source.name in _SECTIONS:
                outgoing[source.name].append(pos)
            sym = symbols[info >> 8]
            idx, kind = sym["st_shndx"], info & 255
            if not isinstance(idx, int) or sections[idx].name not in _SECTIONS:
                continue
            word, = struct.unpack_from("<I", raw, pos)
            address = sym["st_value"]
            if kind == 2:
                address = (address+word) & 0xffffffff
            elif (kind not in (43, 44) or word & 0x0fff0fff != {43: 0x03000000, 44: 0x03400000}[kind]
                  or sym["st_info"]["type"] != "STT_OBJECT" or (_NAME.fullmatch(sym.name) and sym["st_info"]["bind"] != "STB_LOCAL")):
                # An unknown bias could name the interior of any candidate.
                return
            incoming[sections[idx].name, address].append((source.name, pos, kind, sym.name, word))
    return incoming, outgoing


def callers(index, item, sites, owners):
    """Require every site to be one half of a complete, direct, same-register MOVW/MOVT pair."""
    uses = defaultdict(list)
    paths = set()
    marks = index.positions[".text"]
    for section, pos, kind, target, word in sites:
        if (section != ".text" or pos % 4 or kind not in (43, 44) or target != item.name
                or word >> 28 != 14 or (word >> 12) & 15 >= 13
                or index.locals.uses.get((section, pos, kind)) != (item.section, item.start, item.name, item.size)):
            return
        i = bisect_right(marks, pos)-1
        if (i < 0 or marks[i] % 4 or index.marks[section][marks[i]] != {"$a"}
                or i+1 < len(marks) and marks[i+1] < pos+4):
            return
        identity = index.identity(section, pos)
        if not identity:
            return
        name, size, off = identity
        key = section, name
        sources = owners.get(key, [])
        if (len(sources) != 1 or off % 4 or size % 4 or not 0 <= off <= size-4 or not index.bodies.get(key)
                or len(index.bodies[key][0]) != size
                or index.bodies[key][0][off:off+4] != struct.pack("<I", word)
                or index.branch(section, pos-off) != name
                or sum(lo <= pos < hi for lo, hi in index.locals.intervals[section]) != 1
                or index.bodies[key][1].get((off, kind)) != ((item.section, 0, item.start),)):
            return
        paths.add(sources[0])
        uses[name, size].append((off, kind, (word >> 12) & 15))
    if len(paths) != 1:
        return
    source, = paths
    if not source.endswith(".c"):
        return
    pairs = []
    for (name, size), entries in sorted(uses.items()):
        pending = {}
        for offset, kind, reg in sorted(entries):
            if kind == 43 and reg not in pending:
                pending[reg] = offset
            elif kind == 44 and reg in pending and offset > pending[reg]:
                pairs.append(dict(caller=name, size=size, register=reg, movw=pending.pop(reg), movt=offset))
            else:
                return
        if pending:
            return
    return source, pairs


def collect(index, path, owners, *, trial):
    """Find isolated, nonwritable local objects, never infer either size from its neighbors."""
    with Path(path).open("rb") as f:
        elf = ELFFile(f)
        sections = list(elf.iter_sections())
        counts = Counter(s.name for s in sections)
        if (not elf.little_endian or elf.elfclass != 32 or elf["e_machine"] != "EM_ARM"
                or elf["e_type"] != "ET_REL" or counts[".symtab"] != 1 or counts[".text"] != 1
                or ".text" not in index.exec):
            return {}
        symbols = list(elf.get_section_by_name(".symtab").iter_symbols())
        refs = references(sections, symbols)
        if not refs:
            return {}
        incoming, outgoing = refs
        candidates, unit = [], ""
        for sym in symbols:
            if sym["st_info"]["type"] == "STT_FILE":
                unit = sym.name
                continue
            idx = sym["st_shndx"]
            if (not isinstance(idx, int) or sym["st_info"]["type"] != "STT_OBJECT"
                    or sym["st_info"]["bind"] != "STB_LOCAL" or not _NAME.fullmatch(sym.name)):
                continue
            sec = sections[idx]
            if (sec.name not in _SECTIONS or counts[sec.name] != 1 or sec.name not in index.data_sections
                    or sec["sh_type"] != "SHT_PROGBITS" or (sec["sh_flags"], sec["sh_entsize"]) != _SECTIONS[sec.name]):
                continue
            candidates.append(module_locals.Local(sym.name, sec.name, sym["st_value"], sym["st_size"], False, unit))
    by_unit = Counter((item.unit, item.name) for item in candidates)
    records = {}
    for item in candidates:
        section, start, size = item.section, item.start, item.size
        data = index.module.sections[section][0]
        if (not size or start+size > len(data) or not index.locals.isolated(item)
                or index.locals.object(section, start) or index.identity(section, start)
                or section == ".rodata.cst4" and (size != 4 or start % 4)
                or any(start < pos+4 and pos < start+size for pos in outgoing[section])):
            continue
        sites = incoming.get((section, start))
        if not sites or any((section, pos) in incoming for pos in range(start+1, start+size)):
            continue
        proof = callers(index, item, sites, owners)
        if not proof:
            continue
        source, pairs = proof
        filename = Path(source).name
        if ((trial or index.locals.files) and (item.unit != filename or index.locals.files[filename] != 1
                                                or by_unit[filename, item.name] != 1)):
            continue
        label = item.name+"@"+filename
        blob = data[start:start+size]
        if label not in index.locals.names and blob.endswith(b"\0"):
            records[section, start] = (item, label, source, blob, pairs)
    return records


def apply(stock, trial, old, new, owners, private):
    """Supply only fully matched identities. The existing body and data verifiers decide credit."""
    if not any(_NAME.fullmatch(v[2]) for v in trial.locals.uses.values()):
        return {}
    a, b = collect(stock, old, owners, trial=False), collect(trial, new, owners, trial=True)
    left, right, records = {}, {}, {}
    for site in sorted(a.keys() & b.keys()):
        x, label, source, blob, pairs = a[site]
        y = b[site][0]
        if (label in private or label in records or x.token != y.token or a[site][1:] != b[site][1:]
                or stock.data_sections[x.section] != trial.data_sections[y.section]):
            continue
        left[label], right[label] = x, y
        records[label] = dict(kind="object", method="identical local literal", section=x.section,
                              symbol=y.name, stock_symbol=x.name, source=y.unit, source_path=source,
                              stock=x.start, trial=y.start, stock_size=x.size, trial_size=y.size,
                              sha256=sha256(blob).hexdigest(), callers=pairs)
    if records:
        module_locals.extend(stock, left)
        module_locals.extend(trial, right)
    return records

"""Prove renumbered local objects using an unchanged sibling and every incoming A32 reference."""
from collections import Counter
from copy import copy
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import re

from elftools.elf.elffile import ELFFile

from . import module_constants, module_locals


_PEER = re.compile(r"(([A-Za-z_]\w*)\.[A-Za-z_]\w*)\.([1-9]\d*)", re.ASCII)
_LITERAL = re.compile(r"\.L\.str\.([1-9]\d*)", re.ASCII)
_SECTION = ".rodata"


@dataclass(frozen=True)
class Evidence:
    item: module_locals.Local
    data: bytes
    source: str
    pairs: tuple
    sites: tuple


def evidence(index, item, owners, incoming, outgoing, trial, literal):
    """Use raw REL symbols for named and ambiguous objects alike, without changing the index."""
    start, size = item.start, item.size
    end = start + size
    data = index.module.sections[_SECTION][0]
    loc = _SECTION, start
    if (size <= 0 or end > len(data) or not index.locals.isolated(item)
            or loc in index.constants or loc in index.children or index.locals.object(*loc)
            or any(start < pos+4 and pos < end for pos in outgoing[_SECTION])
            or any((_SECTION, p) in incoming for p in range(start+1, end))):
        return
    sites = incoming.get(loc)
    if not sites:
        return
    identity = index.identity(*loc)
    entry = _SECTION, 0, start
    view = index
    if literal:
        if identity or entry in index.entries or data[end-1]:
            return
        if any((section, pos, kind) in index.addresses for section, pos, kind, _, _ in sites):
            return
    else:
        if (identity != (item.name, size, 0) or index.entries.get(entry) != (item.name, size)
                or index.locals.names[item.name] != 1):
            return
        # Named, unambiguous objects have Index.addresses instead of Locals.uses.
        # Supply the exact named references to the same checker in a temporary view.
        view = copy(index)
        view.locals = copy(index.locals)
        view.locals.uses = {}
        for section, pos, kind, _, _ in sites:
            site = section, pos, kind
            if index.addresses.get(site) != entry or site in index.locals.uses:
                return
            view.locals.uses[site] = _SECTION, start, item.name, size
    proof = module_constants.callers(view, item, sites, owners)
    if not proof:
        return
    source, pairs = proof
    filename = Path(source).name
    if (trial or index.locals.files) and (item.unit != filename or index.locals.files[filename] != 1):
        return
    return Evidence(item, data[start:end], source, tuple(pairs), tuple(sites))


def groups(index, path, owners, *, trial):
    """Enumerate adjacent anchor, duplicate local and literal triples in one input independently."""
    with Path(path).open("rb") as stream:
        elf = ELFFile(stream)
        sections = list(elf.iter_sections())
        counts = Counter(s.name for s in sections)
        if (elf.elfclass != 32 or not elf.little_endian or elf["e_machine"] != "EM_ARM"
                or elf["e_type"] != "ET_REL" or ".text" not in index.exec
                or any(counts[s] != 1 for s in (_SECTION, ".text", ".symtab"))
                or _SECTION not in index.data_sections):
            return {}
        sec = elf.get_section_by_name(_SECTION)
        if sec["sh_type"] != "SHT_PROGBITS" or sec["sh_flags"] != 2 or sec["sh_entsize"]:
            return {}
        symbols = list(elf.get_section_by_name(".symtab").iter_symbols())
        refs = module_constants.references(sections, symbols)
        if not refs:
            return {}
        objects, units, families, unit = {}, Counter(), Counter(), ""
        for sym in symbols:
            if sym["st_info"]["type"] == "STT_FILE":
                unit = sym.name
                continue
            idx = sym["st_shndx"]
            if (not isinstance(idx, int) or sections[idx].name != _SECTION
                    or sym["st_info"]["type"] != "STT_OBJECT" or sym["st_info"]["bind"] != "STB_LOCAL"):
                continue
            item = module_locals.Local(sym.name, _SECTION, sym["st_value"], sym["st_size"], False, unit)
            objects[item.start] = item
            units[unit, item.name] += 1
            match = _PEER.fullmatch(item.name)
            if match:
                families[match[1]] += 1
    result = {}
    for start, peer in objects.items():
        match = _PEER.fullmatch(peer.name)
        if not match or families[match[1]] != 1 or peer.size <= 0:
            continue
        anchor, literal = objects.get(start-peer.size), objects.get(start+peer.size)
        if (not anchor or anchor.name != match[1] or anchor.size != peer.size
                or not literal or not _LITERAL.fullmatch(literal.name)):
            continue
        group = anchor, peer, literal
        if (len({v.unit for v in group}) != 1
                or trial and any(units[v.unit, v.name] != 1 for v in group)):
            continue
        checks = tuple(evidence(index, v, owners, *refs, trial, v == literal) for v in group)
        if not all(checks) or checks[0].data != checks[1].data:
            continue
        if len({v.source for v in checks}) != 1 or {p["caller"] for v in checks for p in v.pairs} != {match[2]}:
            continue
        result[start] = checks
    return result


def match_group(a, b):
    """Suffix shift only corroborates exact object and complete use-site evidence."""
    if a[0].item.name != b[0].item.name:
        return
    for x, y in zip(a, b, strict=True):
        if (x.item.start, x.item.size, x.data, x.source, x.pairs) != (
                y.item.start, y.item.size, y.data, y.source, y.pairs):
            return
    shifts = set()
    for x, y in zip(a[1:], b[1:], strict=True):
        left, i = x.item.name.rsplit(".", 1)
        right, j = y.item.name.rsplit(".", 1)
        if left != right or i == j:
            return
        shifts.add(int(j)-int(i))
    if len(shifts) == 1:
        return shifts.pop()


def apply(stock, trial, old, new, owners, private):
    """Add exact table identities, leaving body verification and credit to the normal pipeline."""
    if stock.data_sections.get(_SECTION) != trial.data_sections.get(_SECTION):
        return {}
    a = groups(stock, old, owners, trial=False)
    b = groups(trial, new, owners, trial=True)
    records = {}
    for start in sorted(a.keys() & b.keys()):
        shift = match_group(a[start], b[start])
        if not shift:
            continue
        anchor, peer, literal = b[start]
        prefix = anchor.item.name + "@" + peer.item.unit
        labels = prefix + "#peer", prefix + "#literal"
        if any(key in private or key in records or key in ix.locals.names or
               any(v[0] == key for v in ix.constants.values())
               for key in labels for ix in (stock, trial)):
            continue
        for label, x, y in zip(labels, a[start][1:], b[start][1:], strict=True):
            for index, value in ((stock, x), (trial, y)):
                item = value.item
                index.constants[_SECTION, item.start] = label, item.size, item.name
                for section, pos, kind, _, _ in value.sites:
                    index.addresses[section, pos, kind] = _SECTION, 0, item.start
            records[label] = dict(kind="object", method="adjacent local numbering", section=_SECTION,
                                  symbol=y.item.name, stock_symbol=x.item.name, source=y.item.unit,
                                  source_path=y.source, stock=x.item.start, trial=y.item.start,
                                  stock_size=x.item.size, trial_size=y.item.size, shift=shift,
                                  anchor=anchor.item.name, anchor_offset=anchor.item.start,
                                  anchor_callers=list(anchor.pairs), group=list(labels),
                                  sha256=sha256(y.data).hexdigest(), callers=list(y.pairs))
    return records

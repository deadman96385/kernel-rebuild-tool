"""Bind private lock-class keys only via independently owned A32 initializer calls."""
from bisect import bisect_right
from collections import Counter, defaultdict
import re
import struct

from elftools.elf.elffile import ELFFile

from . import module_locals


def bss_references(path):
    """Require direct zero-addend symbols for every allocated reference into .bss."""
    uses = defaultdict(list)
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        sections = list(elf.iter_sections())
        names = Counter(s.name for s in sections)
        if (elf.elfclass != 32 or not elf.little_endian or elf["e_machine"] != "EM_ARM"
                or any(names[s] != 1 for s in (".symtab", ".text", ".bss"))):
            return
        bss = elf.get_section_by_name(".bss")
        if bss["sh_type"] != "SHT_NOBITS" or bss["sh_flags"] != 3:
            return
        symbols = list(elf.get_section_by_name(".symtab").iter_symbols())
        for rel in sections:
            if rel["sh_type"] not in ("SHT_REL", "SHT_RELA"):
                continue
            source = sections[rel["sh_info"]]
            if not source["sh_flags"] & 2:
                continue
            if (rel["sh_type"] != "SHT_REL" or sections[rel["sh_link"]].name != ".symtab"
                    or source.name == ".bss"):
                return
            data = source.data()
            for pos, info in struct.iter_unpack("<II", rel.data()):
                sym = symbols[info >> 8]
                idx = sym["st_shndx"]
                if not isinstance(idx, int) or sections[idx].name != ".bss":
                    continue
                kind = info & 255
                if (kind not in (43, 44) or source["sh_flags"] & 6 != 6 or pos % 4
                        or pos+4 > len(data) or sym["st_info"]["type"] != "STT_OBJECT"):
                    return
                word, = struct.unpack_from("<I", data, pos)
                if word & 0x0fff0fff != {43: 0x03000000, 44: 0x03400000}[kind]:
                    return
                uses[sym["st_value"]].append((source.name, pos, kind))
    return uses


def preserves_key(word):
    """Only accept intervening unconditional instructions that cannot write r2 or PC."""
    rd = (word >> 12) & 15
    if rd < 13 and rd != 2:
        if (word & 0xffff0ff0 == 0xe1a00000 or word & 0xffff0000 == 0xe3a00000
                or word & 0xfff00000 in (0xe2800000, 0xe3400000)):
            return True
    return word & 0xfff00000 == 0xe5800000  # STR, no writeback


def initializer(index, key, start, item, sites):
    """Tie both halves of the key argument to a specific initializer in this private body."""
    code, refs = index.bodies[key]
    if len(sites) != 2:
        return
    low, high = sorted(sites)
    lo, hi = low[1]-start, high[1]-start
    if (low != (key[0], start+lo, 43) or high != (key[0], start+hi, 44)
            or lo % 4 or hi % 4 or not 0 <= lo < hi <= len(code)-8 or hi-lo > 16):
        return
    for site in (low, high):
        if (index.locals.uses.get(site) != (item.section, item.start, item.name, item.size)
                or refs.get((site[1]-start, site[2])) != ((item.section, 0, item.start),)):
            return
    marks = index.positions[key[0]]
    for off in range(lo, min(hi+12, len(code)), 4):
        i = bisect_right(marks, start+off)-1
        if i < 0 or index.marks[key[0]][marks[i]] != {"$a"}:
            return
        word, = struct.unpack_from("<I", code, off)
        if off in (lo, hi):
            if word != (0xe3002000 if off == lo else 0xe3402000):
                return
        elif off > hi and word == 0xeb000000:
            for label in ("__mutex_init", "__init_waitqueue_head"):
                if refs.get((off, 28)) == (("external", label, -8),):
                    return dict(movw=lo, movt=hi, call=off, initializer=label)
            return
        elif not preserves_key(word):
            return


def bindings(index, label, owner, side, uses):
    key = owner["section"], label
    start, size = owner[side], owner[side+"_size"]
    if (key[0] != ".text" or index.module.functions.get(key) != [(start, size)]
            or index.branch(key[0], start) != label or not index.bodies.get(key)
            or len(index.bodies[key][0]) != size or index.instructions(key) is None):
        return
    pattern = re.compile(re.escape(owner["symbol"])+r"\.__key(?:\.\d+)?")
    result = {}
    for item in index.locals.rows:
        if item.section != ".bss" or not pattern.fullmatch(item.name):
            continue
        sites = uses.get(item.start, ())
        if not any(s == key[0] and start <= pos < start+size for s, pos, kind in sites):
            continue
        if (item.function or item.size != 1 or not index.locals.isolated(item)
                or index.locals.object(item.section, item.start)
                or (side == "trial" or index.locals.files)
                and (item.unit != owner["source"] or index.locals.files[item.unit] != 1)):
            return
        proof = initializer(index, key, start, item, sites)
        name = item.name+"@"+owner["source"]
        if not proof or name in result or name in index.locals.names:
            return
        result[name] = item, proof
    return result


def apply(stock, trial, old, new, private, owned):
    """Expose new names to ordinary table verification only after proving both owners and uses."""
    prefixes = {row.name.split(".__key")[0] for row in trial.locals.rows
                if row.section == ".bss" and ".__key" in row.name}
    candidates = {label for label, _ in owned.values() if private[label]["symbol"] in prefixes}
    if not candidates or stock.data_sections.get(".bss") != trial.data_sections.get(".bss"):
        return {}
    uses, other = bss_references(old), bss_references(new)
    if not uses or not other:
        return {}
    left, right, records = {}, {}, {}
    for label in sorted(candidates):
        owner = private[label]
        key = owner["section"], label
        if (owner["kind"] != "function" or owner["symbol"] != owner["stock_symbol"]
                or stock.bodies.get(key) != trial.bodies.get(key)):
            continue
        a = bindings(stock, label, owner, "stock", uses)
        b = bindings(trial, label, owner, "trial", other)
        if (not a or not b or a.keys() != b.keys() or a.keys() & (private.keys() | records.keys())
                or any(a[name][1] != b[name][1] or a[name][0].start != b[name][0].start for name in a)):
            continue
        for name, (item, proof) in a.items():
            left[name], right[name] = item, b[name][0]
            records[name] = dict(kind="object", section=".bss", stock=item.start, trial=right[name].start,
                                 stock_size=1, trial_size=1, source=owner["source"], symbol=item.name,
                                 stock_symbol=item.name, owner=label, method="private lock key", **proof)
    if records:
        module_locals.extend(stock, left)
        module_locals.extend(trial, right)
    return records

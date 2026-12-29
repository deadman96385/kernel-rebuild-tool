"""Read-only ARM EABI syscall registration and alias evidence.

These checks identify an entry. They never substitute for an independent
comparison of its instructions and references in both kernel images.
"""
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from functools import cached_property
from hashlib import sha256
from pathlib import Path
import re
import struct

from elftools.elf.elffile import ELFFile

from . import build, donor_functions
from .config import ConfigError
from .corpus_profile import require


TABLE = "sys_call_table"
NI = "sys_ni_syscall"
ID = r"[a-zA-Z_]\w*"
MACROS = {
    **{f"SYSCALL_DEFINE{i}": f"(name, ...) SYSCALL_DEFINEx({i}, _##name, __VA_ARGS__)"
       for i in range(1, 7)},
    "SYSCALL_DEFINEx": """(x, sname, ...) SYSCALL_METADATA(sname, x, __VA_ARGS__)
        __SYSCALL_DEFINEx(x, sname, __VA_ARGS__)""",
    "__SYSCALL_DEFINEx": """(x, name, ...)
        asmlinkage long sys##name(__MAP(x,__SC_DECL,__VA_ARGS__))
            __attribute__((alias(__stringify(SyS##name))));
        static inline long SYSC##name(__MAP(x,__SC_DECL,__VA_ARGS__));
        asmlinkage long SyS##name(__MAP(x,__SC_LONG,__VA_ARGS__));
        asmlinkage long SyS##name(__MAP(x,__SC_LONG,__VA_ARGS__))
        {
            long ret = SYSC##name(__MAP(x,__SC_CAST,__VA_ARGS__));
            __MAP(x,__SC_TEST,__VA_ARGS__);
            __PROTECT(x, ret,__MAP(x,__SC_ARGS,__VA_ARGS__));
            return ret;
        }
        static inline long SYSC##name(__MAP(x,__SC_DECL,__VA_ARGS__))""",
}


def aliases(header):
    """Match the complete forwarding and alias definitions as preprocessing tokens."""
    joined = re.sub(rb"\\\r?\n", b"", header)
    clean = donor_functions.mask(joined).decode("latin1")

    def tokens(text):
        return re.findall(r"\w+|##|\.\.\.|\S", text)

    for name, expected in MACROS.items():
        found = list(re.finditer(r"^[ \t]*#[ \t]*(define|undef)[ \t]+"+name+r"\b(.*)$", clean, re.M))
        require(len(found) == 1, f"missing or ambiguous syscall macro {name}")
        hit, = found
        before = clean[:hit.start()]
        guards = re.findall(r"(?m)^[ \t]*#[ \t]*(if|ifdef|ifndef|endif)\b", before)
        depth = len(guards)-2*guards.count("endif")
        require(depth == int(bool(re.search(r"(?m)^#ifndef _LINUX_SYSCALLS_H$", before)))
                and hit[1] == "define" and hit[2].startswith("(")
                and joined[hit.start():hit.end()] == hit[0].encode("latin1")
                and tokens(hit[2]) == tokens(expected), f"unrecognized syscall macro {name}")


def definitions(text):
    """Accept one plain, complete, top-level SYSCALL_DEFINEn with n type/name pairs."""
    if isinstance(text, str):
        text = text.encode()
    clean = donor_functions.mask(text).decode("latin1")
    if re.search(r"(?m)^[ \t]*#[ \t]*(?:define|undef)\s+(?:__)?SYSCALL_DEFINE", clean):
        return {}
    found, seen = {}, set()
    for m in re.finditer(r"(?m)^[ \t]*SYSCALL_DEFINE(\d+)\s*\(\s*("+ID+r")\b", clean):
        suffix = m[2]
        symbol = "SyS_"+suffix
        if symbol in seen:
            found.pop(symbol, None)
            continue
        seen.add(symbol)
        if not re.fullmatch("[1-6]", m[1]):
            continue
        before = clean[:m.start()]
        if (before.rstrip("\r\n").endswith("\\") or before.count("{") != before.count("}")
                or re.search(r"(?m)^[ \t]*#[ \t]*(define|undef)\s+"+suffix+r"\b", clean)):
            continue
        guards = re.findall(r"(?m)^[ \t]*#[ \t]*(if|ifdef|ifndef|endif)\b", before)
        if len(guards) != 2*guards.count("endif"):
            continue
        args = re.match(r"\s*,\s*([\w\s,*]+)\)\s*\{", clean[m.end():])
        if not args:
            continue
        parts = [x.strip() for x in args[1].split(",")]
        if (len(parts) != 2*int(m[1]) or len(set(parts[1::2])) != int(m[1])
                or any(not re.fullmatch(ID, x) for x in parts[1::2])
                or any(not re.fullmatch(ID+r"(?:\s+"+ID+r")*(?:\s*\*)*", x) for x in parts[::2])):
            continue
        start = m.end()+args.end()-1
        try:
            end = donor_functions.closing(clean.encode("latin1"), start)
        except ConfigError:
            continue
        if clean[start+1:end-1].strip():
            found[symbol] = dict(arity=int(m[1]), line=before.count("\n")+1)
    return found


def native_slots(table, generated, header):
    """Reconstruct the generated native list, including obsolete holes and end alignment."""
    entries, expected = {}, []
    previous = -1
    for line in table.splitlines():
        row = line.partition("#")[0].split()
        if not row:
            continue
        require(3 <= len(row) <= 5 and row[0].isdecimal() and row[1] in ("oabi", "eabi", "common")
                and all(re.fullmatch(ID, s) for s in row[2:]), "invalid ARM syscall row")
        if row[1] == "oabi":
            continue
        nr = int(row[0])
        require(previous < nr < 65536 and (len(row) < 5 or row[1] == "common"),
                "duplicate or unordered EABI slot")
        previous = nr
        if len(row) > 3:
            entries[nr] = row[3]
            op = "NATIVE" if len(row) == 4 else "COMPAT"
            expected.append(f"{op}({nr}, "+", ".join(row[3:])+")")
    require(entries and generated.splitlines() == expected, "generated native syscall list differs")
    count, align = previous+1, 1
    while count >= 256*align:
        align *= 4
    count = (count+align-1)//align*align
    counts = re.findall(r"(?m)^\s*#\s*define\s+__NR_syscalls\s+(\d+)\s*$", header)
    require(counts == [str(count)], "unexpected ARM syscall count")
    return [entries.get(i, NI) for i in range(count)]


@dataclass
class Symbols:
    names: dict
    starts: dict
    markers: dict
    files: list
    section: int
    base: int
    data: bytes

    def one(self, name):
        matches = self.names.get(name, ())
        return matches[0] if len(matches) == 1 else None

    @cached_property
    def offsets(self):
        return sorted(self.markers)

    def mapped(self, address, tag):
        idx = bisect_right(self.offsets, address)-1
        return idx >= 0 and self.markers[self.offsets[idx]] == {tag}


def symbols(elf, kind):
    """Retain binding, visibility, file provenance and all alias starts in executable text."""
    require(elf.elfclass == 32 and elf.little_endian and elf["e_machine"] == "EM_ARM"
            and elf["e_type"] == kind, "expected little-endian A32 ELF")
    sections = list(elf.iter_sections())
    ids = [i for i, sec in enumerate(sections) if sec.name == ".text"]
    tables = [sec for sec in sections if sec.name == ".symtab"]
    require(len(ids) == len(tables) == 1 and tables[0]["sh_entsize"] == 16, "ambiguous text or symtab")
    text, sym = sections[ids[0]], tables[0]
    require(text["sh_type"] == "SHT_PROGBITS" and text["sh_flags"] & 7 == 6, "invalid text section")
    strings = sections[sym["sh_link"]].data()
    names, starts, marks, files = defaultdict(list), defaultdict(list), defaultdict(set), []
    for pos, value, size, info, vis, ndx in struct.iter_unpack("<IIIBBH", sym.data()):
        name = strings[pos:strings.index(0, pos)].decode("latin1")
        if info == 4:
            files.append(name)
        if name.startswith(("sys_", "SyS_")):
            names[name].append((value, size, info, vis, ndx))
        if ndx == ids[0] and name:
            tag = name.split(".")[0]
            if tag in ("$a", "$d", "$t"):
                marks[value].add(tag)
            elif info & 15 != 3:
                starts[value].append(name)
    return Symbols(names, starts, marks, files, ids[0], text["sh_addr"], text.data())


def table_object(index, count):
    obj = index.one(TABLE)
    require(obj and obj[1:] == (4*count, 17, 0, index.section)
            and index.starts.get(obj[0]) == [TABLE] and index.mapped(obj[0], "$d"),
            "expected one global ARM syscall table object")
    offset = obj[0]-index.base
    require(offset % 4 == 0 and 0 <= offset < offset+obj[1] <= len(index.data),
            "truncated syscall table")
    return offset


def registration(path, slots):
    """Every table word must be a single zero-addend ABS32 to its declared handler."""
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        index = symbols(elf, "ET_REL")
        start = table_object(index, len(slots))
        end = start+4*len(slots)
        require(index.base == 0 and not any(index.data[start:end]), "nonzero syscall table addend")
        found = {}
        for rel in elf.iter_sections():
            if rel["sh_type"] not in ("SHT_REL", "SHT_RELA") or rel["sh_info"] != index.section:
                continue
            tab = elf.get_section(rel["sh_link"])
            for rec in rel.iter_relocations():
                p = rec["r_offset"]
                if p+4 <= start or p >= end:
                    continue
                require(rel["sh_type"] == "SHT_REL" and tab.name == ".symtab" and start <= p < end
                        and p % 4 == 0 and p not in found and rec["r_info_type"] == 2,
                        "invalid syscall relocation")
                sym = tab.get_symbol(rec["r_info_sym"])
                require(sym["st_other"]["visibility"] == "STV_DEFAULT" and
                        ((sym["st_shndx"], sym["st_info"]["bind"], sym["st_info"]["type"],
                          sym["st_value"], sym["st_size"]) == ("SHN_UNDEF", "STB_GLOBAL", "STT_NOTYPE", 0, 0)
                         or (sym["st_shndx"] == index.section and sym["st_info"]["bind"] == "STB_LOCAL"
                             and sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] > 0)),
                        "unsupported syscall relocation symbol")
                found[p] = sym.name
        require(found == {start+4*n: target for n, target in enumerate(slots)},
                "missing or different syscall registration")
        return start


def checked_table(index, slots, images):
    """Check every pointer in both images, including the non-candidate weak fallbacks."""
    require(slots and len(images) == 2, "expected a complete stock and linked table")
    start = table_object(index, len(slots))
    size = len(slots)*4
    result = {}
    for key, im in zip(("stock", "linked"), images):
        span = im.spans.get(TABLE, {})
        off = span.get("offset", -1)
        require(im.bases.get(TABLE) == ("t", size) and span.get("size") == size
                and im.addresses.get(TABLE) == {im.origin+off} and off % 4 == 0
                and 0 <= off < off+size <= len(im.data), "unbounded image syscall table")
        raw = im.data[off:off+size]
        if key == "linked":
            require(im.origin+off == index.base+start and raw == index.data[start:start+size],
                    "linked syscall table bytes differ")
        for slot, (at,) in enumerate(struct.iter_unpack("<I", raw)):
            name = slots[slot]
            row = im.rows.get(at-im.origin, {})
            require(at % 4 == 0 and im.addresses.get(name) == {at}
                    and name in [row.get("symbol"), *row.get("aliases", "").split("|")]
                    and row.get("size", 0) >= 4 and 0 <= at-im.origin < at-im.origin+row["size"] <= len(im.data),
                    f"wrong {key} syscall pointer at {slot}")
            sym = index.one(name)
            # Alignment after an entry can extend its kallsyms interval. This
            # proves its registration only. Candidates require exact extents.
            require(sym and sym[2] in (2, 18, 34) and sym[3:] == (0, index.section)
                    and (key != "linked" or (sym[0] == at and 0 < sym[1] <= row["size"]
                                             and sym[1] % 4 == 0 and index.mapped(at, "$a")))
                    and (sym[2] != 34 or im.addresses.get(NI) == {at}), "invalid linked syscall function")
        result[key] = dict(offset=off, size=size, sha256=sha256(raw).hexdigest())
    return result

@dataclass
class Context:
    tree: Path
    out: Path
    images: tuple
    linked: Symbols
    slots: dict
    proof: dict


def prepare(tree, out, image, donor):
    """Read native ARM EABI source, entry object and both complete tables once."""
    tree, out = Path(tree).resolve(), Path(out).resolve()
    generated = out/"arch/arm/include/generated"
    paths = dict(header=tree/"include/linux/syscalls.h", config=out/".config",
                 table=tree/"arch/arm/tools/syscall.tbl", native=generated/"calls-eabi.S",
                 count=generated/"asm/unistd-nr.h", entry=out/"arch/arm/kernel/entry-common.o")
    aliases(paths["header"].read_bytes())
    config = paths["config"].read_text().splitlines()
    require("CONFIG_AEABI=y" in config and "# CONFIG_OABI_COMPAT is not set" in config,
            "unsupported ARM syscall ABI")
    names = native_slots(*(paths[k].read_text() for k in ("table", "native", "count")))
    offset = registration(paths["entry"], names)
    with (out/"vmlinux").open("rb") as stream:
        linked = symbols(ELFFile(stream), "ET_EXEC")
    images = image, donor
    proof = checked_table(linked, names, images)
    proof.update(input_offset=offset, count=len(names), names=names,
                 sha256={k: build.digest(p) for k, p in paths.items()})
    slots = defaultdict(list)
    for i, name in enumerate(names):
        if name != NI and name.startswith("sys_") and linked.one(name)[2] == 18:
            slots[name[4:]].append(i)
    return Context(tree, out, images, linked, dict(slots), proof)


def pair(index, symbol, alias):
    first, second = index.one(symbol), index.one(alias)
    if not first or first != second or first[2:] != (18, 0, index.section):
        return
    pos, size = first[:2]
    if (sorted(index.starts.get(pos, ())) != sorted((symbol, alias))
            or pos % 4 or size % 4 or not index.base <= pos < pos+size <= index.base+len(index.data)
            or not index.mapped(pos, "$a")):
        return
    return pos, size


def span(image, symbol, alias, size):
    positions = image.addresses.get(symbol, ())
    if len(positions) != 1 or positions != image.addresses.get(alias):
        return
    offset = next(iter(positions))-image.origin
    row = image.rows.get(offset, {})
    if (row.get("size") != size or row.get("symbol") != symbol or row.get("aliases") != alias
            or offset % 4 or not 0 <= offset < offset+size <= len(image.data)):
        return
    return dict(offset=offset, size=size, sha256=sha256(image.data[offset:offset+size]).hexdigest())


def candidates(ctx, source, obj, *, selected=None, rejected=None):
    """Return only body candidates. Keep all ambiguous names out of global address maps."""
    source, obj = Path(source).resolve(), Path(obj).resolve()
    rel = source.relative_to(ctx.tree)
    require(source.suffix == ".c" and obj == ctx.out/rel.with_suffix(".o"), "wrong syscall owner path")
    declarations = definitions(source.read_bytes())
    wanted = set(declarations) if selected is None else set(selected)
    if rejected is None:
        rejected = {}
    cmd = obj.with_name("."+obj.name+".cmd")
    deps = [line.strip().removesuffix(b"\\").rstrip() for line in cmd.read_bytes().splitlines()]
    if deps.count(str(ctx.tree/"include/linux/syscalls.h").encode()) != 1:
        rejected.update(dict.fromkeys(wanted, "missing-header-dependency"))
        return {}
    rejected.update(dict.fromkeys(wanted - declarations.keys(), "missing-declaration"))
    wanted.intersection_update(declarations)
    if not wanted:
        return {}
    with obj.open("rb") as stream:
        index = symbols(ELFFile(stream), "ET_REL")
    if index.base or index.files != [source.name]:
        rejected.update(dict.fromkeys(wanted, "wrong-input-owner"))
        return {}
    result = {}
    for symbol in sorted(wanted):
        decl = declarations[symbol]
        name = symbol[4:]
        alias = "sys_"+name
        if name not in ctx.slots:
            rejected[symbol] = "no-direct-slot"
            continue
        unit = pair(index, symbol, alias)
        linked = pair(ctx.linked, symbol, alias)
        if not unit or not linked:
            rejected[symbol] = "unproven-linked-pair" if unit else "unproven-etrel-pair"
            continue
        if unit[1] != linked[1]:
            rejected[symbol] = "span-mismatch"
            continue
        pos, size = unit
        left, right = (span(im, symbol, alias, size) for im in ctx.images)
        at = linked[0]-ctx.linked.base
        if (not left or not right or ctx.images[1].origin+right["offset"] != linked[0]
                or right["sha256"] != sha256(ctx.linked.data[at:at+size]).hexdigest()):
            rejected[symbol] = "span-mismatch"
            continue
        result[symbol] = dict(source=rel.as_posix(), symbol=symbol, alias=alias, **decl, input_offset=pos,
                              size=size, slots=ctx.slots[name], stock=left, linked=right)
    return result

"""Prove the identities of ARM module aliases and nested C literals. Never replace a body comparison or emit a coverage verdict."""

from collections import Counter, defaultdict
from pathlib import Path
import re
from elftools.elf.elffile import ELFFile
from . import module_tables as mt, module_locals as ml


def exact_tables(index, path):
    """Recognize a single named local with an exact MODULE_DEVICE_TABLE alias."""
    with Path(path).open("rb") as stream:
        elf = ELFFile(stream)
        sections = list(elf.iter_sections())
        by_site = defaultdict(list)
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            sid = sym["st_shndx"]
            if not isinstance(sid, int) or not sid or sym["st_info"]["type"] != "STT_OBJECT":
                continue
            sec = sections[sid].name
            if sec in index.data_sections and (sec == ".data" or sec == ".rodata"):
                by_site[sec, sym["st_value"], sym["st_size"]].append((sym["st_info"]["bind"], sym.name))
    locals_by_site = {(x.section, x.start, x.size, x.name): x for x in index.locals.rows if not x.function}
    result = {}
    for (sec, pos, size), labels in by_site.items():
        if (
            size < 4
            or pos % 4
            or size % 4
            or len(labels) != 2
            or index.data_sections[sec][:2] != ("SHT_PROGBITS", 3 if sec == ".data" else 2)
            or index.locals.starts[sec, pos] != 2
            or sum(p < pos + size and q > pos for p, q in index.locals.intervals[sec]) != 2
        ):
            continue
        (pub, alias), (priv, name) = sorted(labels)
        obj = locals_by_site.get((sec, pos, size, name))
        if (
            not obj
            or pub != "STB_GLOBAL"
            or priv != "STB_LOCAL"
            or not re.fullmatch(r"[A-Za-z_]\w*", name, re.ASCII)
            or not re.fullmatch(r"__mod_[a-zA-Z0-9]+__" + re.escape(name) + r"_device_table", alias)
            or index.locals.names[alias] != 1
            or index.locals.names[name] != 1
        ):
            continue
        contents = mt.contents(index, sec, pos, size)
        if not contents or contents[0] == "zero-filled" or (contents[1] and sec != ".rodata"):
            continue
        result[alias] = obj, contents
    return result


def joined_tables(stock, trial, old, new):
    a, b = exact_tables(stock, old), exact_tables(trial, new)
    for label in sorted(a.keys() & b.keys()):
        x, s = a[label]
        y, t = b[label]
        if (
            s == t
            and x.token == y.token
            and y.unit
            and trial.locals.files[y.unit] == 1
            and (not stock.locals.files or x.unit == y.unit and stock.locals.files[x.unit] == 1)
            and stock.data_sections[x.section] == trial.data_sections[y.section]
        ):
            yield label, x, y, s[0], bool(s[1])


def prepare_tables(stock, trial, old, new, existing):
    """Called after the existing locals and public entry passes, before Tables.verify."""
    a, b, aliases = {}, {}, {}
    referenced = {}
    for alias, x, y, digest, links in joined_tables(stock, trial, old, new):
        if (x.section, 0, x.start) in stock.entries or (y.section, 0, y.start) in trial.entries:
            continue
        if any(index.locals.object(item.section, item.start) for index, item in ((stock, x), (trial, y))):
            continue
        if links:
            referenced[alias] = x, y
        else:
            a[alias], b[alias] = x, y
        aliases[alias] = dict(
            local=x.name,
            source=y.unit,
            section=x.section,
            size=x.size,
            stock=x.start,
            trial=y.start,
            digest=digest,
        )
    ml.extend(stock, a)
    ml.extend(trial, b)
    # A distinct proof for contiguous runs bounded by two independently validated aliases.
    # Keep original endpoint isolation checks untouched for ordinary unaliased symbols.
    extra = {}
    counts = Counter((x.unit, x.name) for x in trial.locals.rows)
    for sec in sorted({x.section for x in a.values()}):

        def ranges(index, sites):
            ends = {x: label for label, x in sites.items() if x.section == sec}
            seq = sorted([x for x in index.locals.rows if x.section == sec], key=lambda x: x.start)
            positions = [i for i, x in enumerate(seq) if x in ends]
            return {(ends[seq[i]], ends[seq[j]]): seq[i : j + 1] for i, j in zip(positions, positions[1:])}

        left, right = ranges(stock, a), ranges(trial, b)
        for k in sorted(left.keys() & right.keys()):
            xs, ys = left[k], right[k]
            if (
                [x.token for x in xs] != [y.token for y in ys]
                or [x.start - xs[0].start for x in xs] != [y.start - ys[0].start for y in ys]
                or not all(
                    ix.locals.isolated(x) for ix, rows in ((stock, xs), (trial, ys)) for x in rows[1:-1]
                )
            ):
                continue
            for x, y, proof in ml.bounded(stock, trial, xs, ys):
                label = f"{y.name}@{y.unit}"
                if (
                    label in existing
                    or label in extra
                    or label in stock.locals.names
                    or label in trial.locals.names
                    or counts[y.unit, y.name] != 1
                    or x.function
                    or stock.locals.object(x.section, x.start)
                    or trial.locals.object(y.section, y.start)
                ):
                    continue
                ml.extend(stock, {label: x})
                ml.extend(trial, {label: y})
                extra[label] = dict(
                    symbol=y.name,
                    stock_symbol=x.name,
                    source=y.unit,
                    section=y.section,
                    kind="object",
                    stock=x.start,
                    trial=y.start,
                    stock_size=x.size,
                    trial_size=y.size,
                    order="device table bounds",
                    aliases=list(k),
                    **proof,
                )
    # Read-only tables with relocation slots may serve as roots only. Require a
    # closed pointer graph and exact identities before allowing any new binding.
    from copy import copy

    for alias, (x, y) in referenced.items():
        views = []
        for index, item in [(stock, x), (trial, y)]:
            view = copy(index)
            view.locals = copy(index.locals)
            view.locals.at = defaultdict(list, {k: list(v) for k, v in index.locals.at.items()})
            view.addresses = dict(index.addresses)
            ml.extend(view, {alias: item})
            views.append(view)
        proof = mt.Tables(*views)
        if proof.prove((x.section, 0, x.start), (y.section, 0, y.start)) == alias:
            aliases[alias]["linked_objects"] = sorted(proof.used({alias}))
            ml.extend(stock, {alias: x})
            ml.extend(trial, {alias: y})
        else:
            del aliases[alias]
    return aliases, extra


def registrations(path, index):
    """Check A32 module entry aliases against the owning module descriptor."""
    desc = ".gnu.linkonce.this_module"
    roles = {".init.text": "init_module", ".exit.text": "cleanup_module"}
    with Path(path).open("rb") as stream:
        elf = ELFFile(stream)
        if (
            elf.elfclass != 32
            or not elf.little_endian
            or elf["e_machine"] != "EM_ARM"
            or elf["e_type"] != "ET_REL"
        ):
            return {}
        sections = list(elf.iter_sections())
        counts = Counter(s.name for s in sections)
        if counts[desc] != 1 or counts[".symtab"] != 1:
            return {}
        (di,) = [i for i, s in enumerate(sections) if s.name == desc]
        (si,) = [i for i, s in enumerate(sections) if s.name == ".symtab"]
        data = sections[di].data()
        symbols = list(sections[si].iter_symbols())
        defined = [s for s in symbols if s["st_shndx"] == di and s["st_size"]]
        if (
            sections[di]["sh_type"] != "SHT_PROGBITS"
            or sections[di]["sh_flags"] != 3
            or len(defined) != 1
            or defined[0].name != "__this_module"
            or defined[0]["st_value"] != 0
            or defined[0]["st_size"] != len(data)
            or defined[0]["st_info"]["type"] != "STT_OBJECT"
            or defined[0]["st_info"]["bind"] != "STB_GLOBAL"
        ):
            return {}
        rels = [s for s in sections if s["sh_type"] in ("SHT_REL", "SHT_RELA") and s["sh_info"] == di]
        if len(rels) != 1 or rels[0]["sh_type"] != "SHT_REL" or rels[0]["sh_link"] != si:
            return {}
        slots = {}
        for r in rels[0].iter_relocations():
            p = r["r_offset"]
            target = symbols[r["r_info_sym"]]
            if (
                target.name not in roles.values()
                or r["r_info_type"] != 2
                or p % 4
                or p + 4 > len(data)
                or data[p : p + 4] != bytes(4)
                or p in slots.values()
                or target.name in slots
            ):
                return {}
            slots[target.name] = p
        if slots.keys() != set(roles.values()) or slots["init_module"] >= slots["cleanup_module"]:
            return {}
        result = {}
        for sec, name in roles.items():
            if sec not in index.exec or counts[sec] != 1:
                continue
            (sid,) = [i for i, s in enumerate(sections) if s.name == sec]
            funcs = [s for s in symbols if s["st_shndx"] == sid and s["st_size"]]
            size = sections[sid]["sh_size"]
            if (
                len(funcs) != 2
                or not size
                or size % 4
                or index.locals.starts[sec, 0] != 2
                or index.marks[sec][0] != {"$a"}
                or (sec, 0, 0) in index.entries
                or any(
                    s["st_info"]["bind"] != "STB_GLOBAL"
                    or s["st_info"]["type"] != "STT_FUNC"
                    or s["st_value"]
                    or s["st_size"] != size
                    or index.locals.names[s.name] != 1
                    or index.module.functions.get((sec, s.name)) != [(0, size)]
                    for s in funcs
                )
            ):
                continue
            names = {s.name for s in funcs}
            if name not in names:
                continue
            (alias,) = names - {name}
            if (
                not re.fullmatch(r"[A-Za-z_]\w*", alias, re.ASCII)
                or alias in roles.values()
                or not index.bodies.get((sec, name))
                or index.bodies[sec, name] != index.bodies[sec, alias]
            ):
                continue
            result[sec, name] = dict(slot=slots[name], descriptor_size=len(data), alias=alias, size=size)
        return result


def prepare_registration(stock, trial, old, new, owners):
    left, right = registrations(old, stock), registrations(new, trial)
    result = {}
    for key in sorted(left.keys() & right.keys()):
        alias = left[key]["alias"]
        unit = owners.get(key, [])
        if (
            left[key] != right[key]
            or len(unit) != 1
            or not unit[0].endswith(".c")
            or unit != owners.get((key[0], alias), [])
        ):
            continue
        for x in (stock, trial):
            x.entries[key[0], 0, 0] = key[1], left[key]["size"]
        result[key] = dict(left[key], source=unit[0])
    return result


def extra_literals(index):
    """Only exclusive BSS or callback-bearing C objects reached by a named parent slot."""
    positions = defaultdict(list)
    for s, (buf, refs) in index.module.sections.items():
        if not buf:
            continue
        for (p, kind), values in refs.items():
            for val in values:
                if len(val) == 3 and val[1] == 0 and val[0] in (".bss", ".data") and isinstance(val[2], int):
                    positions[val[0]].append((val[2], s, p, kind, len(values)))
    out = {}
    for x in index.locals.rows:
        sec = x.section
        if (
            x.function
            or sec not in positions
            or not index.locals.isolated(x)
            or not re.fullmatch(r"\.compoundliteral(?:\.\d+)?", x.name, re.ASCII)
        ):
            continue
        expected = "SHT_NOBITS" if sec == ".bss" else "SHT_PROGBITS"
        if index.data_sections.get(sec, ())[:2] != (expected, 3):
            continue
        slots = [v for v in positions[sec] if x.start <= v[0] < x.start + x.size]
        if len(slots) != 1:
            continue
        base, src, at, k, count = slots[0]
        if (
            base != x.start
            or src not in index.data_sections
            or k != 2
            or count != 1
            or at % 4
            or not index.identity(src, at)
        ):
            continue
        parent, n, slot = index.identity(src, at)
        if (
            slot + 4 > n
            or index.locals.names[parent] != 1
            or mt.data_site(index, (src, 0, at)) != (parent, n, slot)
            or not re.fullmatch(r"[A-Za-z_]\w*", parent, re.ASCII)
        ):
            continue
        contents = mt.contents(index, sec, x.start, x.size)
        if not contents:
            continue
        if sec == ".bss":
            if contents != ("zero-filled", {}):
                continue
            proof = dict(zero_filled=True)
        else:
            if len(contents[1]) != 1:
                continue
            ((offset, dest),) = contents[1].items()
            if len(dest) != 3 or dest[0] not in index.exec or dest[1] != 0:
                continue
            label = mt.callback(index, dest[0], dest[2])
            if not label:
                continue
            proof = dict(nested_callback=label, nested_slot=offset)
        key = f".compoundliteral@{src}:{parent}+{slot}"
        if index.locals.names[key]:
            continue
        out[sec, x.start] = key, x.size, dict(parent=parent, parent_section=src, slot=slot, **proof)
    return out


def matches_entry(row, source, proof):
    """A proven dual-label entry remains one stock location with both names."""
    roles = {".init.text": "init_module", ".exit.text": "cleanup_module"}
    return bool(
        proof
        and row["scope"] == "module"
        and row["section"] in roles
        and roles[row["section"]] == row["symbol"]
        and row["aliases"] == proof["alias"]
        and "|" not in row["aliases"]
        and int(row["offset"]) == 0
        and int(row["size"]) == proof["size"]
        and proof["source"] == source
        and proof["slot"] % 4 == 0
        and 0 <= proof["slot"] <= proof["descriptor_size"] - 4
    )

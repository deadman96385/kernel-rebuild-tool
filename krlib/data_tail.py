"""Verify a final A32 initialized byte bounded by the next input's alignment.

The extra bytes belong to the link, never to the C object. Only a reader
with an independently observed writer is eligible for a body comparison.
"""
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

from . import build, byte_state, kernel_trial, link_audit, notifier, source_trial, state_link, stock
from .corpus_profile import checked_file, require
from .elfmod import Module


def section(path):
    """Keep real object boundaries, linkage and original (unrelocated) bytes."""
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        sections = list(elf.iter_sections())
        indices = [i for i, sec in enumerate(sections) if sec.name == ".data"]
        require(len(indices) == 1 and elf["e_machine"] == "EM_ARM" and elf.elfclass == 32
                and elf.little_endian and elf["e_type"] == "ET_REL", "expected one A32 .data")
        index, = indices
        sec = sections[index]
        require(sec["sh_type"] == "SHT_PROGBITS" and sec["sh_addralign"] == 4
                and sec["sh_flags"] & 7 == 3, "expected word-aligned writable data")
        entries = []
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            kind, bind = sym["st_info"]["type"], sym["st_info"]["bind"]
            if sym["st_shndx"] != index or kind == "STT_SECTION":
                continue
            if (sym.name, kind, bind, sym["st_size"]) == ("$d", "STT_NOTYPE", "STB_LOCAL", 0):
                continue
            require(sym.name and sym["st_size"] and kind == "STT_OBJECT"
                    and bind in ("STB_LOCAL", "STB_GLOBAL"), "unattributed data symbol")
            entries.append((sym["st_value"], sym.name, sym["st_size"], "d" if bind == "STB_LOCAL" else "D"))
        entries.sort()
        pos = 0
        require(entries and len({e[1] for e in entries}) == len(entries), "missing or duplicate data objects")
        for offset, _, size, _ in entries:
            require(offset >= pos and offset+size <= sec["sh_size"], "overlapping or invalid data objects")
            pos = offset+size
        relocations = []
        for rel in sections:
            if rel["sh_type"] in ("SHT_REL", "SHT_RELA") and rel["sh_info"] == index:
                for item in rel.iter_relocations():
                    at = item["r_offset"]
                    require(at % 4 == 0 and at+4 <= sec["sh_size"] and item["r_info_type"] == 2,
                            "unsupported initialized data relocation")
                    relocations.append(at)
        return sec.data(), entries, relocations


def placement(left, right, linked, symbol, image, table):
    """Account for all named offsets and the sole gap in two adjacent inputs."""
    a, before, first_refs = left
    b, after, _ = right
    ab, joined, linked_refs = linked
    end = len(a)
    boundary = (end+3) & ~3
    require(end % 4 == 1 and before[-1] == (end-1, symbol, 1, "d"), "expected final local byte")
    require(joined == before+[(boundary+off, name, size, kind) for off, name, size, kind in after]
            and len(ab) == boundary+len(b), "partial link changed data boundaries")
    require(all(pos+4 <= end-1 or pos >= boundary for pos in first_refs+linked_refs),
            "relocation overlaps final byte or alignment")
    indices = [i for i, (_, _, name) in enumerate(table) if name == symbol]
    require(len(indices) == 1, "missing or duplicate stock byte")
    start = indices[0]-len(before)+1
    require(0 < start and start+len(joined) < len(table), "unbounded stock inputs")
    base = table[start][0]
    require(0 <= base and base+len(ab) <= len(image.data) and (image.origin+base) % 4 == 0
            and table[start-1][0] < base, "invalid stock start")
    pos = 0
    for i, (off, name, size, kind) in enumerate(joined):
        require(off == (boundary if i == len(before) else pos)
                and table[start+i] == (base+off, kind, name)
                and image.addresses.get(name) == {image.origin+base+off},
                f"unexpected stock placement for {name}")
        pos = off+size
    require(pos == len(ab) and table[start+len(joined)][0] == base+pos, "unbounded linked tail")
    require(a[-1:] == ab[end-1:end] and ab[end-1:boundary] == image.data[base+end-1:base+boundary],
            "initializer or linker alignment bytes differ")
    return dict(stock_offset=base+end-1, object_offset=end-1, size=1, alignment_gap=boundary-end,
                next_symbol=after[0][1], next_offset=base+boundary, initializer=a[-1])


def conditional_writes(code, address, refs=None, target=None):
    """One CMP against zero, then MOVWNE, LDRBNE, MOVTNE and STRBNE.

    The value comes from a distinct base register. No other instruction
    can change flags, supply the pointer, or enter the middle of the copy.
    """
    require(len(code) % 4 == 0 and (refs is None) == (target is None), "invalid A32 byte writer")
    words = [word for word, in struct.iter_unpack("<I", code)]
    hits = []
    for i in range(1, len(words)-3):
        cmp, lo, read, hi, write = words[i-1:i+4]
        if cmp & 0xfff0ffff != 0xe3500000 or lo >> 20 != 0x130:
            continue
        ptr, src, base = lo >> 12 & 15, read >> 12 & 15, read >> 16 & 15
        if (max(ptr, src, base) >= 13 or len({ptr, src, base}) != 3 or src != cmp >> 16 & 15
                or hi & 0xfff0f000 != 0x13400000 | ptr << 12 or read & 0xfff00000 != 0x15d00000
                or write != 0x15c00000 | ptr << 16 | src << 12
                or state_link.mov_imm(hi) << 16 | state_link.mov_imm(lo) != address):
            continue
        if refs is not None:
            local = {k: v for k, v in refs.items() if (i-1)*4-4 < k[0] < (i+4)*4}
            if local != {(i*4, 43): (target,), ((i+2)*4, 44): (target,)}:
                continue
        if notifier.straight_line(words, i-1, i+3, refs):
            hits.append(dict(low=i*4, high=(i+2)*4, access=(i+3)*4, field=read & 4095,
                             action="write", width=1))
    return hits


def witness(code, address, action, refs=None, target=None):
    trace = byte_state.traces if action == "read" else conditional_writes
    hits = trace(code, address, refs, target)
    require(len(hits) == 1 and hits[0]["action"] == action, f"missing or ambiguous byte {action}")
    hit, = hits
    if action == "read":
        require(hit["low"]+4 == hit["high"] == hit["access"]-4, "expected consecutive MOVW/MOVT/LDRB")
    if refs is not None:
        used = {k: v for k, v in refs.items()
                if target in v or hit["low"]-4 < k[0] < hit["access"]+4}
        require(used == {(hit["low"], 43): (target,), (hit["high"], 44): (target,)},
                "unexpected byte reference")
    return hit


def compare(path, split, spec, key, observations, image, table, span):
    """Use the standard comparator with one independently bounded data entry."""
    label, reader = spec["symbol"], spec["reader"]
    module = Module(path, named_arm_calls=True)
    entries = kernel_trial.layout(path)
    require(entries.get(key) == (label, 1), "incorrect byte object")
    bodies = module.bodies()
    for role, action in (("reader", "read"), ("writer", "write")):
        name = spec[role]
        location = (".text."+name if split else ".text", name)
        require([k for k in bodies if k[1] == name] == [location] and bodies[location],
                f"ambiguous {role} body")
        code, refs = bodies[location]
        require(witness(code, 0, action, refs, key) == observations[role], f"different {role} access")
    unit = link_audit.imported_functions(image.data, image.origin, image.addresses, table,
                                         {"unit": path}, check_bss=True)["unit"]
    original = unit["functions"][reader]
    require(original == dict(status="unresolved", offset=observations["reader"]["high"]),
            "unexpected unbound reader")
    actual = kernel_trial.compare_tables(module, entries, dict(tables={label: 1}),
                                         image.data, image.origin, image.addresses)
    require(actual[label]["status"] == "agree", "different byte initializer")
    tables = {**unit["tables"], **actual}
    meta = dict(verified_bss_bases=unit["bss_bases"])
    result = kernel_trial.compare_functions(module, entries, tables, meta, image.data, image.origin,
                                            image.addresses, {reader: span})[reader]
    require(result["status"] == "agree" and result["checked_targets"].count(label) == 1,
            "incomplete byte reader comparison")
    return result


def verify(dev, cfg, spec, image, table, report, builds, root):
    """Replay each independent build and credit only the named reader."""
    require(isinstance(spec, dict) and set(spec) == {"source", "neighbor", "symbol", "reader", "writer"}
            and all(isinstance(v, str) and v for v in spec.values()), "invalid data tail recipe")
    source, neighbor, label = spec["source"], spec["neighbor"], spec["symbol"]
    reader, writer = spec["reader"], spec["writer"]
    require(cfg.get("partial_link") and report.get("partial_link", {}).get("sha256"),
            "missing full driver link evidence")
    link = cfg["partial_link"]
    order, linker = link["units"], Path(link["linker"])
    require(len(builds) == 4 and reader != writer and linker.is_absolute() and len(order) == len(set(order))
            and (source, neighbor) in zip(order, order[1:]) and all(set(b) == set(order) for b in builds),
            "expected paired regular and split builds with adjacent data inputs")
    require(len({b[n].resolve() for b in builds for n in order}) == 4*len(order),
            "expected independent input paths for each build")
    checked_file(linker, link["sha256"])
    checked_file(dev.stock_kernel, report["stock_sha256"])
    require(stock.kernel_bytes(dev.stock_kernel) == image.data and "data_tail" not in report,
            "changed stock or repeated byte verification")
    require(source in report["units"] and reader in report["functions"] and writer in report["functions"]
            and reader in report["units"][source]["functions"] and writer in report["units"][source]["functions"]
            and label in report["units"][source]["tables"], "unknown byte owner, target or witness")
    unit = report["units"][source]
    previous = unit["functions"][reader]
    row = report["functions"][reader]
    extent = unit["tables"][label]
    require(row["status"] == previous["status"] == "unresolved" and extent["status"] == "extent-diff"
            and extent["size"] == 1 and extent["section"] == ".data" and list(extent["image"]) == ["d", 4],
            "expected unresolved reader and aligned byte")
    observations = {}
    for role, action in (("reader", "read"), ("writer", "write")):
        name = spec[role]
        owner = report["functions"][name]
        span = owner["stock"]
        require(owner["sources"] == [source] and span == image.spans.get(name) and image.validate(name, span)
                and image.addresses[name] == {image.origin+span["offset"]}
                and sum(p == span["offset"] for p, _, _ in table) == 1
                and len(image.addresses.get(label, ())) == 1, f"ambiguous stock {role}")
        pos = span["offset"]
        observations[role] = witness(image.data[pos:pos+span["size"]], next(iter(image.addresses[label])), action)
    require(previous.get("offset") == observations["reader"]["high"], "unexpected unresolved target")

    results, records = [], []
    with TemporaryDirectory(dir=root) as work:
        for i, objects in enumerate(builds):
            inputs = [objects[name] for name in order]
            if i < 2:
                full = Path(work)/"full.o"
                subprocess.run([linker, "-r", "-o", full, *inputs], check=True)
                checked_file(full, report["partial_link"]["sha256"])
            a, b = objects[source], objects[neighbor]
            linked = Path(work)/"adjacent.o"
            subprocess.run([linker, "-r", "-o", linked, a, b], check=True)
            bounds = placement(section(a), section(b), section(linked), label, image, table)
            key = (".data", 0, bounds["object_offset"])
            for path in (a, linked):
                results.append(compare(path, i >= 2, spec, key, observations, image, table, row["stock"]))
            records.append(dict(objects={n: build.digest(objects[n]) for n in order}, linked=build.digest(linked),
                                placement=bounds))
    require(records[0] == records[1] and records[2] == records[3]
            and records[0]["placement"] == records[2]["placement"]
            and all(r == results[0] for r in results), "byte verification did not reproduce")
    report["data_tail"] = dict(**spec, witnesses=observations, regular=records[0], split=records[2],
                               comparisons=len(results), linker_sha256=link["sha256"])
    unit["functions"][reader] = dict(**results[0], original=previous, data_tail=label)
    row["status"] = "agree"
    report.update(source_trial.summarize(report["functions"], report["units"]))

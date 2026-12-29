"""Explain A32 instruction differences without changing a comparison verdict."""
from bisect import bisect_right
from collections import Counter, defaultdict
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

from . import build, builtins, kernel_trial, link_audit, linked, stock
from .config import ConfigError
from .elfmod import Module


def arm_ranges(obj, text_section=".text"):
    """Require ELF ARM mapping symbols. Exclude literal pools and Thumb code."""
    regions = defaultdict(set)
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            tag = sym.name.split(".")[0]
            section = sym["st_shndx"]
            if (tag in ("$a", "$t", "$d") and isinstance(section, int)
                    and elf.get_section(section).name == text_section):
                regions[sym["st_value"]].add(tag)
    return sorted(regions), regions


def stores(before, after):
    """Identify a permutation of distinct plain store instructions, never equivalence."""
    if (len(before) < 2 or before == after or Counter(before) != Counter(after)
            or any(w & 0xfff00000 != 0xe5800000 or w & 3 for w in before)):
        return
    bases = {w >> 16 & 15 for w in before}
    if len(bases) != 1 or 15 in bases or any(w >> 12 & 15 == 15 for w in before):
        return
    offsets = [w & 0xfff for w in before]
    if len(set(offsets)) != len(offsets):
        return
    return dict(base=bases.pop(), stock=offsets, candidate=[w & 0xfff for w in after])


def destination(word, pc):
    imm = ((word & 0xffffff) ^ 0x800000)-0x800000
    return pc+8+4*imm


def distance(caller, offset, before, after, layout, spans):
    """Account for a local branch displacement using contiguous named extents."""
    if (before == after or before >> 24 not in (0xea, 0xeb) or before >> 24 != after >> 24
            or caller not in layout or caller not in spans):
        return
    pos, size = layout[caller]
    current = spans[caller]
    if offset % 4 or not 0 <= offset <= size-4 or current.get("size") != size:
        return
    stock_dest = destination(before, current["offset"]+offset)
    obj_dest = destination(after, pos+offset)
    labels = [n for n, (start, _) in layout.items() if start == obj_dest]
    if len(labels) != 1 or spans.get(labels[0], {}).get("offset") != stock_dest:
        return
    target = labels[0]
    lo, hi = sorted((pos, obj_dest))
    if lo == hi:
        return
    order = sorted((start, length, name) for name, (start, length) in layout.items()
                   if lo <= start <= hi)
    sign = 1 if pos < obj_dest else -1
    changes = []
    for (start, length, name), (end, _, following) in zip(order, order[1:]):
        src, nxt = spans.get(name, {}), spans.get(following, {})
        if (not src.get("size") or not nxt.get("size") or start+length != end
                or src["offset"]+src["size"] != nxt["offset"]):
            return
        if length != src["size"]:
            changes.append(dict(symbol=name, stock=src["size"], candidate=length,
                                contribution=sign*(length-src["size"])))
    delta = (obj_dest-pos)-(stock_dest-current["offset"])
    if not changes or sum(c["contribution"] for c in changes) != delta:
        return
    return dict(target=target, offset=offset, operation="bl" if before >> 24 == 0xeb else "b",
                stock_distance=stock_dest-current["offset"], candidate_distance=obj_dest-pos,
                delta=delta, changes=changes)


def store_groups(code, raw, offsets, refs):
    """Report short swaps separately, never group writes across a call or a relocation."""
    groups, pending = [], []
    for offset in offsets:
        pending.append(offset)
        if len(pending) < 2:
            continue
        first = pending[0]
        if offset-first > 32 or any(first-4 < p < offset+4 for p, _ in refs):
            return
        def words(buf):
            return [struct.unpack_from("<I", buf, p)[0] for p in pending]
        info = stores(words(raw), words(code))
        if not info:
            continue
        for p in range(first, offset, 4):
            if p in pending:
                continue
            word, = struct.unpack_from("<I", code, p)
            # Permit only an unchanged store through this base or a register
            # copy that leaves the base and the program counter untouched.
            if (word & 0xfff00000 == 0xe5800000 and (word >> 16 & 15) == info["base"]
                    and (word >> 12 & 15) != 15 and not word & 3):
                continue
            if word & 0xffff0ff0 != 0xe1a00000 or word >> 12 & 15 in (info["base"], 15):
                return
        groups.append(dict(instructions=pending, **info))
        pending = []
    if not pending:
        return groups


def analyze(obj, unit, data, spans):
    bodies = Module(obj, named_arm_calls=True).bodies()
    layout = {n: (at, size) for (sec, _, at), (n, size) in kernel_trial.layout(obj).items()
              if sec == ".text"}
    starts, regions = arm_ranges(obj)
    result = {}
    for name, row in unit["functions"].items():
        span, body = spans.get(name, {}), bodies.get((".text", name))
        if row["status"] != "code-diff" or not body or name not in layout or "offset" not in span:
            continue
        code, refs = body
        pos, size = layout[name]
        offsets = row["word_offsets"]
        if (len(offsets) != row["different_words"] or not offsets or size != span["size"] or size != len(code)
                or offsets != sorted(set(offsets)) or any(p % 4 for p in offsets)
                or offsets[0] < 0 or offsets[-1]+4 > size):
            continue
        index = bisect_right(starts, pos+offsets[0])-1
        if (index < 0 or regions[starts[index]] != {"$a"}
                or (index+1 < len(starts) and starts[index+1] < pos+offsets[-1]+4)
                or any(abs(p-q) < 4 for p, _ in refs for q in offsets)):
            continue
        raw = data[span["offset"]:span["offset"]+size]
        if len(offsets) == 1:
            before, after = [struct.unpack_from("<I", buf, offsets[0])[0] for buf in (raw, code)]
            info = distance(name, offsets[0], before, after, layout, spans)
            if info:
                result[name] = dict(kind="local-branch", **info)
        elif groups := store_groups(code, raw, offsets, refs):
            result[name] = dict(kind="store-order", groups=groups)
    return result


def explain(dev, run, check=False):
    report = link_audit.audit(dev, run, check=True)
    objects = link_audit.imported_objects(linked.location(dev, run)/"out/kernel", report["inputs"])
    if not objects:
        raise ConfigError("explain-linked requires imported source objects")
    folder = dev.reports/"linked"/run
    return write_report(dev, run, objects, report["stock"]["imported"], folder/"audit.json",
                        folder/"differences.json", check)


def explain_source(dev, name, report, check=False):
    """Use the archive already verified by source_trial.run."""
    objects = {src: (Path(report["archive"])/src).with_suffix(".o") for src in report["units"]}
    folder = dev.reports/"source-trials"
    return write_report(dev, name, objects, report["units"], folder/(name+".json"),
                        folder/"differences"/(name+".json"), check)


def write_report(dev, run, objects, units, audit, dest, check):
    data = stock.kernel_bytes(dev.stock_kernel)
    table = builtins.symbol_table(data)[1]
    labels = Counter(n for _, _, n in table)
    starts = Counter(p for p, _, _ in table)
    spans = {n: v for n, v in builtins.text_spans(data, None, table).items()
             if "offset" in v and labels[n] == starts[v["offset"]] == 1}
    explanations = {}
    affected = defaultdict(list)
    for src, obj in sorted(objects.items()):
        rows = analyze(obj, units[src], data, spans)
        if rows:
            explanations[src] = rows
        for name, row in rows.items():
            for item in row.get("changes", []):
                affected[src+"/"+item["symbol"]].append(name)
    result = dict(run=run, audit_sha256=build.digest(audit), units=explanations,
                  affected_callers={k: sorted(v) for k, v in affected.items()},
                  scope="Diagnostic only. All explained instruction differences remain open.")
    serialized = json.dumps(result, sort_keys=True, indent=2)+"\n"
    if check:
        if not dest.is_file() or dest.read_text() != serialized:
            raise ConfigError(f"instruction difference replay differs from {dest}")
    else:
        build.put(dest, serialized)
    print(dest, dict(Counter(r["kind"] for rows in explanations.values() for r in rows.values())))
    return result

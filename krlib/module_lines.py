"""Generate independent diagnostic line probes from repeated A32 literal differences."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import re
import struct

from . import build, donor_functions, module_bodies, module_context, native
from .config import ConfigError


def literal(word):
    """Unconditional MOVW or MOV immediate. Exclude PC writes and flag updates."""
    if word >> 12 & 15 == 15:
        return
    if word & 0xfff00000 == 0xe3000000:
        return (word >> 16 & 15)*4096 + (word & 4095)
    if word & 0xffff0000 == 0xe3a00000:
        return module_context.immediate(word)


def classify(a, b, key):
    """Screen normalized words only. The result never grants verification credit."""
    left, old = a.bodies[key]
    right, new = b.bodies[key]
    if len(left) != len(right) or len(left) % 4:
        return "unsupported", []
    changes = [(i*4, x, y) for i, ((x,), (y,)) in enumerate(zip(
        struct.iter_unpack("<I", left), struct.iter_unpack("<I", right))) if x != y]
    if not changes:
        return "unchanged", []
    if sorted(x for _, x, _ in changes) == sorted(y for _, _, y in changes):
        return "same-word-multiset", []
    occupied = {pos for pos, _ in old.keys() | new.keys()}
    values = []
    for pos, x, y in changes:
        stock, trial = literal(x), literal(y)
        if pos in occupied or (x ^ y) & 0xf000 or stock is None or trial is None or stock == trial:
            return "other", []
        values.append(dict(offset=pos, stock=stock, trial=trial))
    if len({v["stock"]-v["trial"] for v in values}) != 1:
        return "mixed-literals", []
    for index in (a, b):
        mapping = index.instructions(key)
        if mapping is None or {pos for pos, tag in mapping if tag == "data"} & {v["offset"] for v in values}:
            return "unsupported", []
    return "uniform-literals", values


def consensus(witnesses):
    """Allow a dominant source region only when minority offsets lie entirely outside it."""
    votes = defaultdict(list)
    for w in witnesses:
        offsets = {v["stock"]-v["trial"] for v in w["values"]}
        if len(offsets) != 1:
            return []
        votes[offsets.pop()].append(w)
    for delta, candidates in votes.items():
        if len(candidates)*2 <= len(witnesses):
            continue
        lines = [v["trial"] for w in candidates for v in w["values"]]
        low, high = min(lines), max(lines)
        if all(not low <= v["trial"] <= high for d, group in votes.items() if d != delta
               for w in group for v in w["values"]):
            return candidates
    return []


def directive(data, witnesses, mapped):
    """Use a single source-wide hypothesis supported by distinct symbols and lines."""
    if len({w["symbol"] for w in witnesses}) < 2:
        return
    values = [v for w in witnesses for v in w["values"]]
    offsets = {v["stock"]-v["trial"] for v in values}
    if len(offsets) != 1 or len({v["trial"] for v in values}) < 2:
        return
    delta, = offsets
    prefix = data.index(b"\n")+1 if mapped else 0
    source = data[prefix:]
    clean = donor_functions.mask(source)
    first = re.search(rb"(?m)^[ \t]*\S", clean)
    if (not first or not re.match(rb"[ \t]*#\s*include\b", clean[first.start():])
            or re.search(rb"(?m)^[ \t]*#[ \t]*(?:line\b|\d)", clean)):
        return
    line = source.count(b"\n", 0, first.start())+1
    limit = len(source.splitlines())
    if (not delta or line+delta <= 0 or limit+delta > 2147483647
            or any(not line <= v["trial"] <= limit for v in values)):
        return
    return prefix+first.start(), line, delta


def probe(dev, files, info, control):
    """Use the pinned control as a discovery input, never edit its sources in place."""
    if any(info[k] != control[k] for k in ("revision", "sources", "files", "flags", "compiler_sha256")):
        raise ConfigError("line probe inputs differ from the control")
    groups, counts = defaultdict(list), defaultdict(Counter)
    for filename, result in sorted(control["comparisons"].items()):
        stem = result["stem"]
        old, new = dev.stock/native.relative(filename), Path(control["archive"])/(stem+".ko")
        if build.digest(old) != result["stock_sha256"] or build.digest(new) != result["trial_sha256"]:
            raise ConfigError("changed module line probe inputs")
        a, b = module_bodies.Index(old, stem), module_bodies.Index(new, stem)
        for row in result["functions"]:
            if row["status"] != "code-diff" or len(row["sources"]) != 1 or "private" in row:
                continue
            src, = row["sources"]
            key = row["section"], row["symbol"]
            reason, values = classify(a, b, key)
            counts[src][reason] += 1
            if values:
                groups[src].append(dict(stem=stem, section=key[0], symbol=key[1], values=values))
    info["control_code_differences"] = dict(counts)
    info["line_probes"] = {}
    for src, observations in sorted(groups.items()):
        witnesses = consensus(observations)
        data = files[src]
        point = directive(data, witnesses, src in info.get("diagnostics", {}))
        if not point:
            continue
        pos, line, delta = point
        info["line_probes"][src] = dict(line=line, delta=delta, witnesses=witnesses,
                                        excluded=[w for w in observations if w not in witnesses],
                                        control_sha256=info["files"][src])
        files[src] = data[:pos] + f"#line {line+delta}\n".encode("ascii") + data[pos:]
        info["files"][src] = sha256(files[src]).hexdigest()
    if not info["line_probes"]:
        raise ConfigError("no repeated source line shifts in module control")

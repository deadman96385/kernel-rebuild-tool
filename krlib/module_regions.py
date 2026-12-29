"""Infer bounded diagnostic #line changes. Only subsequent module comparisons confer credit."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import re
import struct

from . import build, donor_functions, module_bodies, module_lines, native
from .config import ConfigError
from .workspace import identifier


def macros(files):
    """Recognize function-like macros that directly expand the line number."""
    names = set()
    for path, data in files.items():
        if not path.endswith(".h") or b"__LINE__" not in data:
            continue
        clean = donor_functions.mask(re.sub(rb"\\\r?\n", b"", data))
        names.update(re.findall(rb"(?m)^[ \t]*#[ \t]*define[ \t]+(\w+)\([^\n]*\b__LINE__\b", clean))
    return names


def diagnostics(clean, names):
    """A nested macro may report the closing line of the enclosing statement."""
    result = set()
    for match in re.finditer(rb"\b(__LINE__|\w+(?=[ \t]*\())\b", clean):
        if match[1] != b"__LINE__" and match[1] not in names:
            continue
        end = re.search(rb"[;{}]", clean[match.end():])
        if end and end[0] == b";":
            start = clean.count(b"\n", 0, match.start())+1
            count = clean.count(b"\n", match.end(), match.end()+end.start())
            result.update(range(start, start+count+1))
    return result


def boundaries(source, clean):
    """Only insert between top-level definitions, outside continuations and conditionals."""
    if re.search(rb"(?m)^[ \t]*#[ \t]*(?:line\b|\d|[^\n]*\b__LINE__\b)", clean):
        return []
    depth = braces = 0
    continued = False
    points = []
    for i, (line, tokens) in enumerate(zip(source.split(b"\n"), clean.split(b"\n")), 1):
        directive = re.match(rb"^[ \t]*#[ \t]*(\w+)", tokens)
        if not continued and directive:
            if directive[1] in (b"if", b"ifdef", b"ifndef"):
                depth += 1
            elif directive[1] == b"endif":
                depth -= 1
                if depth < 0:
                    return []
        elif not continued:
            braces += tokens.count(b"{")-tokens.count(b"}")
            if (not depth and not braces and tokens.strip() == b"}"
                    and re.fullmatch(rb"}[ \t]*(?:/\*[^\n]*\*/|//[^\n]*)?[ \t\r]*", line)):
                points.append(i+1)
        continued = line.rstrip().endswith(b"\\")
    return [] if depth or continued else points


def mixed(a, b, key):
    """An inline site can extend two proven regions, but never establish one."""
    left, _ = a.bodies[key]
    right, _ = b.bodies[key]
    values = []
    # classify already checked equal sizes, literal encodings, registers and relocation sites.
    for i, ((x,), (y,)) in enumerate(zip(struct.iter_unpack("<I", left), struct.iter_unpack("<I", right))):
        if x != y:
            values.append(dict(offset=4*i, stock=module_lines.literal(x), trial=module_lines.literal(y)))
    for index in (a, b):
        mapping = index.instructions(key)
        if mapping is None or {p for p, tag in mapping if tag == "data"} & {v["offset"] for v in values}:
            return []
    return values


def infer(data, witnesses, controls, names, mapped=False):
    """One interval per distinct well-supported shift, restoring original lines after each."""
    prefix = b""
    if mapped:
        prefix, sep, data = data.partition(b"\n")
        if not sep or not re.fullmatch(rb'#line 1 "[^"\r\n]+"', prefix):
            return
        prefix += sep
    clean = donor_functions.mask(data)
    points = boundaries(data, clean)
    if not points:
        return
    diagnostic = diagnostics(clean, names)
    by_delta, extra = defaultdict(list), []
    for row in witnesses:
        values = row["values"]
        if not values or any(v["trial"] not in diagnostic for v in values):
            continue
        offsets = {v["stock"]-v["trial"] for v in values}
        if len(offsets) == 1:
            by_delta[offsets.pop()].append(row)
        else:
            extra.append(row)
    if not by_delta:
        return
    spans = {}
    for delta, group in by_delta.items():
        numbers = {v["trial"] for w in group for v in w["values"]}
        if not delta or len(numbers) < 2 or len({w["symbol"] for w in group}) < 2:
            return
        spans[delta] = numbers
    for row in extra:
        for value in row["values"]:
            delta = value["stock"]-value["trial"]
            if delta not in spans:
                return
            spans[delta].add(value["trial"])
    lines = data.split(b"\n")
    protected = sorted(set(controls) & diagnostic)
    regions, changes = [], {}
    for delta in sorted(spans, key=lambda d: min(spans[d])):
        low, high = min(spans[delta]), max(spans[delta])
        start = max((p for p in points if p <= low), default=0)
        end = min((p for p in points if p > high), default=len(lines)+1)
        if (not start or start+delta <= 0 or end-1+delta > 2147483647
                or any(start <= p < end for p in protected)
                or (regions and regions[-1]["end"] > start)):
            return
        regions.append(dict(start=start, end=end, delta=delta, first=low, last=high,
                            witnesses=by_delta[delta]))
        changes[start] = start+delta
        if end <= len(lines):
            changes[end] = end
    for line, number in sorted(changes.items(), reverse=True):
        lines.insert(line-1, f"#line {number}".encode())
    return prefix+b"\n".join(lines), dict(regions=regions, protected=protected, mixed=extra)


def fixed_lines(index, key):
    """Protect matching diagnostic literals, not coincidental numeric constants in unrelated code."""
    code, refs = index.bodies[key]
    if len(code) % 4 or not any(t[0] == "string" and re.search(rb"%[diu]", t[1])
               for targets in refs.values() for t in targets):
        return set()
    return {value for word, in struct.iter_unpack("<I", code)
            if (value := module_lines.literal(word)) is not None}


def probe(dev, files, info, control):
    """Prepare a private input variant of an already pinned module trial."""
    if any(info[k] != control[k] for k in ("revision", "sources", "files", "flags", "compiler_sha256")):
        raise ConfigError("region probe inputs differ from the control")
    if (files.keys() != info["files"].keys() or
            any(sha256(files[src]).hexdigest() != digest for src, digest in info["files"].items())):
        raise ConfigError("changed module region source")
    groups, protected, counts = defaultdict(list), defaultdict(set), defaultdict(Counter)
    for filename, result in sorted(control["comparisons"].items()):
        stem = identifier(result["stem"])
        old, new = dev.stock/native.relative(filename), Path(control["archive"])/(stem+".ko")
        if build.digest(old) != result["stock_sha256"] or build.digest(new) != result["trial_sha256"]:
            raise ConfigError("changed module region inputs")
        a, b = module_bodies.Index(old, stem), module_bodies.Index(new, stem)
        for row in result["functions"]:
            if len(row["sources"]) != 1 or "private" in row:
                continue
            src, = row["sources"]
            key = row["section"], row["symbol"]
            if src not in info["sources"][stem] or not a.bodies.get(key) or not b.bodies.get(key):
                continue
            if row["status"] == "agree":
                protected[src].update(fixed_lines(b, key))
            elif row["status"] == "code-diff":
                reason, values = module_lines.classify(a, b, key)
                counts[src][reason] += 1
                if reason == "mixed-literals":
                    values = mixed(a, b, key)
                if values:
                    groups[src].append(dict(stem=stem, section=key[0], symbol=key[1], values=values))
    names = macros(files)
    changes = {}
    for src, observations in sorted(groups.items()):
        result = infer(files[src], observations, protected[src], names, src in info.get("diagnostics", {}))
        if result:
            changes[src] = result
    if not changes:
        raise ConfigError("no supported diagnostic regions in module control")
    info["control_code_differences"] = dict(counts)
    info["line_probes"] = {}
    info["files"] = info["files"].copy()
    for src, (updated, proof) in changes.items():
        proof["control_sha256"] = info["files"][src]
        info["line_probes"][src] = proof
        files[src] = updated
        info["files"][src] = sha256(updated).hexdigest()

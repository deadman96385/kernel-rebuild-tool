"""Rank open ARM bodies by recurring field offsets and constants, without credit."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
import csv
import difflib
import json
from pathlib import Path
import re

from . import arm_differences, build, corpus_delta, corpus_profile as cp, driver, linked, native, stock
from .config import Device
from .elfmod import Module
from .workspace import identifier


def decode(word):
    """Return the invariant bits, operation and operand for a few A32 immediate forms."""
    if word >> 28 == 15 or (word >> 12 & 15) in (13, 15):
        return
    if word & 0x0ff00000 == 0x03000000:
        return word & ~0xf0fff, "movw", (word >> 4 & 0xf000) | (word & 4095)
    if word >> 16 & 15 in (13, 15):
        return
    if word & 0x0f200000 == 0x05000000:  # pre-indexed, no writeback
        op = ("ldr" if word & (1 << 20) else "str") + ("b" if word & (1 << 22) else "")
        return word & ~4095, op, (1 if word & 1 << 23 else -1) * (word & 4095)
    if word & 0x0e000000 == 0x02000000:
        op = {2: "sub", 4: "add", 10: "cmp", 13: "mov"}.get(word >> 21 & 15)
        if not op or (op == "cmp" and word & 0x10f000 != 0x100000) or (op == "mov" and word & 0xf0000):
            return
        shift, value = 2 * (word >> 8 & 15), word & 255
        return word & ~4095, op, ((value >> shift) | (value << (32-shift))) & 0xffffffff


def operands(body, raw, result, start, mapping):
    code, refs = body
    offsets = result.get("word_offsets", [])
    if (result.get("status") != "code-diff" or not offsets or offsets != sorted(set(offsets))
            or result["different_words"] != len(offsets) or start % 4 or len(raw) != len(code)):
        return
    starts, regions = mapping
    findings = []
    for pos in offsets:
        i = bisect_right(starts, start+pos)-1
        if (pos < 0 or pos % 4 or pos+4 > len(raw) or i < 0 or regions[starts[i]] != {"$a"}
                or i+1 < len(starts) and starts[i+1] < start+pos+4
                or any(abs(p-pos) < 4 for p, _ in refs)):
            return
        a, b = [decode(int.from_bytes(buf[pos:pos+4], "little")) for buf in (code, raw)]
        if not a or not b or a[:2] != b[:2] or a[2] == b[2]:
            return
        findings.append((pos, a[1], a[2], b[2]))
    return findings


def rank(rows):
    counts = defaultdict(set)
    for r in rows:
        counts[r["family"], r["delta"]].add(r["offset"])
    for r in rows:
        r["locations"] = len(counts[r["family"], r["delta"]])
    return sorted(rows, key=lambda r: (-r["locations"], r["family"], r["delta"], r["source"],
                                       r["offset"], r["at"]))


def clusters(rows):
    """Separate same-direction changes from permutations of several offsets."""
    groups = defaultdict(list)
    for row in rows:
        groups[row["offset"]].append(row)
    units = defaultdict(list)
    for group in groups.values():
        signatures = {(r["family"], r["delta"]) for r in group}
        if len(signatures) != 1:
            continue
        first = group[0]
        units[str(Path(first["source"]).parent), first["family"], first["delta"]].append(first)
    return [dict(directory=d, family=f, delta=k, locations=len(sites),
                 files=len({s["source"] for s in sites}), examples=sorted(s["symbol"] for s in sites)[:5])
            for (d, f, k), sites in sorted(units.items(), key=lambda a: (-len(a[1]), a[0]))
            if len(sites) > 1]


def diagnostic_patch(rel, text, macro, definition, rows):
    """Propose line markers only for corroborated uses of a line-reporting macro."""
    cp.require(re.fullmatch(r"[a-zA-Z_]\w*", macro) and
               len(re.findall(r"^#define\s+"+macro+r"\([^\n]*\b__LINE__\b", definition, re.M)) == 1,
               "expected a unique diagnostic macro with __LINE__")
    original = text.splitlines(keepends=True)
    cp.require(not re.search(r"^\s*#\s*(?:line\b|[0-9])", text, re.M), "source already remapped")
    revised, seen = original.copy(), {}
    for row in rows:
        if row["source"] != rel or row["operation"] not in ("mov", "movw"):
            continue
        old, new = int(row["compiled"]), int(row["stock"])
        if not 0 < old <= len(original) or not re.fullmatch(
                r"[ \t]*"+macro+r"\([^\n]*\);[ \t]*\n", original[old-1]):
            continue
        cp.require(0 < new < 2**31 and new != old and seen.setdefault(old, new) == new,
                   "conflicting diagnostic line numbers")
        revised[old-1] = f"#line {new}\n"+original[old-1]+f"#line {old+1}\n"
    cp.require(len(seen) >= 2, "need at least two independent diagnostic sites")
    return "".join(difflib.unified_diff(original, "".join(revised).splitlines(True),
                                        fromfile="a/"+rel, tofile="b/"+rel))


def store_order(body, raw, result, start, mapping):
    """Describe permutations only. The original code mismatch remains open."""
    from .module_order import pattern
    code, refs = body
    positions = result.get("word_offsets", [])
    if (result.get("status") != "code-diff" or len(code) != len(raw) or start % 4
            or len(positions) < 2 or len(positions) != result.get("different_words")
            or positions != sorted(set(positions)) or positions[0] < 0 or positions[-1]+4 > len(raw)
            or any(i % 4 for i in positions)
            or any(abs(i-j) < 4 for i in positions for j, _ in refs)):
        return
    starts, regions = mapping
    for pos in positions:
        i = bisect_right(starts, start+pos)-1
        if i < 0 or regions[starts[i]] != {"$a"}:
            return
    def words(data):
        return b"".join(data[pos:pos+4] for pos in positions)
    match = pattern(words(raw), words(code), set())
    if not match or match["instruction"] != "str" or match["bases"] != 1 or match["changed"] != len(positions):
        return
    def displacement(data):
        return [int.from_bytes(data[pos:pos+4], "little") & 4095 for pos in positions]
    def order(values):
        if values == sorted(values):
            return "ascending"
        return "descending" if values == sorted(values, reverse=True) else "mixed"
    offsets = displacement(raw)
    contiguous = positions[-1]-positions[0] == 4*(len(positions)-1)
    distinct = len(set(offsets)) == len(offsets)
    aligned = not any(offset % 4 for offset in offsets)
    return dict(contiguous=contiguous, distinct=distinct, aligned=aligned,
                stock_order=order(offsets), compiled_order=order(displacement(code)),
                positions=",".join(map(str, positions)), stock=match["stock"], compiled=match["compiled"])


def run(dev, primary, trial, check=False, checkpoint=None, stores=False):
    folder = dev.reports/"corpus"/identifier(primary)
    basis, dest = corpus_delta.basis(dev, primary, checkpoint)
    _, meta, active = corpus_delta.read(basis)
    cp.require(meta["run"] == primary and meta["device"] == dev.name, "wrong inventory")
    suffix = ""
    if identifier(trial) != primary:
        cp.require(trial in {c["run"] for c in meta["linked_controls"]}, "unknown comparison")
        suffix = "-"+trial
    _, manifest, out, data = linked.artifacts(dev, trial)
    cp.require(manifest["stock_sha256"] == meta["stock_sha256"], "wrong stock")
    pin = (trial+"/" if suffix else "")+"linked.json"
    cp.checked_file(linked.location(dev, trial)/"linked.json", meta["inputs"][pin])

    def read(name):
        path = (basis if name == "functions" and not suffix else folder)/(name+suffix+".tsv")
        cp.checked_file(path, meta["reports"][path.name])
        with path.open() as stream:
            yield from csv.DictReader(stream, delimiter="\t")

    units, candidates = defaultdict(list), defaultdict(list)
    for unit in read("objects"):
        units[unit["source"]].append(unit)
    for row in read("functions"):
        if row["scope"] != "builtin" or row["object_status"] != "code-diff/agree":
            continue
        base = active[tuple(row[k] for k in corpus_delta.IDENTITY[:4])]
        cp.require(all(base[k] == row[k] for k in corpus_delta.IDENTITY), "changed location")
        if base["status"] == "open":
            candidates[row["source"]].append(row)
    image, control = cp.Image(stock.kernel_bytes(dev.stock_kernel)), cp.Image(data)
    found, counts = [], Counter()
    for source, rows in sorted(candidates.items()):
        if len(units[source]) != 1:
            counts["ambiguous unit"] += len(rows)
            continue
        unit, = units[source]
        obj = out/native.relative(unit["object"])
        cp.checked_file(obj, unit["object_sha256"])
        mod = Module(obj, named_arm_calls=True)
        bodies, mapping = mod.bodies(), None
        for row in rows:
            name, off, size = row["symbol"], int(row["offset"]), int(row["size"])
            key = (".text", name)
            body = bodies.get(key)
            if not body or control.compare(name, body) != "agree":
                counts["other section or bindings"] += 1
                continue
            span = image.spans[name]
            cp.require((span["offset"], span["size"]) == (off, size), "wrong span")
            diff = driver.compare_body(image.data, image.origin, span, body, image.addresses)
            cp.require(diff["status"] == "code-diff", "stale object comparison")
            if diff["different_words"] > len(diff["word_offsets"]):
                counts["truncated"] += 1
                continue
            if mapping is None:
                mapping = arm_differences.arm_ranges(obj)
            if stores:
                entry = store_order(body, image.data[off:off+size], diff, mod.functions[key][0][0], mapping)
                if entry:
                    found.append(dict(source=source, symbol=name, offset=off, size=size, **entry))
                    counts["store permutations"] += 1
                else:
                    counts["other differences"] += 1
                continue
            changes = operands(body, image.data[off:off+size], diff, mod.functions[key][0][0], mapping)
            if not changes:
                counts["other differences"] += 1
                continue
            counts["constant differences"] += 1
            for pos, op, old, new in changes:
                family = "memory" if op.startswith(("ldr", "str")) else "constant"
                found.append(dict(source=source, symbol=name, offset=off, size=size, at=pos,
                                  family=family, operation=op, compiled=old, stock=new, delta=new-old))
    if stores:
        selected = [r for r in found if r["contiguous"] and r["distinct"] and r["aligned"]]
        fields = ("source symbol offset size contiguous distinct aligned stock_order compiled_order "
                  "positions stock compiled").split()
        result = dict(primary=primary, trial=trial, inventory=build.digest(basis/"summary.json"), counts=counts,
                      selected=len(selected), stock_order=Counter(r["stock_order"] for r in selected),
                      transitions=Counter(r["compiled_order"]+" to "+r["stock_order"] for r in selected),
                      scope="Search hints only. Store order can affect behavior. No credit.")
        stem = "store-order-"+trial
        cp.save(dest, {stem+".tsv": cp.tsv(found, fields),
                       stem+".json": json.dumps(result, sort_keys=True, indent=2)+"\n"}, check)
        return result
    fields = "locations family delta source symbol offset size at operation compiled stock".split()
    text = cp.tsv(rank(found), fields)
    result = dict(primary=primary, trial=trial, scope="Search leads only. All bodies stay open.",
                  inventory=build.digest(basis/"summary.json"), counts=counts,
                  candidates=sum(counts.values()), changes=len(found), clusters=clusters(found))
    stem = "constants-"+trial
    cp.save(dest, {stem+".tsv": text, stem+".json": json.dumps(result, sort_keys=True, indent=2)+"\n"}, check)
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("device")
    p.add_argument("primary")
    p.add_argument("trial")
    p.add_argument("--checkpoint")
    p.add_argument("--stores", action="store_true", help="report same-base store permutations separately")
    p.add_argument("--check", action="store_true")
    a = p.parse_args()
    print(run(Device(a.device), a.primary, a.trial, a.check, a.checkpoint, a.stores))

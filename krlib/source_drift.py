"""Explain open ARM bodies by a difference shared across a source file. Leads only, never credit.

One wrong header or donor revision shows up in many functions at once: every field after an
added member moves by the same amount, every line number moves by the same count, or every
caller misses the same log call. Fixing that one cause closes the whole group.
"""
import argparse
from collections import Counter, defaultdict
import csv
import difflib
import json
import re

from . import corpus_profile as cp, linked, stock
from .config import Device
from .workspace import identifier

LIMIT = 3000                        # instructions. Longer bodies align too slowly to scan in bulk
MEMORY = re.compile(r"^(?:ldr|str)\w*$")
BASED = re.compile(r"\[(\w+), #(-?(?:0x)?[0-9a-f]+)\]")
NUMBER = re.compile(r"#(-?(?:0x)?[0-9a-f]+)")
REGISTER = re.compile(r"\b(?:r\d+|sb|sl|fp|ip|lr)\b")


def decode(cs, data, origin, span, names):
    """(shape, mnemonic, operands, call target) per word. The shape hides registers and immediates."""
    begin, size = span["offset"], span["size"]
    result = []
    for at in range(begin, begin+size-3, 4):
        item = next(cs.disasm_lite(data[at:at+4], origin+at), None)
        if item is None:
            result.append(("data", "data", "", None))
            continue
        _, _, op, text = item
        target = None
        if op in ("bl", "b") or re.fullmatch(r"bl?(?:eq|ne|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)", op):
            dest = int(text.lstrip("#"), 0)-origin
            target = names.get(dest) if not begin <= dest < begin+size else None
            text = target or ""
            shape = op, target or "local"
        else:
            shape = op, REGISTER.sub("R", NUMBER.sub("#", text))
        result.append((shape, op, text, target))
    return result


def number(text):
    return int(text, 0)


def pairs(a, b):
    """Differences between two aligned bodies, as (kind, detail)."""
    match = difflib.SequenceMatcher(None, [x[0] for x in a], [x[0] for x in b], autojunk=False)
    calls = Counter()
    for tag, i1, i2, j1, j2 in match.get_opcodes():
        if tag != "equal":
            calls.update(x[3] for x in a[i1:i2] if x[3])
            calls.subtract(x[3] for x in b[j1:j2] if x[3])
            continue
        for x, y in zip(range(i1, i2), range(j1, j2)):
            _, op, left, _ = a[x]
            right = b[y][2]
            if left == right:
                continue
            u, v = NUMBER.findall(left), NUMBER.findall(right)
            if u == v:
                yield "registers", ""
            elif len(u) != 1 or len(v) != 1:
                yield "other", op
            elif MEMORY.match(op) and (m := BASED.search(left)) and (n := BASED.search(right)):
                if m[1] in ("sp", "pc"):
                    yield "stack", ""
                else:
                    yield "field", (number(m[2]), number(n[2]))
            elif op == "movt" or op == "movw" and any(
                    s[k+1:k+9] and any(t[1] == "movt" and t[2].split(",")[0] == s[k][2].split(",")[0]
                                       for t in s[k+1:k+9]) for s, k in ((a, x), (b, y))):
                yield "address", ""
            elif op in ("mov", "movw", "cmp", "mvn"):
                yield "constant", (number(u[0]), number(v[0]))
            elif op in ("add", "sub") and not re.search(r"\b(?:sp|pc)\b", left):
                yield "field", (number(u[0]), number(v[0]))
            else:
                yield "stack" if "sp" in left else "other", op
    for name, count in calls.items():
        if count:
            yield "call", (name, "stock" if count > 0 else "linked")


def summarize(findings, minimum):
    """Group by source file. A cause needs several independent functions."""
    rows, shifts = [], defaultdict(dict)
    for source, functions in findings.items():
        causes = defaultdict(set)
        examples = defaultdict(Counter)
        for symbol, items in functions.items():
            for kind, detail in items:
                if kind in ("field", "constant"):
                    key = kind, detail[0]-detail[1]
                    examples[key][detail] += 1
                elif kind == "call":
                    key = detail
                else:
                    continue
                causes[key].add(symbol)
        calls = {k: s for k, s in causes.items() if k[1] in ("stock", "linked") and len(s) >= minimum}
        if len(calls) >= 6:
            # Many different calls changed: one other revision of the file, not many separate causes.
            symbols = set().union(*calls.values())
            top = sorted(calls, key=lambda k: (-len(calls[k]), k))[:4]
            rows.append(dict(source=source, cause="other-revision", functions=len(symbols), only_cause=0,
                             hint=f"{len(calls)} different calls changed, such as {', '.join(k[0] for k in top)}. "
                                  "Look for another donor revision of this file",
                             examples="|".join(sorted(symbols)[:5])))
        for key, symbols in causes.items():
            if len(symbols) < minimum or len(calls) >= 6 and key in calls:
                continue
            if key[0] == "field":
                # Only offsets seen repeatedly. A single one is often an unrelated structure.
                repeated = [d[1] for d, n in examples[key].items() if n > 1 and d[1] >= 0]
                if not repeated:
                    continue
                first = min(repeated)
                cause = "field-shift"
                shifts[source.rpartition("/")[0], key[1]][source] = symbols
                hint = f"stock fields are {key[1]:+d} bytes away from offset {first:#x} on. Compare the structure or its config options"
            elif key[0] == "constant":
                values = examples[key]
                spread = len(values)
                if spread < 2 and len(symbols) < 2*minimum:
                    continue
                cause = "line-shift" if spread >= 2 and abs(key[1]) < 400 else "constant"
                hint = (f"{spread} constants differ by {key[1]:+d}. Line numbers move like this when lines were added above"
                        if cause == "line-shift" else f"the same constant differs by {key[1]:+d}. Check a macro or enum")
            else:
                cause = "extra-call" if key[1] == "stock" else "removed-call"
                hint = f"{key[0]} is called more often in {key[1]}. Check logging macros, debug options and the donor revision"
            solo = sum(all(kind == key[0] or key[1] in ("stock", "linked") and kind == "call"
                           for kind, _ in functions[s] if kind not in ("registers", "address", "stack")) for s in symbols)
            rows.append(dict(source=source, cause=cause, functions=len(symbols), only_cause=solo,
                             hint=hint, examples="|".join(sorted(symbols)[:5])))
    for (folder, delta), sources in shifts.items():
        if len(sources) > 1:
            symbols = set().union(*sources.values())
            rows.append(dict(source=folder+"/", cause="shared-header", functions=len(symbols), only_cause=0,
                             hint=f"{len(sources)} files see stock fields {delta:+d} bytes away: "
                                  f"{', '.join(sorted(s.rpartition('/')[2] for s in sources))}. Check a header they share",
                             examples="|".join(sorted(symbols)[:5])))
    order = {"shared-header": 0, "other-revision": 1}
    return sorted(rows, key=lambda r: (order.get(r["cause"], 2), -r["only_cause"], -r["functions"], r["source"], r["cause"], r["hint"]))


def run(dev, primary, trial=None, *, minimum=3, only="", check=False):
    """Compare open bodies in one linked build with stock."""
    import capstone
    from .scout_diagnostics import index
    primary, trial = identifier(primary), identifier(trial or primary)
    folder = dev.reports/"corpus"/primary
    summary = json.loads((folder/"summary.json").read_bytes())
    cp.require(dev.arch == "arm" and (trial == primary or trial in {c["run"] for c in summary["linked_controls"]}),
               "need an ARM census and one of its linked builds")
    name = "functions.tsv" if trial == primary else f"functions-{trial}.tsv"
    cp.checked_file(folder/"functions.tsv", summary["reports"]["functions.tsv"])
    cp.checked_file(folder/name, summary["reports"][name])
    with (folder/"functions.tsv").open() as stream:
        done = {int(r["offset"]) for r in csv.DictReader(stream, delimiter="\t")
                if r["scope"] == "builtin" and r["status"] in cp.LEVELS}
    _, manifest, _, data = linked.artifacts(dev, trial)
    cp.require(manifest["stock_sha256"] == summary["stock_sha256"], "wrong kernel")
    images = index(stock.kernel_bytes(dev.stock_kernel)), index(data)
    names = [{pos: entries[0][1] for pos, entries in im[3].items() if entries} for im in images]
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    findings, kinds, scanned = defaultdict(dict), Counter(), Counter()
    with (folder/name).open() as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            if (row["scope"] != "builtin" or int(row["offset"]) in done or not row["source"]
                    or only and only not in row["source"]):
                continue
            spans = [im[2].get(row["symbol"]) for im in images]
            if any(not s or "reason" in s or not s["size"] or s["offset"] % 4 or s["size"] > 4*LIMIT for s in spans):
                scanned["skipped"] += 1
                continue
            a, b = (decode(cs, im[0], im[1], s, n) for im, s, n in zip(images, spans, names))
            items = list(pairs(a, b))
            scanned["compared"] += 1
            kinds.update({k for k, _ in items} or {"addresses-only"})
            findings[row["source"]][row["symbol"]] = items
    rows = summarize(findings, minimum)
    fields = "source cause functions only_cause hint examples".split()
    report = dict(run=primary, trial=trial, scanned=scanned, functions_by_difference=kinds, causes=len(rows),
                  scope="Aligned disassembly. Leads only, no credit.", summary=summary["reports"]["functions.tsv"])
    cp.save(folder, {f"drift-{trial}.tsv": cp.tsv(rows, fields),
                     f"drift-{trial}.json": json.dumps(report, sort_keys=True, indent=2)+"\n"}, check)
    return report, rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("primary")
    parser.add_argument("trial", nargs="?", help="linked build to compare, default the primary run")
    parser.add_argument("--minimum", type=int, default=3, help="functions that must share a cause")
    parser.add_argument("--only", default="", help="part of a source path")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    report, rows = run(Device(args.device), args.primary, args.trial, minimum=args.minimum, only=args.only,
                       check=args.check)
    print(dict(report["scanned"]), dict(report["functions_by_difference"]))
    for row in rows[:25]:
        print(f"{row['functions']:4} {row['only_cause']:4} {row['cause']:12} {row['source']}  {row['hint']}  {row['examples']}")

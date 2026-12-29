"""Find recurring adjacent A32 word transpositions. Never alter a verdict."""
from bisect import bisect_right
from collections import Counter, defaultdict
import csv
import json

from . import arm_differences, build, driver, linked, native, stock
from .corpus_profile import Image, checked_file, require, save, tsv
from .elfmod import Module
from .workspace import identifier


def swaps(cs, body, raw, result, start, mapping):
    """Require an exhaustive, disjoint list of reversed instruction pairs."""
    from capstone import CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET, CS_GRP_INT, CS_GRP_IRET
    transfer = {CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET, CS_GRP_INT, CS_GRP_IRET}
    code, refs = body
    offsets = result.get("word_offsets", [])
    if (result.get("status") != "code-diff" or not offsets or len(offsets) % 2
            or len(offsets) != result["different_words"] or len(code) != len(raw)
            or offsets != sorted(set(offsets)) or offsets[0] < 0 or offsets[-1]+4 > len(raw)
            or start % 4 or any(p % 4 for p in offsets)
            or any(abs(p-q) < 4 for p, _ in refs for q in offsets)):
        return
    starts, regions = mapping
    idx = bisect_right(starts, start+offsets[0])-1
    if (idx < 0 or regions[starts[idx]] != {"$a"}
            or idx+1 < len(starts) and starts[idx+1] < start+offsets[-1]+4):
        return
    pairs = []
    for lo, hi in zip(offsets[::2], offsets[1::2]):
        if (hi != lo+4 or code[lo:hi] == code[hi:hi+4]
                or code[lo:hi] != raw[hi:hi+4] or code[hi:hi+4] != raw[lo:hi]):
            return
        ins = list(cs.disasm(code[lo:hi+4], lo))
        if len(ins) != 2 or any(i.size != 4 or "pc" in i.op_str or transfer.intersection(i.groups)
                                or i.mnemonic == "udf" for i in ins):
            return
        pairs.append(tuple(i.mnemonic for i in ins))
    if len(set(pairs)) == 1:
        return pairs[0], offsets[::2]


def run(dev, run, check=False):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    folder = dev.reports/"corpus"/identifier(run)
    summary = json.loads((folder/"summary.json").read_bytes())
    require(summary["run"] == run, "wrong profile")
    _, manifest, out, data = linked.artifacts(dev, run)
    require(manifest["stock_sha256"] == summary["stock_sha256"], "stock changed")
    checked_file(linked.location(dev, run)/"linked.json", summary["inputs"]["linked.json"])

    def read(name):
        path = folder/name
        checked_file(path, summary["reports"][name])
        with path.open(encoding="utf-8", newline="") as stream:
            yield from csv.DictReader(stream, delimiter="\t")

    objects = defaultdict(list)
    for item in read("objects.tsv"):
        objects[item["source"]].append(item)
    candidates = defaultdict(list)
    for row in read("functions.tsv"):
        if (row["scope"] == "builtin" and row["status"] == "open"
                and row["object_status"] == "code-diff/agree"):
            candidates[row["source"]].append(row)
    cs = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    cs.detail = True
    image, control = Image(stock.kernel_bytes(dev.stock_kernel)), Image(data)
    findings, counts = [], Counter()
    for source, rows in sorted(candidates.items()):
        if len(objects[source]) != 1:
            counts["ambiguous unit"] += len(rows)
            continue
        unit, = objects[source]
        path = out/native.relative(unit["object"])
        checked_file(path, unit["object_sha256"])
        module = Module(path, named_arm_calls=True)
        bodies, mapping = module.bodies(), None
        for row in rows:
            name = row["symbol"]
            key = (".text", name)
            body = bodies.get(key)
            span = image.spans.get(name, {})
            require((span.get("offset"), span.get("size")) == (int(row["offset"]), int(row["size"])),
                    f"stale span for {name}")
            if not body or control.compare(name, body) != "agree":
                counts["requires additional bindings or another section"] += 1
                continue
            result = driver.compare_body(image.data, image.origin, span, body, image.addresses)
            require(result["status"] == "code-diff", f"stale comparison for {name}")
            if not result["different_words"] % 2:
                if mapping is None:
                    mapping = arm_differences.arm_ranges(path)
                pos, size = module.functions[key][0]
                off = span["offset"]
                evidence = swaps(cs, body, image.data[off:off+size], result, pos, mapping)
                if evidence:
                    (left, right), offsets = evidence
                    first = offsets[0]
                    pair = [f"{i.mnemonic} {i.op_str}".strip()
                            for i in cs.disasm(body[0][first:first+8], first)]
                    findings.append(dict(compiled=f"{left} {right}", stock=f"{right} {left}",
                                         source=source, symbol=name, size=size, pairs=len(offsets),
                                         pair_offsets=",".join(map(str, offsets)), status="open",
                                         first_compiled=" / ".join(pair), first_stock=" / ".join(reversed(pair))))
                    counts["adjacent pairs"] += 1
                    continue
            counts["other differences"] += 1
    groups = Counter(f["compiled"] for f in findings)
    findings.sort(key=lambda f: (-groups[f["compiled"]], f["compiled"], f["source"], f["symbol"]))
    fields = "compiled stock source symbol size pairs pair_offsets status first_compiled first_stock".split()
    text = tsv(findings, fields)
    report = dict(run=run, scope="Diagnostic only. No equivalence or additional coverage.",
                  summary_sha256=build.digest(folder/"summary.json"), counts=counts,
                  candidates=sum(counts.values()), findings=len(findings), groups=groups)
    save(folder, {"instruction-order.tsv": text, "instruction-order.json": json.dumps(
        report, indent=2, sort_keys=True)+"\n"}, check)
    return report

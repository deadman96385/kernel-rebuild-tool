"""Scout the bit-7 test in A32 trace callbacks. Never modify the inventory."""
import argparse
from collections import Counter
import struct

from . import corpus_delta, corpus_profile as cp, linked, stock
from .config import Device
from .workspace import identifier


def find(data, signed):
    """Return a unique (offset, input register, branch displacement) signature."""
    if len(data) % 4:
        return None
    words = [w for w, in struct.iter_unpack("<I", data)]
    matches = []
    for i, word in enumerate(words):
        if signed:
            # SXTB temp, flags / CMP temp, #0 / BLT
            temp = (word >> 12) & 15
            reg = word & 15
            j = i+2
            if (word & 0xffff0ff0 != 0xe6af0070 or temp == 15 or j >= len(words)
                    or words[i+1] != (0xe3500000 | temp << 16) or words[j] >> 24 != 0xba):
                continue
        else:
            # TST flags, #128 / BNE
            reg = (word >> 16) & 15
            j = i+1
            if (word & 0xfff0ffff != 0xe3100080 or j >= len(words)
                    or words[j] >> 24 != 0x1a):
                continue
        displacement = words[j] & 0xffffff
        if reg != 15 and j+2+displacement < len(words):
            matches.append((4*i, reg, displacement))
    return matches[0] if len(matches) == 1 else None


def run(dev, primary, check, checkpoint=None):
    folder = dev.reports/"corpus"/identifier(primary)
    base = dev.work/"corpus-snapshots"/primary/identifier(checkpoint) if checkpoint else folder
    _, report, rows = corpus_delta.read(base)
    cp.require(report["run"] == primary and report["device"] == dev.name, "wrong inventory")
    if checkpoint:
        _, current, latest = corpus_delta.read(folder)
        cp.require(current["stock_sha256"] == report["stock_sha256"] and current["run"] == primary
                   and current["device"] == dev.name, "different target")
        corpus_delta.changes(rows, latest)
        by_offset = {r["offset"]: r for r in latest.values() if r["scope"] == "builtin"}
    trials = [primary]+[identifier(t["run"]) for t in report["linked_controls"]]
    image = cp.Image(stock.kernel_bytes(dev.stock_kernel))
    leads = {}
    for row in rows.values():
        name = row["symbol"]
        if (row["scope"] != "builtin" or row["status"] != "open" or row["aliases"]
                or not name.startswith("trace_event_raw_event_")):
            continue
        pos, size = int(row["offset"]), int(row["size"])
        span = image.spans.get(name, {})
        if span.get("offset") != pos or span.get("size") != size:
            continue
        signature = find(image.data[pos:pos+size], True)
        if signature:
            leads[name] = (row, signature, {})
    for trial in trials:
        key = "linked.json" if trial == primary else trial+"/linked.json"
        cp.checked_file(linked.location(dev, trial)/"linked.json", report["inputs"][key])
        _, manifest, _, data = linked.artifacts(dev, trial)
        cp.require(manifest["stock_sha256"] == report["stock_sha256"], "stock changed")
        donor = cp.Image(data)
        for name, (row, _, found) in leads.items():
            span = donor.spans.get(name, {})
            if span.get("size") != int(row["size"])-4 or "offset" not in span:
                continue
            pos = span["offset"]
            signature = find(data[pos:pos+span["size"]], False)
            if signature:
                found[trial] = signature
    output = []
    for name, (row, signature, found) in sorted(leads.items()):
        if len(found) != len(trials):
            continue
        same = all(t == signature for t in found.values())
        output.append(dict(source=row["source"], symbol=name, offset=row["offset"],
                           stock_size=row["size"], linked_size=int(row["size"])-4,
                           comparison="same operand and displacement at same offset" if same
                           else "both sequences", stock_sxtb=signature[0],
                           **{t+"_tst": found[t][0] for t in trials}))
    fields = "source symbol offset stock_size linked_size comparison stock_sxtb".split()
    fields.extend(t+"_tst" for t in trials)
    filename = "trace-flag-probes.tsv"
    if checkpoint:
        filename = "trace-flag-results-"+checkpoint+".tsv"
        fields.extend(("current_status", "evidence"))
        for row in output:
            item = by_offset[row["offset"]]
            row.update(current_status=item["status"], evidence=item["evidence"])
    cp.save(folder, {filename: cp.tsv(output, fields)}, check)
    return Counter(r["comparison"] for r in output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("primary")
    parser.add_argument("--checkpoint", help="replay previous leads and join current evidence by stock offset")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    print(run(Device(args.device), args.primary, args.check, args.checkpoint))

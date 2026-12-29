"""Rank still-unexplained stock locations without rebuilding or changing the census."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import json

from . import corpus_delta, corpus_profile as cp, scout_queue
from .config import Device
from .workspace import identifier


def partition(rows, queue, expected_data):
    pending = set()
    seen = set()
    for item in queue:
        key = tuple(item[k] for k in corpus_delta.IDENTITY[:4])
        row = rows.get(key)
        cp.require(row and key not in seen and all(row[k] == item[k] for k in corpus_delta.IDENTITY)
                   and row["status"] == item["prior"] and row["status"] not in cp.LEVELS
                   and item["review"] in ("candidate", "export hold"), "invalid queue identity")
        seen.add(key)
        if item["review"] == "candidate":
            pending.add(key)
    remaining = []
    counts = Counter()
    for key, row in rows.items():
        if row["scope"] == "builtin" and row["section"] == "likely-init-data":
            cp.require(key not in pending and row["status"] in ("open", "ambiguous"), "conflicting data evidence")
            counts["likely_data"] += 1
        elif row["status"] in cp.LEVELS:
            counts["verified"] += 1
        elif key in pending:
            counts["pending"] += 1
        else:
            counts["investigate"] += 1
            reason = row["object_status"].split("/")[0]
            if key in seen:
                reason = "export hold"
            elif row["status"] != "open":
                reason = row["status"]
            elif row["donor"] == "absent":
                reason = "missing donor"
            elif not row["source"]:
                reason = "source ownership"
            remaining.append(dict(row, reason=reason))
    cp.require(counts["likely_data"] == expected_data and counts["pending"] == len(pending)
               and sum(counts.values()) == len(rows), "inconsistent search totals")
    return counts, remaining


def run(dev, primary, checkpoint, check=False):
    primary, checkpoint = identifier(primary), identifier(checkpoint)
    src, dest = corpus_delta.basis(dev, primary, checkpoint)
    scout_queue.run(dev, primary, checkpoint, check=True)
    raw, summary, rows = corpus_delta.read(src)
    with (dest/"queue.tsv").open() as stream:
        counts, remaining = partition(rows, csv.DictReader(stream, delimiter="\t"), summary["likely_init_data"])
    cp.require(counts["verified"] == summary["overall"]["verified"], "changed verified count")
    reasons = Counter(r["reason"] for r in remaining)
    sources = Counter(r["source"] for r in remaining if r["source"])
    scope = Counter(r["scope"] for r in remaining)
    text = ["# Remaining work", "",
            f"The [checkpoint](queue.md) verifies {counts['verified']:,} of {len(rows):,} named locations. "
            f"Setting aside {counts['likely_data']:,} likely data entries and {counts['pending']:,} "
            f"unpublished candidates leaves **{len(remaining):,} locations** to investigate. "
            "This search list gives no new verification credit.", "",
            "The [address list](remaining.tsv) includes ambiguous and unbounded locations. "
            "Reasons reflect the first recorded difference in the checkpoint. Later controls may differ.", "",
            "| First issue | Locations |", "| --- | ---: |"]
    text.extend(f"| {name} | {n:,} |" for name, n in reasons.most_common())
    text.extend(["", "## Modules", ""])
    text.extend(f"* `{r['image']}` — `{r['symbol']}`" for r in remaining if r["scope"] == "module")
    text.extend(["", "## Most frequent known source paths", "", "| File | Locations |", "| --- | ---: |"])
    text.extend(f"| `{name}` | {n} |" for name, n in sources.most_common(25))
    info = dict(checkpoint=checkpoint, counts=counts, scope=scope, reasons=reasons, sources=sources,
                summary_sha256=sha256(raw["summary.json"]).hexdigest(),
                queue_sha256=sha256((dest/"queue.tsv").read_bytes()).hexdigest())
    fields = corpus_delta.IDENTITY+["reason", "source", "status", "donor", "object_status", "referenced_by"]
    cp.save(dest, {"remaining.md": "\n".join(text)+"\n", "remaining.json": json.dumps(info, indent=2, sort_keys=True)+"\n",
                   "remaining.tsv": cp.tsv([{k: r[k] for k in fields} for r in remaining], fields)}, check)
    return info


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("primary")
    parser.add_argument("checkpoint")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    print(run(Device(args.device), args.primary, args.checkpoint, args.check)["counts"])

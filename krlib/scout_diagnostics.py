"""Rank differences in driver logging, direct calls and data references. Leads only."""
import argparse
from collections import Counter, defaultdict
import csv
from hashlib import sha256
import json

from . import builtins, corpus_delta, corpus_profile as cp, driver, linked, stock
from .config import Device
from .workspace import identifier


def describe(labels, kind, dest, text):
    entries = labels.get(dest, ())
    if len(entries) == 1:
        cls, name = entries[0]
        if kind in ("call", "tail") and cls.lower() in ("t", "w"):
            yield "target", name
        if kind == "reference" and cls.lower() in ("b", "d", "r"):
            yield "data", name
    if kind == "reference" and text:
        if len(text) >= 2 and text[0] == "\x01" and text[1] in "01234567cd":
            yield "level", text[1]
            text = text[2:]
        if "%" in text or "\n" in text:
            yield "format", sha256(text.encode("ascii")).hexdigest()


def index(data):
    origin, table = builtins.symbol_table(data)
    labels = defaultdict(list)
    for offset, kind, name in table:
        labels[offset].append((kind, name))
    return data, origin, builtins.text_spans(data, None, table), labels


def observations(cs, image, span):
    data, origin, _, labels = image
    result = defaultdict(list)

    def record(at, kind, pos, text):
        for item in describe(labels, kind, pos, text):
            result[item].append(at)

    driver.disassemble(cs, data, origin, {}, span, observe=record)
    return result


def summarize(sites):
    groups = defaultdict(Counter)
    for site in sites:
        direction = "stock" if len(site["stock"]) > len(site["linked"]) else "linked"
        key = site["source"], site["kind"], site["item"], direction
        counts = groups[key]
        counts["callers"] += 1
        counts["difference"] += abs(len(site["stock"])-len(site["linked"]))
        counts["verified"] += site["verified"]
    rows = [dict(source=src, kind=kind, item=item, excess=direction, callers=c["callers"],
                 difference=c["difference"], verified=c["verified"], remaining=c["callers"]-c["verified"])
            for (src, kind, item, direction), c in groups.items()]
    return sorted(rows, key=lambda r: (-r["remaining"], -r["difference"], r["source"], r["kind"],
                                       r["item"], r["excess"]))


def run(dev, primary, trial, checkpoint, check=False):
    import capstone
    basis, dest = corpus_delta.basis(dev, primary, checkpoint)
    raw, meta, active = corpus_delta.read(basis)
    cp.require(dev.arch == "arm" and meta["device"] == dev.name and meta["run"] == primary and
               identifier(trial) in {r["run"] for r in meta["linked_controls"]}, "need a pinned ARM control")
    cfg = stock.config_bytes(dev).splitlines()
    cp.require(b"CONFIG_ARM=y" in cfg and b"CONFIG_THUMB2_KERNEL=y" not in cfg, "expected A32")
    path = corpus_delta.attachment(dev, primary, checkpoint, meta, "functions-"+trial+".tsv", check)
    cp.checked_file(linked.location(dev, trial)/"linked.json", meta["inputs"][trial+"/linked.json"])
    _, manifest, _, data = linked.artifacts(dev, trial)
    cp.require(manifest["stock_sha256"] == meta["stock_sha256"], "wrong kernel")
    stock_image, control = index(stock.kernel_bytes(dev.stock_kernel)), index(data)
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    cs.detail = cs.skipdata = True
    units = defaultdict(list)
    with path.open() as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            src = row["source"]
            if row["scope"] != "builtin" or not src.startswith("drivers/") or not src.endswith(".c"):
                continue
            base = active[tuple(row[k] for k in corpus_delta.IDENTITY[:4])]
            cp.require(all(base[k] == row[k] for k in corpus_delta.IDENTITY), "different location")
            if not row["aliases"] and (base["status"] in cp.LEVELS or base["status"] == "open"):
                units[src].append((row, base["status"] in cp.LEVELS))
    sites, scanned = [], Counter()
    for source, items in sorted(units.items()):
        if not any(not verified for row, verified in items):
            continue
        for row, verified in items:
            name = row["symbol"]
            a, b = [im[2].get(name) for im in (stock_image, control)]
            if any(not span or "reason" in span or span["offset"] % 4 or span["size"] % 4 for span in (a, b)):
                scanned["skipped"] += 1
                continue
            cp.require((a["offset"], a["size"]) == (int(row["offset"]), int(row["size"])), "different span")
            scanned["verified" if verified else "open"] += 1
            x, y = observations(cs, stock_image, a), observations(cs, control, b)
            for key in sorted(x.keys() | y.keys()):
                if len(x[key]) != len(y[key]):
                    sites.append(dict(source=source, symbol=name, offset=a["offset"], linked_offset=b["offset"],
                                      kind=key[0], item=key[1], stock=x[key], linked=y[key], verified=verified))
    rows = summarize(sites)
    report = dict(checkpoint=checkpoint, summary_sha256=sha256(raw["summary.json"]).hexdigest(),
                  trial=trial, scanned=scanned, capstone=capstone.__version__, sites=sites,
                  scope="Linear A32 observations only. Inline data and register reuse may mislead. No credit.")
    fields = "source kind item excess callers difference verified remaining".split()
    cp.save(dest/("diagnostics-"+trial), {"sites.json": json.dumps(report, sort_keys=True, indent=2)+"\n",
                                         "ranking.tsv": cp.tsv(rows, fields)}, check)
    return scanned


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("device", "primary", "trial", "checkpoint"):
        parser.add_argument(arg)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    print(run(Device(args.device), args.primary, args.trial, args.checkpoint, args.check))

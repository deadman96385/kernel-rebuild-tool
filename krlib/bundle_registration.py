"""Reconcile every main initcall registration in a standalone build with stock."""
import argparse
import json
import struct

from . import builtins, bundle_audit, corpus_metadata, corpus_profile as cp, stock
from .config import Device
from .workspace import identifier


def slots(data, block):
    start = block["anchors"]["__initcall_start"]
    stop = block["anchors"]["__initcall_end"]
    cp.require(stop-start == 4*len(block["calls"]) > 0, "invalid registration extent")
    result = []
    for i, (_, name, registration) in enumerate(block["calls"]):
        addr, = struct.unpack_from("<I", data, start+4*i)
        cp.require(0 <= addr-block["origin"] < block["anchors"]["_einittext"]
                   and addr % 4 == 0, "invalid registration pointer")
        result.append(dict(slot=i, name=name, registration=registration, address=hex(addr)))
    return result


def compare(a, b):
    cp.require(len(a) == len(b) > 0, "registration count differs")
    results = []
    for i, (left, right) in enumerate(zip(a, b)):
        cp.require(left["slot"] == right["slot"] == i and
                   (left["name"], left["registration"]) == (right["name"], right["registration"]),
                   "different callback or registration")
        results.append(dict(slot=i, name=left["name"], registration=left["registration"],
                            stock=left["address"], candidate=right["address"]))
    return results


def run(dev, name, trial, check=False):
    name, trial = identifier(name), identifier(trial)
    root = dev.work/"independent"/name/trial
    cfg = json.loads((dev.work/"source-bundles"/name/"build.json").read_bytes())
    cp.require(root.resolve() == root and dev.raw["source_bundle"][name] == cfg["selection"],
               "unexpected standalone build")
    cp.checked_file(dev.stock_kernel, cfg["stock_sha256"])
    paths, pins = bundle_audit.paths(root, cfg)
    data = stock.kernel_bytes(dev.stock_kernel)
    candidate = paths[bundle_audit.PAYLOAD].read_bytes()
    a = corpus_metadata.region(data, *builtins.symbol_table(data))
    b = corpus_metadata.region(candidate, *builtins.symbol_table(candidate), control=True)
    sections, alignment = corpus_metadata.elf_sections(paths["vmlinux"], candidate, b)
    extents, counts = corpus_metadata.ordered(a, b, alignment)
    rows = compare(slots(data, a), slots(candidate, b))
    cp.require(counts["ordered_matches"] == len(rows) and not counts["stock_only"], "unpaired registrations")
    report = dict(bundle=name, trial=trial, stock=cfg["stock_sha256"], inputs=pins, initcalls=counts,
                  metadata_extents_changed=extents, sections=sections,
                  scope="Registration names, levels, order and named targets. No executable or hardware credit.")
    cp.save(dev.reports/"source-bundles"/name/("registrations-"+trial),
            {"summary.json": json.dumps(report, sort_keys=True, indent=2)+"\n",
             "initcalls.tsv": cp.tsv(rows)}, check)
    return counts


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("device", "name", "trial"):
        p.add_argument(key)
    p.add_argument("--check", action="store_true")
    args = p.parse_args()
    print(run(Device(args.device), args.name, args.trial, args.check))

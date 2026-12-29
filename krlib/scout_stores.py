"""Trace reordered loads to stack stores in unresolved A32 module functions."""
import argparse
from collections import Counter
import csv
import json
import struct

from . import build, corpus_delta, corpus_profile as cp, module_bodies, native
from .workspace import identifier


def feeds(cs, code, start, excluded=()):
    """A straight-line diagnostic. Require a live value in an unconditional STM sp."""
    from capstone import CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET, CS_GRP_INT, CS_GRP_IRET
    from capstone.arm import ARM_REG_PC, ARM_REG_SP
    if start < 0 or start % 4 or start+4 > len(code) or start in excluded:
        return
    word, = struct.unpack_from("<I", code, start)
    if (word & 0xfff00000) not in (0xe5900000, 0xe5d00000):
        return
    target = word >> 12 & 15
    if target in (13, 15):
        return
    transfers = {CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET, CS_GRP_INT, CS_GRP_IRET}
    for ins in cs.disasm(code[start:start+52], start):
        if ins.address in excluded or ins.size != 4 or transfers.intersection(ins.groups):
            return
        if ins.address == start:
            reg = ins.operands[0].reg
            continue
        value, = struct.unpack_from("<I", code, ins.address)
        if value & 0xffff0000 == 0xe88d0000 and value & 1 << target:
            return ins.address
        _, written = ins.regs_access()
        if {reg, ARM_REG_PC, ARM_REG_SP}.intersection(written):
            return


def evaluate(rows, trial, module, stock_hash):
    """Join predictions to the exact stock locations in one independent module probe."""
    setup = trial["build"]
    cp.require(setup["parent_artifacts"] and setup["parent_artifacts"] == setup["disabled_artifacts"]
               and setup["repeated_builds"] == 2, "uncontrolled compiler trial")
    info = trial["comparisons"][module]
    cp.require(info["stock_sha256"] == stock_hash, "wrong stock module")
    by_site = {(f["section"], f["section_offset"], f["symbol"]): f for f in info["functions"]}
    cp.require(len(by_site) == len(info["functions"]), "duplicate module location")
    totals, groups = Counter(), {}
    for r in rows:
        src = r["source"]
        if src not in setup["compiler_units"]:
            continue
        fn = by_site[r["section"], int(r["offset"]), r["symbol"]]
        cp.require(fn["sources"] == [src], "changed module owner")
        matched = fn["status"] == "agree"
        for counter in (totals, groups.setdefault(src, Counter())):
            counter["evaluated"] += 1
            counter["matched"] += matched
            if int(r["feeding"]):
                counter["predicted"] += 1
                counter["predicted_matches"] += matched
    losses = [r for r in trial["losses"] if r["image"] == module]
    return dict(totals=totals, by_file=groups, parent_losses=losses)


def run(dev, primary, stem, check=False, probe=None, checkpoint=None):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    base, folder = corpus_delta.basis(dev, primary, checkpoint)
    record = json.loads((base/"summary.json").read_bytes())
    cp.require(record["run"] == primary and record["device"] == dev.name, "different inventory")
    info = json.loads((folder/"module-order.json").read_bytes())
    cp.checked_file(base/"summary.json", info["summary_sha256"])
    cp.checked_file(dev.reports/"modules.tsv", record["inputs"]["modules.tsv"])
    with (dev.reports/"modules.tsv").open() as stream:
        item, = [r for r in csv.DictReader(stream, delimiter="\t") if r["stem"] == identifier(stem)]
    path = dev.stock/native.relative(item["file"])
    cp.checked_file(path, item["sha256"])
    module = module_bodies.Index(path, stem)
    cs = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    cs.detail = True
    with (folder/"module-order.tsv").open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    cp.require(len(rows) == info["findings"], "order report changed")
    results, files = [], Counter()
    for row in rows:
        if row["image"] != item["file"] or row["instruction"] not in ("ldr", "ldrb"):
            continue
        key = row["section"], row["symbol"]
        labels = module.instructions(key)
        code, refs = module.bodies[key]
        cp.require(labels is not None and module.module.functions[key] == [(int(row["location"]), len(code))],
                   "unbound instruction stream")
        positions = [int(n) for n in row["offsets"].split(",")]
        skip = {pos for pos, _ in refs} | {pos for pos, kind in labels if kind == "data"}
        pairs = [(n, feeds(cs, code, n, skip)) for n in positions]
        hits = [f"{n}->{v}" for n, v in pairs if v is not None]
        results.append(dict(source=row["source"], symbol=row["symbol"], section=key[0],
                            offset=row["location"], changed=len(positions), feeding=len(hits),
                            paths=",".join(hits)))
        if hits:
            files[row["source"]] += 1
    stats = dict(module=item["file"], stock=item["sha256"], order=build.digest(folder/"module-order.tsv"),
                 leads=len(results), any=sum(files.values()), all=sum(r["feeding"] == r["changed"] for r in results),
                 files=files, scope="Straight-line hints only. Excludes writes and transfers. No body credit.")
    label = "load-stores-"+stem
    cp.save(folder, {label+".tsv": cp.tsv(results, "source symbol section offset changed feeding paths".split()),
                     label+".json": json.dumps(stats, indent=2, sort_keys=True)+"\n"}, check)
    if probe:
        path = dev.reports/"corpus"/primary/("probe-"+identifier(probe)+".json")
        trial = json.loads(path.read_bytes())
        cp.require(trial["trial"] == probe, "wrong module probe")
        proof = evaluate(results, trial, item["file"], item["sha256"])
        proof.update(probe=build.digest(path), predictions=build.digest(folder/(label+".tsv")))
        cp.save(folder, {label+"-"+probe+".json": json.dumps(proof, indent=2, sort_keys=True)+"\n"}, check)
        return proof["totals"]
    return stats


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("device")
    p.add_argument("primary")
    p.add_argument("module")
    p.add_argument("--probe")
    p.add_argument("--checkpoint")
    p.add_argument("--check", action="store_true")
    a = p.parse_args()
    print(run(cp.Device(a.device), a.primary, a.module, a.check, a.probe, a.checkpoint))

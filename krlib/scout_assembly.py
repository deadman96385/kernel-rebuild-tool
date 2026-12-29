"""Find existing assembly labels among open locations, without assigning body credit."""
import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import shlex

from elftools.elf.elffile import ELFFile

from . import build, corpus_delta, corpus_profile as cp, linked, native
from .config import Device
from .workspace import identifier


def inputs(out, tree, roots):
    """Use the actual Kbuild source record, including preprocessed assembly."""
    for directory in roots:
        for cmd in sorted((out/native.relative(directory)).rglob(".*.o.cmd")):
            obj = cmd.with_name(cmd.name[1:-4])
            rel = obj.relative_to(out).as_posix()
            with cmd.open("rb") as f:
                first, _, source = (f.readline().decode(errors="replace").strip() for _ in range(3))
            prefix = "source_"+rel+" := "
            if not source.startswith(prefix) or not source.endswith((".S", ".s")):
                continue
            src = Path(source[len(prefix):])
            if not src.is_relative_to(tree) or src.resolve() != src or not src.is_file():
                continue
            cp.require(obj.is_file() and obj.resolve() == obj and first.startswith("cmd_"+rel+" := ")
                       and shlex.split(first)[-3:] == ["-o", rel, str(src)], "mismatched assembly command")
            yield src, obj, cmd


def labels(obj, names):
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        cp.require(elf["e_type"] == "ET_REL", "unexpected input file")
        sections = list(elf.iter_sections())
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            idx = sym["st_shndx"]
            if sym.name not in names or not isinstance(idx, int) or not idx:
                continue
            sec = sections[idx]
            pos, size = sym["st_value"], sym["st_size"]
            if (sec["sh_type"] == "SHT_PROGBITS" and sec["sh_flags"] & 6 == 6
                    and pos <= pos+size <= sec["sh_size"]):
                yield sym.name, (sec.name, pos, size, sym["st_info"]["type"])


def classify(row, indexes):
    hits = []
    for name in [row["symbol"], *filter(None, row["aliases"].split("|"))]:
        matches = [ix.get(name, []) for ix in indexes]
        if matches[0] and all(len(v) == 1 and v == matches[0] for v in matches):
            hits.append((name, *matches[0][0]))
    if not hits or len({v[1:4] for v in hits}) != 1:
        return
    name, source, section, pos, size, kind, _ = hits[0]
    if row["aliases"] or row["status"] == "ambiguous":
        reason = "alias or repeated name"
    elif not size or kind != "STT_FUNC":
        reason = "unbounded or non-function label"
    elif size == int(row["size"]):
        reason = "same-sized assembly function"
    else:
        reason = "different extent"
    return dict(symbol=row["symbol"], aliases=row["aliases"], offset=row["offset"], size=row["size"],
                source=source, input_section=section, input_offset=pos, input_size=size, kind=kind,
                matched_labels="|".join(item[0] for item in hits), classification=reason)


def run(dev, primary, checkpoint, controls, roots, check=False):
    src, dest = corpus_delta.basis(dev, primary, checkpoint)
    _, summary, inventory = corpus_delta.read(src)
    pending = dest/"remaining.tsv"
    with pending.open() as stream:
        rows = [r for r in csv.DictReader(stream, delimiter="\t") if r["scope"] == "builtin"
                and not r["source"] and r["reason"] in ("ambiguous", "unbounded", "source ownership")]
    for r in rows:
        site = tuple(r[k] for k in corpus_delta.IDENTITY[:4])
        cp.require(site in inventory and all(inventory[site][k] == v for k, v in r.items() if k != "reason")
                   and inventory[site]["status"] not in cp.LEVELS, "changed unresolved location")
    names = {n for row in rows for n in (row["symbol"], *row["aliases"].split("|")) if n}
    cp.require(len(controls) == len(set(controls)) == 2 and roots, "require two controls and assembly roots")
    records, indexes = {}, []
    for control in controls:
        base = linked.location(dev, identifier(control))
        cp.checked_file(base/"linked.json", summary["inputs"][control+"/linked.json"])
        out, tree = base/"out/kernel", base/"tree"
        index = defaultdict(list)
        records[control] = {}
        for source, obj, cmd in inputs(out, tree, roots):
            findings = list(labels(obj, names))
            if not findings:
                continue
            path = source.relative_to(tree).as_posix()
            pin = build.digest(source)
            records[control][path] = dict(source=pin, object=build.digest(obj), command=build.digest(cmd))
            for symbol, entry in findings:
                index[symbol].append((path, *entry, pin))
        indexes.append(index)
    results = [hit for row in rows if (hit := classify(row, indexes))]
    cp.require(results, "no common assembly labels")
    counts = Counter(r["classification"] for r in results)
    meta = dict(scope="Source leads only. No body, ownership, placement or verification credit.",
                pending=build.digest(pending), controls=records, roots=roots, counts=counts)
    cp.save(dest, {"assembly.tsv": cp.tsv(results, list(results[0])),
                   "assembly.json": json.dumps(meta, sort_keys=True, indent=2)+"\n"}, check)
    return counts


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("device")
    p.add_argument("primary")
    p.add_argument("checkpoint")
    p.add_argument("controls", nargs=2)
    p.add_argument("--roots", nargs="+", required=True)
    p.add_argument("--check", action="store_true")
    a = p.parse_args()
    print(run(Device(a.device), a.primary, a.checkpoint, a.controls, a.roots, a.check))

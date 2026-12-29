"""Propose an adjacent assignment swap within a family of open module wrappers."""
import argparse
from collections import Counter
import csv
import difflib
from hashlib import sha256
import re

from . import corpus_delta, corpus_modules, native
from .config import Device
from .corpus_profile import checked_file, require
from .elfmod import Module
from .workspace import identifier


def swap(text, symbols, fields):
    """Restrict the proposal to adjacent simple assignments through the same local name."""
    require(len(fields) == len(set(fields)) >= 2 and
            all(re.fullmatch(r"[A-Za-z_]\w*", f) for f in fields), "invalid field list")
    lines = text.splitlines(keepends=True)
    locations = set()
    for symbol in sorted(symbols):
        expr = (r"^(?:[A-Za-z_]\w*[ \t]+)*" + re.escape(symbol) +
                r"\s*\([^;{}]*\)\s*\{(.*?)^\}")
        matches = list(re.finditer(expr, text, re.M | re.S))
        require(len(matches) == 1, f"ambiguous definition of {symbol}")
        block, = matches
        rows = block[1].splitlines()
        sites = []
        for index in range(len(rows)-len(fields)+1):
            owner = None
            for j, field in enumerate(fields):
                rhs = r"(?:\(void\s*\*\)\s*)?[A-Za-z_]\w*" if j < 2 else r"[^;]+"
                match = re.fullmatch(r"\s*([A-Za-z_]\w*)\."+field+r"\s*=\s*"+rhs+r"\s*;\s*", rows[index+j])
                if not match or (owner and match[1] != owner):
                    break
                owner = match[1]
            else:
                if index > 0:
                    sites.append(text.count("\n", 0, block.start(1))+index)
        require(len(sites) == 1 and sites[0] not in locations, f"uncertain assignments in {symbol}")
        locations.add(sites[0])
    for i in sorted(locations):
        lines[i], lines[i+1] = lines[i+1], lines[i]
    return "".join(lines)


def run(dev, primary, name, check=False):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    cfg = dev.raw["field_scout"][identifier(name)]
    recipe = dev.raw["module_trial"][name]
    src, = recipe["units"]
    trial = identifier(recipe["revision_from"])
    base, _ = corpus_delta.basis(dev, primary, cfg["checkpoint"])
    _, meta, rows = corpus_delta.read(base)
    require(meta["run"] == primary and meta["device"] == dev.name, "wrong census")
    _, files, info = corpus_modules.setup(dev, primary, trial)
    checked_file(dev.reports/"modules.tsv", meta["inputs"]["modules.tsv"])
    with (dev.reports/"modules.tsv").open(encoding="utf-8") as stream:
        module, = [r for r in csv.DictReader(stream, delimiter="\t") if r["stem"] == cfg["module"]]
    path = dev.stock/native.relative(module["file"])
    checked_file(path, module["sha256"])
    require(src in info["sources"][cfg["module"]], "source absent from control")
    bodies = Module(path, named_arm_calls=True)
    code = bodies.bodies()
    cs = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    families = {}
    for row in rows.values():
        if (row["scope"] != "module" or row["image"] != module["file"] or row["source"] != src
                or row["status"] != "open" or row["aliases"]):
            continue
        key = row["section"], row["symbol"]
        if bodies.functions.get(key) != [(int(row["offset"]), int(row["size"]))] or not code.get(key):
            continue
        buf = code[key][0]
        commands = list(cs.disasm(buf, 0))
        if commands and len(commands)*4 == len(buf) and all(i.size == 4 for i in commands):
            require(row["symbol"] not in families, "ambiguous wrapper")
            families[row["symbol"]] = tuple(i.mnemonic for i in commands)
    shapes = {families[s] for s in cfg["examples"]}
    names = {s for s, shape in families.items() if shape in shapes}
    require(len(names) == cfg["count"] > 0, "wrapper family changed")
    text = files[src].decode("latin1")
    revised = swap(text, names, cfg["fields"])
    delta = difflib.unified_diff(text.splitlines(True), revised.splitlines(True), "a/"+src, "b/"+src, n=1)
    patch = "".join(delta).encode("latin1")
    dest = dev.root/"trials"/(name+".patch")
    if check or dest.exists():
        require(sha256(patch).hexdigest() == recipe["patch_sha256"] and
                dest.read_bytes() == patch, "reviewed field patch differs")
    else:
        dest.parent.mkdir(exist_ok=True, parents=True)
        with dest.open("xb") as stream:
            stream.write(patch)
    return dict(sizes=dict(Counter(4*len(families[s]) for s in names)), patch_sha256=sha256(patch).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("primary")
    parser.add_argument("name")
    parser.add_argument("--check", action="store_true")
    a = parser.parse_args()
    print(run(Device(a.device), a.primary, a.name, a.check))

"""Read-only ARM scout for anchored runs of identical zero-initialized local data."""
import argparse
from collections import ChainMap, Counter, defaultdict
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

from . import corpus_data, corpus_delta, corpus_diagnostics, corpus_extents, corpus_locals
from . import corpus_owners, corpus_profile as cp, driver, kernel_trial, linked, native, scout_queue, stock
from .config import ConfigError, Device
from .elfmod import Module
from .workspace import identifier

SIDES = ("stock", "linked")


def interval(layout, output, pos, name, size):
    """Allow just one homogeneous run between two immediately adjacent anchors."""
    run = [pos]
    for direction in (-1, 1):
        here = pos
        while True:
            entry = layout.get((output, here))
            if not entry or entry[:2] != (name, size) or len(run) > 16:
                return
            at = layout.previous.get((output, here)) if direction < 0 else entry[2]
            next_entry = layout.get((output, at))
            if not next_entry or (at-here)*direction <= 0:
                return
            if direction < 0:
                run.insert(0, at)
            else:
                run.append(at)
            if next_entry[0] != name:
                break
            here = at
    if len(run) < 4:
        return
    for at, end in zip(run, run[1:]):
        label, extent, after, following, length = layout[output, at]
        if (after != end or layout.previous.get((output, end)) != at
                or (following, length) != layout[output, end][:2] or not 0 < extent <= end-at):
            return
        # The linker can align the next BSS object. Never treat that gap as data.
        if at+extent != end and not (output == ".bss" and at == run[-2] and (at+extent+3) & -4 == end):
            return
    return run


def storage_sections(obj):
    """Admit only plain writable, non-executable ET_REL storage with no relocations."""
    with obj.open("rb") as stream:
        sections = list(ELFFile(stream).iter_sections())
        counts = Counter(s.name for s in sections)
        relocated = {s["sh_info"] for s in sections if s["sh_type"] in ("SHT_REL", "SHT_RELA")}
        storage = {".bss": "SHT_NOBITS", ".data.unlikely": "SHT_PROGBITS"}
        return {s.name for i, s in enumerate(sections)
                if s.name in storage and s["sh_type"] == storage[s.name] and s["sh_flags"] == 3
                and counts[s.name] == 1 and i not in relocated}


def placement(module, entries, key, owner, claims, images, regions, layout):
    section, which, offset = key
    name, size = entries[key]
    if (section not in (".bss", ".data.unlikely") or which or offset or not name or name.startswith(".L")
            or size not in (1, 2, 4, 8, 16) or len(images) != 2 or not owner
            or claims.files != {owner: 1} or layout.files[owner] != 1
            or claims.get(key) != (owner, name, size) or section not in module.sections
            or any(k != key and k[0] == section for k in entries)):
        return
    data, refs = module.sections[section]
    if section == ".bss":
        if data or refs != {("size", 0): size}:
            return
    elif refs or data != bytes(size):
        return
    sites = layout.owners.get((owner, name), ())
    if len(sites) != 1 or sites[0][2] != size:
        return
    output, pos, _ = sites[0]
    run = interval(layout, output, pos, name, size)
    if not run:
        return
    # Distinguish every linked instance by its actual STT_FILE block. Only the
    # requested, uniquely named file may establish the probe's target.
    blocks = defaultdict(list)
    for (file, block, label), instances in layout.data_blocks.items():
        if label == name:
            for sec, address, length in instances:
                if sec == output and address in run:
                    blocks[address].append((file, block, length))
    ordered = []
    for at in run[1:-1]:
        if len(blocks[at]) != 1:
            return
        file, block, length = blocks[at][0]
        if not file or not 0 < block <= layout.files[file] or length != size or (file, block) in ordered:
            return
        ordered.append((file, block))
    if blocks[pos] != [(owner, 1, size)]:
        return
    first, last = run[0], run[-1]
    left, right = (layout[output, p][0] for p in (first, last))
    if not left or not right or left == right or left.startswith(".L") or right.startswith(".L"):
        return
    proof = dict(owner=owner, name=name, section=section, size=size, first=left, last=right,
                 distances=[pos-first, last-pos], blocks=ordered, ordinal=run.index(pos)-1,
                 storage="NOBITS" if section == ".bss" else "zero bytes")
    for tag, im in zip(SIDES, images):
        rule = corpus_extents.bounds(im, section, regions, tag)
        if not rule or rule[0] != output:
            return
        _, kinds, lo, hi = rule
        a, b = corpus_data.address(im, left), corpus_data.address(im, right)
        if a is None or b is None or b-a != last-first or (tag == "linked" and a != first):
            return
        delta = a-first
        for at in run:
            label, extent, end, _, _ = layout[output, at]
            address = at+delta
            site = im.repeated_sites.get((label, address)) if label == name else im.bases.get(label)
            if (not site or site[0] not in kinds or site[1] != end-at or site[1] < extent
                    or not lo <= address < address+extent <= hi or address not in im.addresses.get(label, ())):
                return
            if section == ".bss":
                if address < im.origin+len(im.data):
                    return
            elif label == name:
                start = address-im.origin
                if start < 0 or im.data[start:start+size] != data:
                    return
        proof[tag] = pos+delta
    return proof


def verify(body, symbol, images, key, proof, bindings, private):
    """Recheck the ordinary comparator for the prediction and every alternative."""
    token = "\0run:"+proof["name"]
    updated = dict(bindings)
    updated[key] = token, proof["size"]
    revised, used = corpus_locals.rewrite(body, updated)
    if key not in used or len(images) != 2 or set(private) != set(SIDES):
        return
    labels = {updated[t][0] for t in used}
    external = {t[1] for refs in body[1].values() for t in refs if t[0] in ("external", "function")}
    if len(labels) != len(used) or labels & external:
        return
    positions = set()
    for (pos, kind), refs in body[1].items():
        if len(refs) != 1 or pos < 0 or pos % 4 or pos+4 > len(body[0]) or pos in positions:
            return
        positions.add(pos)
        if refs[0] == key:
            word, = struct.unpack_from("<I", body[0], pos)
            if word >> 28 == 15 or word & 0x0ff00000 != {43: 0x03000000, 44: 0x03400000}.get(kind):
                return
    results = {}
    for tag, im in zip(SIDES, images):
        name = proof["name"]
        span = im.spans[symbol]
        if im.compare(symbol, body) != "unresolved":
            return
        sites = im.addresses.get(name, set())
        if not 2 <= len(sites) <= 512 or proof[tag] not in sites or token in im.addresses or token in private[tag]:
            return
        local = {n: private[tag][n] for n in labels if n in private[tag]}
        table = ChainMap({token: {proof[tag]}}, local, im.addresses)
        result = driver.compare_body(im.data, im.origin, span, revised, table)
        if result["status"] != "agree" or not labels <= set(result["checked_targets"]):
            return
        rejected = sorted(sites-{proof[tag]})
        for address in rejected:
            other = driver.compare_body(im.data, im.origin, span, revised, table.new_child({token: {address}}))
            if other["status"] != "target-diff" or other.get("target") != token:
                return
        results[tag] = dict(span, checked_targets=result["checked_targets"], rejected_alternatives=len(rejected),
                            alternatives_sha256=sha256(json.dumps(rejected).encode()).hexdigest())
    return results, used


def independent(callers):
    """Every admitted caller must have a separate witness in the object and both images."""
    if len({r["symbol"] for r in callers}) != len(callers) or len(callers) < 2:
        return False
    for side in ("input", *SIDES):
        intervals = sorted((r[side].get("section", ""), r[side]["offset"], r[side]["size"]) for r in callers)
        for sec, pos, size in intervals:
            if pos < 0 or size <= 0 or pos % 4 or size % 4:
                return False
        for (sec, pos, size), (other, nxt, _) in zip(intervals, intervals[1:]):
            if sec == other and pos+size > nxt:
                return False
    return True


def caller(symbol, row, owner, images, entries, claims, layout, module, bodies):
    keys = [k for k, v in entries.items() if v[0] == symbol]
    if len(keys) != 1:
        return
    key, = keys
    section, which, offset = key
    length = entries[key][1]
    ref = module.functions.get((section, symbol))
    if (section not in corpus_owners.TEXT or which or ref != [(offset, length)]
            or not bodies.get((section, symbol)) or claims.get(key) not in
            ((owner, symbol, length), (None, symbol, length)) or length != int(row["size"])):
        return
    for im in images:
        span = im.spans.get(symbol, {})
        if span.get("size") != length or im.bases.get(symbol) != ("t", length):
            return
        current = im.validate(symbol, span)
        if current["status"] != "open" or current["aliases"] or current["symbol"] != symbol:
            return
    address = images[1].origin+images[1].spans[symbol]["offset"]
    if (images[0].spans[symbol]["offset"] != int(row["offset"]) or layout.starts[section, address] != 1
            or layout.functions.get((claims[key][0], symbol)) != [(section, address, length)]):
        return
    return dict(section=section, offset=offset, size=length), bodies[section, symbol]


def inspect(obj, source, rows, images, regions, layout, *, function_literals=False):
    """Inspect one pinned object's unaliased unresolved callers. Return no global bindings."""
    owner = Path(source).name
    claims = corpus_owners.inputs(obj)
    if not isinstance(claims, corpus_owners.Claims) or claims.files != {owner: 1} or layout.files[owner] != 1:
        return []
    entries = kernel_trial.layout(obj)
    module = Module(obj, named_arm_calls=True)
    bodies = module.bodies()
    jobs, targets = {}, set()
    for row in rows:
        symbol = row["symbol"]
        if (row["source"] != source or row["status"] != "open" or row["aliases"]
                or row["object_status"] != "unresolved/unresolved"):
            continue
        job = caller(symbol, row, owner, images, entries, claims, layout, module, bodies)
        if not job:
            continue
        cp.require(symbol not in jobs, "duplicate caller")
        keys = {rs[0] for (_, k), rs in job[1][1].items() if k in (43, 44) and len(rs) == 1 and rs[0] in entries}
        jobs[symbol] = (*job, keys)
        targets.update(keys)
    bindings, private, details = corpus_locals.resolve(obj, entries, targets, *images,
                                                      [im.bases for im in images], regions, layout,
                                                      function_literals=function_literals)
    results = []
    supported = storage_sections(obj)
    for key in sorted(targets-bindings.keys()):
        if key[0] not in supported:
            continue
        proof = placement(module, entries, key, owner, claims, images, regions, layout)
        if not proof:
            continue
        callers = []
        for symbol, (site, body, keys) in sorted(jobs.items()):
            if keys-bindings.keys() != {key}:
                continue
            result = verify(body, symbol, images, key, proof, bindings, private)
            if not result:
                continue
            checks, used = result
            other = [dict(location=k, name=entries[k][0], size=entries[k][1], proof=details.get(k))
                     for k in sorted(used-{key})]
            callers.append(dict(symbol=symbol, input=site, other=other, **checks))
        if independent(callers):
            results.append(dict(source=source, target=proof, callers=callers))
    return results


def pending(census, direct, sources, excluded):
    groups, seen = defaultdict(list), set()
    for row in direct:
        site = tuple(row[k] for k in corpus_delta.IDENTITY[:4])
        if site[:3] != ("builtin", "kernel", "kallsyms"):
            continue
        cp.require(site not in seen, "duplicate control location")
        seen.add(site)
        if (row["source"] not in sources or row["status"] != "open" or row["aliases"]
                or row["object_status"] != "unresolved/unresolved" or site in excluded):
            continue
        current = census.get(site)
        cp.require(current and all(current[k] == row[k] for k in corpus_delta.IDENTITY),
                   "stock and direct inventories disagree")
        if current["status"] == "open":
            groups[row["source"]].append(row)
    return groups


def run(dev, run, control, *, sources, checkpoint=None, exclude_queue=False):
    """Return scheduling evidence only. Read each candidate from the control's own inventory."""
    run, control = identifier(run), identifier(control)
    sources = sorted({native.relative(src) for src in sources})
    cp.require(sources and dev.arch == "arm" and (checkpoint or not exclude_queue),
               "select C sources and use a named checkpoint for queue exclusion")
    folder, dest = corpus_delta.basis(dev, run, checkpoint)
    raw, meta, census = corpus_delta.read(folder)
    cp.require(meta["run"] == run and meta["device"] == dev.name
               and control in {c["run"] for c in meta["linked_controls"]}, "wrong control or device")
    pins = dict(summary=sha256(raw["summary.json"]).hexdigest(), inventory=meta["reports"]["functions.tsv"],
                stock=meta["stock_sha256"], manifest=meta["inputs"][control+"/linked.json"],
                vmlinux=meta["inputs"][control+"/vmlinux"])
    excluded = set()
    if exclude_queue:
        counts, _ = scout_queue.run(dev, run, checkpoint, check=True)
        blob = (dest/"queue.tsv").read_bytes()
        pins["queue"] = sha256(blob).hexdigest()
        for row in csv.DictReader(io.StringIO(blob.decode()), delimiter="\t"):
            if row["review"] == "candidate":
                excluded.add(tuple(row[k] for k in corpus_delta.IDENTITY[:4]))
        cp.require(len(excluded) == counts["candidate"], "queue totals differ")

    def read(kind):
        name = f"{kind}-{control}.tsv"
        blob = (dev.reports/"corpus"/run/name).read_bytes()
        pins[kind] = meta["reports"][name]
        cp.require(sha256(blob).hexdigest() == pins[kind], "control inventory changed")
        return csv.DictReader(io.StringIO(blob.decode()), delimiter="\t")

    jobs = pending(census, read("functions"), sources, excluded)
    units = defaultdict(list)
    for unit in read("objects"):
        units[unit["source"]].append(unit)
    cp.require(all(len(units[src]) == 1 for src in sources), "missing or repeated source")
    root = linked.location(dev, control)
    cp.checked_file(dev.stock_kernel, pins["stock"])
    cp.checked_file(root/"linked.json", pins["manifest"])
    _, manifest, out, data = linked.artifacts(dev, control)
    cp.checked_file(out/"vmlinux", pins["vmlinux"])
    pins["image"] = sha256(data).hexdigest()
    cp.require(manifest["stock_sha256"] == pins["stock"] and manifest["artifacts"]["vmlinux"] == pins["vmlinux"]
               and manifest["artifacts"]["arch/arm/boot/Image"] == pins["image"], "wrong control artifacts")
    images = cp.Image(stock.kernel_bytes(dev.stock_kernel)), cp.Image(data)
    regions = corpus_data.regions(*images, corpus_data.projections(out/"vmlinux", images[1]))
    layout = corpus_extents.symbols(out/"vmlinux")
    if window := corpus_extents.bss_window(images, layout):
        regions[".bss"] = window
    groups, matches = [], []
    for source, rows in sorted(jobs.items()):
        unit, = units[source]
        obj = out/native.relative(unit["object"])
        src = root/"tree"/source
        cp.checked_file(obj, unit["object_sha256"])
        cp.checked_file(src, unit["source_sha256"])
        cmd = obj.with_name("."+obj.name+".cmd")
        corpus_diagnostics.arguments(cmd.read_bytes(), unit["command_sha256"], src, obj.relative_to(out))
        for item in inspect(obj, source, rows, images, regions, layout,
                            function_literals="external_compiler" in manifest):
            item["unit"] = {k: unit[k] for k in ("object", "object_sha256", "command_sha256", "source_sha256")}
            groups.append(item)
            for caller in item["callers"]:
                span = caller["stock"]
                matches.append(dict(source=source, symbol=caller["symbol"], offset=span["offset"], size=span["size"]))
    for tag in SIDES:
        cp.require(len({g["target"][tag] for g in groups}) == len(groups), "reused target ownership")
    cp.require(len({m["offset"] for m in matches}) == len(matches), "reused stock address")
    return dict(scope="Repeated local zero/BSS runs only. No census credit.", run=run, control=control,
                checkpoint=checkpoint, inputs=pins, sources=sources, excluded_queue=len(excluded),
                candidates=sum(map(len, jobs.values())), groups=groups, agreements=len(matches),
                matches=sorted(matches, key=lambda m: m["offset"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-d", "--device", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--control", required=True)
    parser.add_argument("--checkpoint")
    parser.add_argument("--exclude-queue", action="store_true")
    parser.add_argument("--source", required=True, action="append", help="exact C path (repeatable)")
    args = parser.parse_args()
    try:
        report = run(Device(args.device), args.run, args.control, sources=args.source,
                     checkpoint=args.checkpoint, exclude_queue=args.exclude_queue)
    except (ConfigError, ValueError, OSError, KeyError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()

"""Match local STT_OBJECTs from repeated STT_FILE names by independent text peers."""
import argparse
from collections import ChainMap, Counter, defaultdict
import csv
from hashlib import sha256
import io
import json

from . import corpus_data, corpus_delta, corpus_extents, corpus_locals, corpus_owners as owners
from . import corpus_profile as cp, kernel_trial, linked, native, stock
from .elfmod import Module
from .workspace import identifier


def peers(module, entries, layout, claims, owner, caller):
    """The caller cannot select its own data. Require one block and common text base."""
    if not owner or claims.files[owner] != 1 or layout.files[owner] <= 1:
        return
    matches = []
    end = 0
    for key, (file, label, size) in sorted(claims.items()):
        section, which, offset = key
        if section != ".text" or file != owner or (section, label) not in module.functions:
            continue
        if (which or offset % 4 or offset < end or size < 4 or size % 4
                or offset+size > len(module.sections[section][0])
                or module.functions[section, label] != [(offset, size)]):
            return
        end = offset+size
        if label == caller:
            continue
        locations = layout.functions.get((owner, label), [])
        options = set()
        for sec, pos, length in locations:
            block = layout.file_blocks.get((sec, pos))
            if (sec == section and length == size and layout.starts[sec, pos] == 1
                    and block and 0 < block <= layout.files[owner] and pos >= offset and not pos % 4):
                options.add((block, pos-offset))
        if not options:
            return
        unique = len(locations) == 1 and entries.get(key) == (label, size) and not label.startswith(".L")
        matches.append((label, offset, size, options, unique))
    names = {n for n, _, _, _, unique in matches if unique}
    if len(names) < 2:
        return
    selected = set.intersection(*(opts for _, _, _, opts, _ in matches))
    if len(selected) != 1:
        return
    (block, start), = selected
    return dict(file=owner, block=block, text_base=start, witnesses=sorted(names),
                peers=[dict(name=n, offset=off, size=size) for n, off, size, _, _ in matches])


def verify_body(name, body, images, bindings, private, extra):
    """Reject ambiguous MOV pairs and test all alternative addresses in each image."""
    rewritten, used = corpus_locals.rewrite(body, bindings)
    if not extra or not extra.keys() <= used:
        return
    checks = {}
    for label, image in zip(("stock", "linked"), images):
        addresses = ChainMap(private[label], image.addresses)
        if image.compare(name, rewritten, addresses) != "agree":
            return
        tested = 0
        for key, proof in extra.items():
            ref = bindings[key][0]
            others = image.addresses[proof["symbol"]]-{proof["interval"][label]}
            for addr in others:
                if image.compare(name, rewritten, addresses.new_child({ref: {addr}})) == "agree":
                    return
                tested += 1
        checks[label] = dict(span=image.spans[name], rejected_alternatives=tested)
    return checks


def inspect(path, names, images, regions, layout):
    claims = owners.inputs(path)
    if not claims or not any(layout.files[f] > 1 for f in claims.files):
        return {}
    module = Module(path, named_arm_calls=True)
    entries = kernel_trial.layout(path)
    bodies = module.bodies()
    found = {}
    for name in names:
        keys = [k for k in module.functions if k[1] == name]
        if len(keys) != 1 or keys[0][0] not in owners.TEXT or not bodies.get(keys[0]):
            continue
        body = bodies[keys[0]]
        targets = {v[0] for (_, kind), v in body[1].items()
                   if kind in (43, 44) and len(v) == 1 and v[0] in entries}
        repeated = {k for k in targets if k in claims and claims[k][0] and
                    layout.files[claims[k][0]] > 1 and k[0] not in owners.TEXT and
                    all(len(im.addresses.get(entries[k][0], ())) > 1 for im in images)}
        if not repeated:
            continue
        bindings, private, details = corpus_locals.resolve(path, entries, targets, *images,
                                                          [i.bases for i in images], regions, layout)
        extra = {}
        for key in sorted(repeated-bindings.keys()):
            owner = claims[key][0]
            match = peers(module, entries, layout, claims, owner, name)
            if not match:
                break
            evidence = owners.verify(module, entries, key, images, regions, layout, claims, block=match["block"])
            if not evidence:
                break
            label, size = entries[key]
            scoped = f"\0block:{key}:{label}"
            bindings[key] = scoped, size
            for tag in private:
                private[tag][scoped] = {evidence[tag]}
            extra[key] = dict(symbol=label, size=size, target=key, owner=match, interval=evidence)
        else:
            checks = verify_body(name, body, images, bindings, private, extra)
            if checks:
                found[name] = dict(checks=checks, targets=list(extra.values()),
                                   other={str(k): v for k, v in details.items()})
    return found


def run(dev, primary, checkpoint, trial, check=False):
    primary, checkpoint, trial = map(identifier, (primary, checkpoint, trial))
    folder, dest = corpus_delta.basis(dev, primary, checkpoint)
    raw, meta, rows = corpus_delta.read(folder)
    cp.require(meta["device"] == dev.name and meta["run"] == primary and
               trial in {c["run"] for c in meta["linked_controls"]}, "unknown control")
    cp.checked_file(dev.stock_kernel, meta["stock_sha256"])
    root = linked.location(dev, trial)
    cp.checked_file(root/"linked.json", meta["inputs"][trial+"/linked.json"])
    _, _, out, data = linked.artifacts(dev, trial)
    cp.checked_file(out/"vmlinux", meta["inputs"][trial+"/vmlinux"])
    images = cp.Image(stock.kernel_bytes(dev.stock_kernel)), cp.Image(data)
    regions = corpus_data.regions(*images, corpus_data.projections(out/"vmlinux", images[1]))
    layout = corpus_extents.symbols(out/"vmlinux")
    if window := corpus_extents.bss_window(images, layout):
        regions[".bss"] = window

    def read(kind):
        rel = f"{kind}-{trial}.tsv"
        path = dev.reports/"corpus"/primary/rel
        cp.checked_file(path, meta["reports"][rel])
        return list(csv.DictReader(io.StringIO(path.read_text()), delimiter="\t"))

    pending = {tuple(r[k] for k in corpus_delta.IDENTITY) for r in rows.values()
               if r["scope"] == "builtin" and r["status"] == "open"}
    groups = defaultdict(list)
    for row in read("functions"):
        if (row["object_status"] == "unresolved/unresolved" and row["status"] == "open"
                and tuple(row[k] for k in corpus_delta.IDENTITY) in pending and not row["aliases"]):
            groups[row["source"]].append(row["symbol"])
    units = read("objects")
    multiplicity = Counter(u["source"] for u in units)
    agreements = {}
    for unit in units:
        src = unit["source"]
        if src not in groups or multiplicity[src] != 1:
            continue
        obj = out/native.relative(unit["object"])
        cp.checked_file(obj, unit["object_sha256"])
        cp.checked_file(root/"tree"/native.relative(src), unit["source_sha256"])
        for name, proof in inspect(obj, groups[src], images, regions, layout).items():
            cp.require(name not in agreements, "duplicate caller")
            agreements[name] = dict(source=src, source_sha256=unit["source_sha256"],
                                    object_sha256=unit["object_sha256"], **proof)
    report = dict(checkpoint=checkpoint, summary=sha256(raw["summary.json"]).hexdigest(), trial=trial,
                  stock=meta["stock_sha256"], linked=meta["inputs"][trial+"/linked.json"],
                  agreements=agreements, scope="Two-image owner scout only. No census credit.")
    cp.save(dest, {f"owner-blocks-{trial}.json": json.dumps(report, sort_keys=True, indent=2)+"\n"}, check)
    return len(agreements)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("device", "primary", "checkpoint", "trial"):
        parser.add_argument(field)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    print(run(cp.Device(args.device), args.primary, args.checkpoint, args.trial, args.check))

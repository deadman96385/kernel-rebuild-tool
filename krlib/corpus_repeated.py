"""Pair repeated A32 local functions by source membership and unique text boundaries."""
from collections import ChainMap, Counter, defaultdict
from hashlib import sha256
from pathlib import Path

from . import corpus_locals, corpus_owners, driver, kernel_trial
from .elfmod import Module


def neighborhoods(image):
    """Key an entire run by both unique endpoints. No ordinal assignment of names."""
    groups = {}
    begin, pending, end = None, [], None
    for pos, row in sorted(image.rows.items()):
        addr = image.origin+pos
        name, size = row["symbol"], row["size"]
        if addr != end:
            begin, pending = None, []
        end = addr+size
        if not size or row["aliases"] or size % 4 or addr % 4 or not 0 <= pos < pos+size <= len(image.data):
            begin, pending = None, []
        elif image.bases.get(name) == ("t", size):
            if begin and pending:
                sequence = tuple(r["symbol"] for r in pending)
                counts = Counter(sequence)
                for item in pending:
                    if counts[item["symbol"]] == 1:
                        groups[begin, sequence, name, item["symbol"]] = item
            begin, pending = name, []
        elif image.repeated_sites.get((name, addr)) == ("t", size):
            pending.append(row)
        else:
            begin, pending = None, []
    return groups


def pairs(stock, linked):
    left, right = neighborhoods(stock), neighborhoods(linked)
    for key in sorted(left.keys() & right.keys()):
        a, b = left[key], right[key]
        if a["status"] != "ambiguous" or a["size"] != b["size"]:
            continue
        yield a, b, dict(previous=key[0], sequence=key[1], following=key[2])


def owner_proof(module, entries, claims, layout, owner, name, address, size):
    """Require one unaliased ET_REL definition and one linked STT_FUNC in the same file."""
    sites = layout.functions.get((owner, name), ())
    if len(sites) != 1 or sites[0] != (".text", address, size) or layout.starts[".text", address] != 1:
        return
    spans = module.functions.get((".text", name), ())
    if len(spans) != 1 or spans[0][1] != size:
        return
    loc = ".text", 0, spans[0][0]
    if (claims.files[owner] != 1 or claims.get(loc) != (owner, name, size)
            or entries.get(loc) != (name, size)):
        return
    evidence = dict(owner=owner, input_offset=loc[2])
    if layout.files[owner] != 1:
        peers = corpus_owners.co_owned(module, entries, loc, layout, claims, address)
        if not peers:
            return
        evidence["owner_peers"] = peers
    return evidence


def trusted_targets(src, jobs, entries, targets, prior, images):
    """A callback must have passed a completed earlier round in this object."""
    sites = defaultdict(list)
    for r in prior.values():
        if r["source"] == src:
            sites[r["symbol"]].append(r)
    result = {}
    for loc in sorted(targets.intersection(entries)):
        name, size = entries[loc]
        if loc[:2] != (".text", 0) or len(sites[name]) != 1:
            continue
        row, = sites[name]
        if row["input_offset"] != loc[2] or any(r["symbol"] == name for r, *_ in jobs):
            continue
        if any(row[key]["size"] != size or im.rows[row[key]["offset"]]["symbol"] != name
               for key, im in zip(("stock", "linked"), images)):
            continue
        result[loc] = row
    return result


def compare(stock, linked, candidates, out, units, layout, regions, *, prior=None):
    if not isinstance(layout, corpus_owners.Layout):
        return []
    sources = defaultdict(list)
    for unit in units:
        sources[unit["source"]].append(unit["object"])
    tasks = defaultdict(list)
    for left, right, evidence in pairs(stock, linked):
        if prior and left["offset"] in prior:
            continue
        name = left["symbol"]
        options = Counter(src for src, _ in candidates.get(name, ()))
        for src, count in options.items():
            if count != 1 or len(sources[src]) != 1:
                continue
            owner, address = Path(src).name, linked.origin+right["offset"]
            if (".text", address, right["size"]) in layout.functions.get((owner, name), ()):
                tasks[src].append((left, right, evidence))
    matches = defaultdict(list)
    for src, jobs in sorted(tasks.items()):
        path, owner = out/sources[src][0], Path(src).name
        module = Module(path, named_arm_calls=True)
        entries, claims = kernel_trial.layout(path), corpus_owners.inputs(path)
        if not isinstance(claims, corpus_owners.Claims):
            continue
        bodies = module.bodies()
        for left, right, neighbors in jobs:
            name = left["symbol"]
            body = bodies.get((".text", name))
            proof = owner_proof(module, entries, claims, layout, owner, name,
                                linked.origin+right["offset"], left["size"])
            if body and proof:
                matches[left["offset"]].append((src, left, right, body, neighbors | proof))

    verified = []
    pending = defaultdict(list)
    for records in matches.values():
        # Disambiguation must precede comparison, even if only one body would match.
        if len(records) == 1:
            src, left, right, body, evidence = records[0]
            pending[src].append((left, right, body, evidence))
    for src, jobs in sorted(pending.items()):
        targets = {refs[0] for _, _, (_, relocations), _ in jobs for (_, kind), refs in relocations.items()
                   if kind in (43, 44) and len(refs) == 1 and refs[0][0].startswith(".")}
        bases, private, details = {}, dict(stock={}, linked={}), {}
        if targets:
            path = out/sources[src][0]
            entries = kernel_trial.layout(path)
            bases, private, details = corpus_locals.resolve(path, entries, targets, stock, linked,
                                                           [stock.bases, linked.bases], regions, layout)
            if prior:
                accepted = trusted_targets(src, jobs, entries, targets - bases.keys(), prior, (stock, linked))
                for loc, proof in accepted.items():
                    token = f"\0callback:{loc[2]}:{proof['symbol']}"
                    bases[loc] = token, entries[loc][1]
                    details[loc] = dict(method="previous verified callback", round=proof["round"],
                                        stock=proof["stock"]["offset"], linked=proof["linked"]["offset"])
                    for key, im in (("stock", stock), ("linked", linked)):
                        private[key][token] = {im.origin+proof[key]["offset"]}
        for left, right, original, evidence in jobs:
            body, used = corpus_locals.rewrite(original, bases)
            results = {}
            for image, row, tag in ((stock, left, "stock"), (linked, right, "linked")):
                pos, size = row["offset"], row["size"]
                addresses = ChainMap(private[tag], image.addresses)
                result = driver.compare_body(image.data, image.origin, row, body, addresses)
                if result["status"] != "agree":
                    break
                results[tag] = dict(offset=pos, size=size, sha256=sha256(image.data[pos:pos+size]).hexdigest(),
                                    checked_targets=result["checked_targets"])
            else:
                local = [dict(location=t, name=entries[t][0], size=entries[t][1], proof=details.get(t))
                         for t in sorted(used)]
                verified.append(dict(symbol=left["symbol"], source=src, locals=local, **evidence, **results))
    return verified


def resolve(image, donor, candidates, out, units, layout, regions):
    """A later round may depend only on completed proofs in this same build."""
    from .corpus_profile import require
    prior, counts = {}, []
    while True:
        batch = compare(image, donor, candidates, out, units, layout, regions, prior=prior)
        if not batch:
            break
        index = len(counts)
        for item in batch:
            pos = item["stock"]["offset"]
            require(pos not in prior, "a callback location was reused")
            if index:
                require(any((r["proof"] or {}).get("method") == "previous verified callback"
                            for r in item["locals"]), "missing earlier callback proof")
            prior[pos] = dict(item, round=index)
        counts.append(len(batch))
    return prior, counts


def follow(dev, primary, trial, check=False, *, inventory=None):
    """Recheck ownership and resolve private callback references in independent rounds."""
    import csv
    import json
    from . import corpus_data, corpus_extents, corpus_profile as cp, linked, stock
    from .workspace import identifier
    primary, trial = identifier(primary), identifier(trial)
    pin = dev.raw["corpus"]["branch_trials"][primary][trial]
    folder = dev.reports/"corpus"/primary
    suffix = "" if primary == trial else "-"+trial
    path = (inventory or folder)/("objects"+suffix+".tsv")
    cp.checked_file(path, pin)
    root = linked.location(dev, trial)
    _, manifest, out, data = linked.artifacts(dev, trial)
    image, donor = cp.Image(stock.kernel_bytes(dev.stock_kernel)), cp.Image(data)
    candidates, units, _ = cp.objects(root/"tree", out, manifest)
    with path.open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    cp.require(len(rows) == len(units) and all(all(row[k] == v for k, v in unit.items())
               for row, unit in zip(rows, units)), "different pinned compiler inputs")
    layout = corpus_extents.symbols(out/"vmlinux")
    regions = corpus_data.regions(image, donor, corpus_data.projections(out/"vmlinux", donor))
    window = corpus_extents.bss_window((image, donor), layout)
    if window:
        regions[".bss"] = window
    prior, counts = resolve(image, donor, candidates, out, units, layout, regions)
    report = dict(trial=trial, inventory_sha256=pin, stock_sha256=manifest["stock_sha256"],
                  rounds=counts, results=[r for r in prior.values() if r["round"]],
                  scope="Independent replay of later rounds. Count each stock address once in the profile.")
    cp.save(inventory or folder, {"repeated-callbacks-"+trial+".json":
            json.dumps(report, sort_keys=True, indent=2)+"\n"}, check)
    return report

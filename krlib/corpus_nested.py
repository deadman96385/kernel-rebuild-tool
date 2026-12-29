"""Resolve repeated private table children before retrying unique A32 callers."""
from collections import ChainMap, Counter, defaultdict
from copy import copy

from . import corpus_constants, corpus_data, corpus_locals, corpus_owners, kernel_trial
from .elfmod import Module

KEYS = ("stock", "linked")


def children(module, entries, target):
    """Record each local ABS32 child at its exact input offset, never from the consumer."""
    section, _, start = target
    size = entries[target][1]
    raw, refs = module.sections.get(section, (b"", {}))
    if size <= 0 or not 0 <= start < start+size <= len(raw):
        return {}
    found = defaultdict(list)
    for (pos, kind), values in refs.items():
        if not start-3 <= pos < start+size:
            continue
        if kind != 2 or len(values) != 1 or (pos-start) % 4 or pos < start or pos+4 > start+size:
            return {}
        if values[0] in entries and values[0] != target:
            found[values[0]].append(pos-start)
    return found


def rodata(module, entries, target, images, regions, claims, layout):
    """One complete relocated object per image, bound to its linked ELF owner."""
    section, index, start = target
    name, size = entries[target]
    region = regions.get(section)
    owner, label, length = claims.get(target, (None, None, None))
    if (section != ".rodata" or index or not region or size < 4 or start < 0
            or not name or name.startswith(".L") or not owner or (label, length) != (name, size)
            or claims.files[owner] != 1 or layout.files[owner] != 1):
        return
    sites = layout.owners.get((owner, name), ())
    if len(sites) != 1:
        return
    output, base, extent = sites[0]
    if output != section or size != extent or layout.get((section, base), ())[:2] != (name, size):
        return
    buf, refs = module.sections.get(section, (b"", {}))
    if start+size > len(buf):
        return
    for (pos, kind), values in refs.items():
        if not start-3 <= pos < start+size:
            continue
        if (kind != 2 or len(values) != 1 or (pos-start) % 4 or pos < start or pos+4 > start+size
                or values[0] == target or values[0][:2] == ("external", name)):
            return
    meta = dict(tables={name: size}, external_callbacks=sorted(module.imports))
    proof = dict(owner=owner, method="unique full relocated read-only object")
    for im, key in zip(images, KEYS):
        valid = []
        lo, hi = region[key]
        for site in sorted(im.addresses.get(name, ())):
            if not lo <= site < site+size <= hi:
                continue
            view = ChainMap({name: {site}}, im.addresses)
            result = kernel_trial.compare_tables(module, entries, meta, im.data, im.origin, view)[name]
            if result["status"] == "agree":
                valid.append(site)
                proof["checked_targets"] = result["checked_targets"]
        kind = "r" if key == "stock" else region["linked_type"]
        if len(valid) != 1 or im.repeated_sites.get((name, valid[0])) != (kind, size):
            return
        proof[key] = valid[0]
    if proof["linked"] == base:
        return proof


def callback(matches, source, target, entries, images):
    """Use only the exact input location accepted by this run's repeated-body comparison."""
    section, index, start = target
    name, size = entries[target]
    records = matches.get((source, name), ())
    if section != ".text" or index or len(records) != 1:
        return
    row = records[0]
    if start != row["input_offset"] or any(row[key]["size"] != size for key in KEYS):
        return
    return dict(method="verified repeated body", owner=row["owner"],
                **{key: im.origin+row[key]["offset"] for im, key in zip(images, KEYS)})


def nested(obj, source, entries, targets, images, regions, layout, matches):
    """Inject private names only at the child entry in a transient table comparison."""
    module = Module(obj, named_arm_calls=True)
    tables = {t: children(module, entries, t) for t in sorted(targets.intersection(entries))
              if t[0] in corpus_data.REGIONS}
    mapped, proof, claims = {}, {}, None
    lookup = [copy(im) for im in images]
    for view, im in zip(lookup, images):
        view.addresses = ChainMap({}, im.addresses)
    for child in sorted({c for fields in tables.values() for c in fields}):
        label, size = entries[child]
        hidden = child[0] == ".rodata" and label.startswith(".L")
        if not hidden and not all(len(im.addresses.get(label, ())) > 1 for im in images):
            continue
        if child[0] == ".text":
            evidence = callback(matches, source, child, entries, images)
        elif child[0] == ".rodata":
            if claims is None:
                claims = corpus_owners.inputs(obj)
            if not isinstance(claims, corpus_owners.Claims):
                continue
            if hidden:
                evidence = corpus_constants.anchored(module, entries, child, images, regions, layout, claims)
            else:
                evidence = rodata(module, entries, child, images, regions, claims, layout)
        else:
            continue
        if not evidence:
            continue
        token = f"\0{child[0]}+{child[2]}:{label}"
        mapped[child] = token, size
        proof[child] = dict(symbol=label, section=child[0], offset=child[2], size=size, **evidence)
        for view, key in zip(lookup, KEYS):
            view.addresses[token] = {evidence[key]}
    parents = {t for t, fields in tables.items() if t not in mapped and fields.keys() & mapped.keys()}
    if not parents:
        return {}, {}
    details = {}
    valid = corpus_locals.bindings(module, entries | mapped, parents, lookup,
                                   [im.bases for im in images], regions, details, layout)
    for t in valid:
        details.setdefault(t, {})["children"] = [
            dict(fields=sorted(tables[t][child]), **proof[child])
            for child in sorted(tables[t].keys() & mapped.keys())]
    return valid, details


def retry(image, donor, candidates, out, units, layout, regions):
    if not isinstance(layout, corpus_owners.Layout):
        return
    matches, jobs = defaultdict(list), defaultdict(list)
    for record in image.repeated_bodies:
        matches[record["source"], record["symbol"]].append(record)
    counts = Counter(unit["source"] for unit in units)
    for row in image.rows.values():
        options = candidates.get(row["symbol"], ())
        if (row["status"] != "open" or row["object_status"] != "unresolved/unresolved"
                or len(options) != 1 or not options[0][1]):
            continue
        source, body = options[0]
        if counts[source] == 1:
            jobs[source].append((row, body))
    images = image, donor
    for unit in units:
        source = unit["source"]
        pending = jobs.pop(source, ())
        targets = {refs[0] for _, (_, rr) in pending for (_, kind), refs in rr.items()
                   if kind in (43, 44) and len(refs) == 1
                   and (refs[0][0].startswith(".") or refs[0][0] in corpus_data.REGIONS)}
        if not any(t[0] in corpus_data.REGIONS for t in targets):
            continue
        obj = out/unit["object"]
        entries = kernel_trial.layout(obj)
        extra, evidence = nested(obj, source, entries, targets, images, regions, layout, matches)
        if not extra:
            continue
        bases, private, details = corpus_locals.resolve(
            obj, entries, targets, image, donor, [im.bases for im in images], regions, layout)
        gained = extra.keys() - bases.keys()
        for row, body in pending:
            resolved, used = corpus_locals.rewrite(body, extra | bases)
            name = row["symbol"]
            if not used.intersection(gained) or not all(
                    im.compare(name, resolved, ChainMap(private[key], im.addresses)) == "agree"
                    for im, key in zip(images, KEYS)):
                continue
            locals_used = [dict(section=t[0], offset=t[2], target=entries[t][0], size=entries[t][1],
                                **(evidence[t] if t in gained else details.get(t, {}))) for t in sorted(used)]
            yield row, dict(source=source, symbol=name, stock=image.spans[name],
                            linked=donor.spans[name], locals=locals_used)

"""Resolve local A32 addresses independently in both images before retrying Kbuild bodies."""
from collections import ChainMap, Counter, defaultdict
import json

from . import corpus_constants, corpus_data, corpus_extents, corpus_owners, kernel_trial
from .elfmod import Module


def index(image, table):
    """Only a single unaliased symbol with a known next boundary can identify a base."""
    starts = Counter(off for off, _, _ in table)
    return {name: (kind.lower(), end-off)
            for (off, kind, name), (end, _, _) in zip(table, table[1:])
            if starts[off] == 1 and len(image.addresses[name]) == 1 and end > off}


def repeated_sites(image, table):
    """Keep individual unaliased extents separate from the unique-name index."""
    starts = Counter(off for off, _, _ in table)
    return {(name, image.origin+off): (kind.lower(), end-off)
            for (off, kind, name), (end, _, _) in zip(table, table[1:])
            if starts[off] == 1 and len(image.addresses[name]) > 1 and end > off}


def bindings(module, entries, targets, images, indexes, regions=None, details=None, layout=None):
    """Resolve starts only. Never interpolate a field or learn an address from the caller."""
    valid, tables, bounded = {}, {}, set()
    regions = regions or {}
    adjacent = {}
    for target in sorted(targets):
        if target not in entries:
            continue
        section, _, offset = target
        label, length = entries[target]
        if not label or label.startswith(".L") or length <= 0 or offset < 0:
            continue
        if section == ".text" and module.functions.get((section, label)) == [(offset, length)]:
            kind = "t"
        elif section == ".bss":
            kind = "b"
        elif section in (".data", ".data..read_mostly", ".data..cacheline_aligned",
                         ".data..ro_after_init", ".data.unlikely"):
            kind = "d"
        elif section == ".rodata":
            kind = "r"
        else:
            kind = None
        anchored = corpus_data.bounded(section, label, length, images, regions)
        if not anchored and layout:
            evidence = corpus_extents.adjacent(module, entries, target, images, regions, layout)
            if not evidence:
                evidence = corpus_extents.terminal(module, entries, target, images, regions, layout)
            if evidence:
                adjacent[target] = evidence
                anchored = True
        if not kind or not all(symbols.get(label) == (kind, length) for symbols in indexes):
            if not anchored:
                continue
            kind = "b" if section == ".bss" else "d"
        if anchored and kind != "b":
            bounded.add(label)
        data, refs = module.sections.get(section, (b"", {}))
        if kind == "b":
            if offset+length > refs.get(("size", 0), 0):
                continue
        elif offset+length > len(data):
            continue
        if kind in "dr":
            tables[label] = length
        valid[target] = (label, length)
    if tables:
        meta = dict(tables=tables, external_callbacks=sorted(module.imports))
        self_refs = None
        for image in images:
            view, fields = corpus_data.relocate_self(module, entries, bounded, image)
            if self_refs is not None and self_refs != fields:
                return {}
            self_refs = fields
            results = kernel_trial.compare_tables(view, entries, meta, image.data,
                                                  image.origin, image.addresses)
            valid = {t: value for t, value in valid.items()
                     if value[0] not in tables or results[value[0]]["status"] == "agree"}
        if details is not None:
            for target, (name, size) in valid.items():
                if name in bounded:
                    section = target[0]
                    details[target] = dict(region=section,
                                           self_pointers="|".join(f"{site}->{dest}" for site, dest in
                                                                  sorted(self_refs.get(name, []))))
    if details is not None:
        for target in valid.keys() & adjacent.keys():
            details.setdefault(target, {}).update(adjacent[target])
    return valid


def rewrite(body, bases):
    code, refs = body
    converted, used = {}, set()
    for key, targets in refs.items():
        if key[1] in (43, 44) and len(targets) == 1 and targets[0] in bases:
            target = targets[0]
            used.add(target)
            targets = (("external", bases[target][0], 0),)
        converted[key] = targets
    return (code, converted), used


def resolve(obj, entries, targets, image, donor, indexes, regions, layout, *, function_literals=False):
    """Share identical object and address proofs between the census and isolated probes."""
    details = {}
    module = Module(obj, named_arm_calls=True)
    bases = bindings(module, entries, targets,
                     (image, donor), indexes, regions, details, layout)
    private = {"stock": {}, "linked": {}}
    claims = None
    for target in sorted(targets.intersection(entries)):
        if target not in bases:
            pair = corpus_extents.repeated(module, entries, target, (image, donor), regions or {}, layout)
            method = "neighbor_pair"
            if (not pair and isinstance(layout, corpus_owners.Layout) and
                    (target[0] in corpus_owners.TEXT or
                     any(len(im.addresses.get(entries[target][0], ())) > 1 for im in (image, donor)))):
                if claims is None:
                    claims = corpus_owners.inputs(obj)
                if target[0] in corpus_owners.TEXT:
                    pair = corpus_owners.entry(module, entries, target, (image, donor), layout, claims)
                    method = "callback_entry"
                else:
                    pair = corpus_owners.verify(module, entries, target, (image, donor), regions or {}, layout, claims)
                    method = "owner_interval"
            if pair:
                label, length = entries[target]
                # Keep this address out of the global name index, even for
                # another relocation to the same spelling in this caller.
                scoped = f"\0{target[0]}+{target[2]}:{label}"
                bases[target] = scoped, length
                details[target] = {"region": target[0], method: json.dumps(pair, sort_keys=True)}
                for key in private:
                    private[key][scoped] = {pair[key]}
                continue
        proof = corpus_constants.resolve(module, entries, target, (image, donor), regions or {})
        if function_literals and not proof and target not in bases:
            proof = corpus_constants.function_literal(module, entries, target, (image, donor), regions or {})
        if (not proof and target not in bases and target[0] == ".rodata"
                and isinstance(layout, corpus_owners.Layout)
                and image.bases.get(entries[target][0], ("", 0))[1] > entries[target][1]):
            if claims is None:
                claims = corpus_owners.inputs(obj)
            proof = corpus_constants.named(module, entries, target, (image, donor), regions or {}, layout, claims)
        if (not proof and target not in bases and target[0] == ".rodata"
                and entries[target][0].startswith(".L") and isinstance(layout, corpus_owners.Layout)):
            if claims is None:
                claims = corpus_owners.inputs(obj)
            proof = corpus_constants.anchored(module, entries, target, (image, donor), regions or {}, layout, claims)
            if proof:
                scoped = f"\0{target[0]}+{target[2]}:{entries[target][0]}"
                bases[target] = scoped, entries[target][1]
                details[target] = dict(region=".rodata", constant=json.dumps(proof, sort_keys=True))
                for key in private:
                    private[key][scoped] = {proof[key]}
                continue
        if proof:
            label, length = entries[target]
            bases[target] = label, length
            details[target] = dict(region=".rodata", constant=json.dumps(proof, sort_keys=True))
            for key in private:
                private[key][label] = {proof[key]}
    return bases, private, details


def retry(image, donor, candidates, out, units, indexes, regions=None, layout=None, *, function_literals=False):
    """Yield full agreements with each local target and its independent evidence."""
    pending = defaultdict(list)
    if layout is None:
        layout = corpus_extents.symbols(out/"vmlinux")
    if regions is not None and layout:
        window = corpus_extents.bss_window((image, donor), layout)
        if window:
            regions[".bss"] = window
    for row in image.rows.values():
        if row["object_status"] != "unresolved/unresolved" or row["status"] != "open":
            continue
        (source, body), = candidates[row["symbol"]]
        pending[source].append((row, body))
    for unit in units:
        source = unit["source"]
        jobs = pending.pop(source, ())
        if not jobs:
            continue
        obj = out/unit["object"]
        targets = {refs[0] for _, (_, relocations) in jobs for (_, kind), refs in relocations.items()
                   if kind in (43, 44) and len(refs) == 1 and
                   (refs[0][0].startswith(".") or refs[0][0] in corpus_data.REGIONS)}
        if not targets:
            continue
        entries = kernel_trial.layout(obj)
        if not targets.intersection(entries):
            continue
        bases, private, details = resolve(obj, entries, targets, image, donor, indexes, regions, layout,
                                          function_literals=function_literals)
        for row, body in jobs:
            name = row["symbol"]
            resolved, used = rewrite(body, bases)
            if not used:
                continue
            results = [im.compare(name, resolved, ChainMap(private[key], im.addresses))
                       for key, im in (("stock", image), ("linked", donor))]
            row["object_status"] = "/".join(results)
            if results != ["agree", "agree"]:
                continue
            for target in sorted(used):
                section, _, offset = target
                label, size = entries[target]
                proof = {".bss": "zero-filled extent", ".text": "function entry and size"}.get(
                    section, "full data and pointers")
                if "callback_entry" in details.get(target, {}):
                    proof = "callback entry only"
                if "constant" in details.get(target, {}):
                    constant = json.loads(details[target]["constant"])
                    proof = constant.get("method", "unique complete read-only object")
                yield row, dict(symbol=name, source=source, target=label, section=section,
                                object_offset=offset, size=size, proof=proof,
                                **details.get(target, {}))

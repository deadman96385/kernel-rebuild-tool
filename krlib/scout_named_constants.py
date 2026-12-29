"""Prove named A32 constants from ET_REL, linked ELF and both symbol tables."""
from collections import ChainMap
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

from . import corpus_data, corpus_extents, corpus_locals, corpus_profile as cp, driver, scout_owners
from .scout_callback_users import SIDES, digest, load_control, read_unit, targets


def sections(path):
    """Accept plain read-only input or one object per fixed-width SHF_MERGE entry."""
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        return {s.name: (s["sh_type"], s["sh_flags"], s["sh_entsize"]) for s in elf.iter_sections()
                if s.name.startswith(".rodata")}


def prove(source, caller, key, module, flags, entries, claims, images, regions, layout):
    """Choose addresses without inspecting the referencing instructions."""
    section, which, start = key
    if (which or start < 0 or key not in entries or key not in claims or section not in module.sections
            or len(images) != 2 or ".rodata" not in regions):
        return
    name, size = entries[key]
    owner, label, length = claims[key]
    if (not name or name.startswith(".L") or size < 4 or (label, length) != (name, size)
            or owner is not None and (owner != Path(source).name or claims.files[owner] != 1)):
        return
    if section == ".rodata":
        if flags.get(section) != ("SHT_PROGBITS", 2, 0):
            return
    elif (size not in (4, 8, 16, 32) or section != f".rodata.cst{size}" or start % size
          or flags.get(section) != ("SHT_PROGBITS", 18, size)):
        return
    data, refs = module.sections[section]
    end = start+size
    if (end > len(data) or any(pos < end and pos+4 > start for pos, _ in refs)
            or any(s == section and not i and offset != start and offset < end and offset+n > start
                   for (s, i, offset), (_, _, n) in claims.items())):
        return
    raw = data[start:end]
    link = corpus_data.address(images[1], name)
    if link is None or layout.owners.get((owner, name)) != [(".rodata", link, size)]:
        return
    peers = None
    if owner is not None and layout.files[owner] != 1:
        peers = scout_owners.peers(module, entries, layout, claims, owner, caller)
        if (not peers or layout.data_blocks.get((owner, peers["block"], name)) != [(".rodata", link, size)]):
            return
    pair = layout.get((".rodata", link))
    if not pair or pair[:2] != (name, size) or pair[2]-link < size:
        return
    _, _, after, successor, extent = pair
    distance = after-link
    region = regions[".rodata"]
    if region["output"] != ".rodata":
        return
    sites, gap = {}, None
    for tag, im in zip(SIDES, images):
        address = corpus_data.address(im, name)
        lo, hi = region[tag]
        kind = "r" if tag == "stock" else region["linked_type"]
        if (address is None or im.bases.get(name) != (kind, distance)
                or not im.origin <= lo <= address < address+distance <= hi <= im.origin+len(im.data)):
            return
        pos = address-im.origin
        if im.data[pos:pos+size] != raw:
            return
        if distance > size:
            # A kallsyms span may include other anonymous contents. Verify the
            # entire intervening interval but never charge it to this object.
            if (not successor or successor.startswith(".L") or extent <= 0 or address+distance+extent > hi
                    or not corpus_extents.successor(im, successor, address+distance, kind, extent,
                                                    layout, ".rodata", after)):
                return
            tail = im.data[pos+size:pos+distance]
            if gap is not None and gap != tail:
                return
            gap = tail
        sites[tag] = pos
    # A different link moves both the object and its peer block. Keep
    # all other witnesses (including relative peer positions) comparable.
    if peers:
        peers = peers.copy()
        sites["linked_text_base"] = peers.pop("text_base")
    return dict(symbol=name, size=size, section=section, input_offset=start, owner=owner, peers=peers,
                sha256=digest(raw), distance=distance, successor=successor if gap else None,
                gap_sha256=digest(gap) if gap else None, **sites)


def verify(name, body, images, ordinary, extra):
    """Recheck complete bodies and reject substitutions on both sides."""
    bases, private, details = ordinary
    if not extra or extra.keys() & bases.keys() or len(images) != 2:
        return
    additions = {k: (r["symbol"], r["size"]) for k, r in extra.items()}
    original, local = corpus_locals.rewrite(body, bases)
    converted, used = corpus_locals.rewrite(body, bases | additions)
    if used != local | extra.keys():
        return
    names = {bases[k][0] for k in local}
    labels = {r["symbol"] for r in extra.values()}
    if len(labels | names) != len(used):
        return
    offsets, external = set(), set()
    for (pos, kind), refs in body[1].items():
        if len(refs) != 1 or pos < 0 or pos % 4 or pos+4 > len(body[0]) or pos in offsets:
            return
        offsets.add(pos)
        target, = refs
        if target[0] in ("external", "function"):
            external.add(target[1])
        if target in extra:
            word, = struct.unpack_from("<I", body[0], pos)
            if word >> 28 == 15 or word & 0x0ff00000 != {43: 0x03000000, 44: 0x03400000}.get(kind):
                return
    result = {}
    for tag, im in zip(SIDES, images):
        scoped = {k: private[tag][k] for k in names if k in private[tag]}
        if (external.intersection(scoped) or labels.intersection(private[tag])
                or any(len(v) != 1 or (k in im.addresses and v != im.addresses[k]) for k, v in scoped.items())):
            return
        addresses = ChainMap(scoped, im.addresses)
        span = im.spans[name]
        if im.compare(name, original, addresses) != "unresolved":
            return
        check = driver.compare_body(im.data, im.origin, span, converted, addresses)
        if check["status"] != "agree" or not (labels | names) <= set(check["checked_targets"]):
            return
        for record in extra.values():
            label = record["symbol"]
            address = im.origin+record[tag]
            if im.addresses.get(label) != {address}:
                return
            for wrong in (address+1, address+record["distance"]):
                bad = driver.compare_body(im.data, im.origin, span, converted,
                                          addresses.new_child({label: {wrong}}))
                if bad.get("status") != "target-diff" or bad.get("target") != label:
                    return
        start = span["offset"]
        result[tag] = dict(span, checked_targets=check["checked_targets"],
                           sha256=digest(im.data[start:start+span["size"]]), substitutions=2*len(extra))
    result["locals"] = [dict(location=k, name=bases[k][0], proof=details.get(k)) for k in sorted(local)]
    result["constants"] = {r["symbol"]: r for r in extra.values()}
    return result


def inspect(unit, rows, tree, out, images, regions, layout, literals):
    source = unit["source"]
    path, module, entries, claims, bodies = read_unit(unit, tree, out)
    flags = sections(path)
    jobs, needed = {}, set()
    for row in rows:
        name = row["symbol"]
        choices = bodies[name]
        if (len(choices) != 1 or not choices[0] or name in jobs
                or images[0].spans.get(name, {}).get("offset") != int(row["offset"])
                or any(im.spans.get(name, {}).get("size") != int(row["size"]) for im in images)):
            continue
        sites = targets(choices[0])
        if any(t[0] in flags for t in sites):
            jobs[name] = choices[0], sites
            needed.update(sites)
    ordinary = corpus_locals.resolve(path, entries, needed, *images, [im.bases for im in images],
                                     regions, layout, function_literals=literals)
    for name, (body, sites) in jobs.items():
        extra = {}
        for key in sorted(sites-ordinary[0].keys()):
            if key[0] in flags:
                record = prove(source, name, key, module, flags, entries, claims, images, regions, layout)
                if record:
                    extra[key] = record
        yield name, verify(name, body, images, ordinary, extra)


def fingerprint(matches):
    identities = sorted((m["source"], name, m["stock"]["offset"], m["stock"]["size"],
                         sorted((k, v["section"], v["stock"], v["sha256"]) for k, v in m["constants"].items()))
                        for name, m in matches.items())
    return digest(json.dumps(identities).encode())


def run(dev, spec, control):
    primary, checkpoint = spec["primary"], spec["checkpoint"]
    pins, units, jobs, context = load_control(dev, primary, checkpoint, control, spec["sources"])
    matches, rejected = {}, []
    for source, rows in sorted(jobs.items()):
        for name, result in inspect(units[source], rows, **context):
            cp.require(name not in matches and name not in rejected, "duplicate constant caller")
            if result:
                matches[name] = dict(source=source, **result)
            else:
                rejected.append(name)
    return dict(primary=primary, checkpoint=checkpoint, control=control, inputs=pins, units=units,
                matches=matches, fingerprint=fingerprint(matches), unresolved=sorted(rejected),
                bytes=sum(m["stock"]["size"] for m in matches.values()),
                references=sum(len(m["constants"]) for m in matches.values()),
                substitutions=sum(m[tag]["substitutions"] for m in matches.values() for tag in SIDES))


def paired(reports, expected):
    cp.require(len(reports) == 2, "need two named constant controls")
    a, b = reports
    cp.require(a["control"] != b["control"]
               and all(a[k] == b[k] for k in ("primary", "checkpoint"))
               and all(a["inputs"][k] == b["inputs"][k] for k in ("stock", "summary", "inventory"))
               and all(a["inputs"][k] != b["inputs"][k] for k in ("manifest", "vmlinux", "image", "objects"))
               and a["matches"] and a["matches"].keys() == b["matches"].keys()
               and all(fingerprint(r["matches"]) == r["fingerprint"] == expected for r in reports),
               "different or incomplete constant proofs")
    results, seen = {}, set()
    for name, x in sorted(a["matches"].items()):
        y = b["matches"][name]
        source, span = x["source"], x["stock"]
        first, second = (r["units"][source] for r in reports)
        cp.require(y["source"] == source and y["stock"] == span and span["offset"] not in seen
                   and all(first[k] == second[k] for k in ("source", "object", "source_sha256"))
                   and first["source"] == source
                   and all(first[k] != second[k] for k in ("object_sha256", "command_sha256"))
                   and x["constants"] and x["constants"].keys() == y["constants"].keys(),
                   f"independent constant controls disagree on {name}")
        for symbol, left in x["constants"].items():
            right = y["constants"][symbol]
            cp.require(left["symbol"] == symbol and all(left[k] == right[k] for k in left if k not in ("linked", "linked_text_base")),
                       f"constant differs for {symbol}")
        seen.add(span["offset"])
        results[name] = dict(source=source, stock=span)
    return results


def replay(dev, spec, inputs, attachments):
    reports = []
    for control in spec["controls"]:
        report = run(dev, spec, control)
        filename = f"named-constants-{control}.json"
        attachments[filename] = json.dumps(report, sort_keys=True, indent=2)+"\n"
        inputs[filename] = digest(attachments[filename].encode())
        reports.append(report)
    return paired(reports, spec["fingerprint"])

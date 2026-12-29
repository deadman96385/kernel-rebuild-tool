"""Recover ARM data references by proving complete input sections in both images."""
from collections import ChainMap
import json
from pathlib import Path
import struct

from . import corpus_data, corpus_extents, corpus_locals, corpus_profile as cp, driver, scout_owners
from .scout_callback_users import SIDES, digest, load_control, read_unit, targets


PLAIN = {".rodata", ".bss", ".data", ".data..percpu", ".data..read_mostly"}


def compare_bytes(data, base, raw, refs, entries, section, image, rodata=None):
    """All ABS32 slots must resolve independently. Never derive a base from a reference."""
    pos = base-image.origin
    if not 0 <= pos < pos+len(raw) <= len(data):
        return
    result = bytearray(data[pos:pos+len(raw)])
    slots = []
    for (off, kind), options in sorted(refs.items()):
        if (kind != 2 or len(options) != 1 or off % 4 or not 0 <= off <= len(raw)-4
                or raw[off:off+4] != bytes(4)):
            return
        target, = options
        addr, = struct.unpack_from("<I", result, off)
        if target[0] == "string":
            loc = addr-image.origin
            if not target[1] or loc < 0 or not data.startswith(target[1]+b"\0", loc):
                return
        elif target in entries and not entries[target][0].startswith(".L"):
            if image.addresses.get(entries[target][0]) != {addr}:
                return
            if target[:2] == (section, 0) and addr != base+target[2]:
                return
        elif target[0] in ("external", "function"):
            if target[2] != 0 or image.addresses.get(target[1]) != {addr}:
                return
        elif target[:2] == (section, 0) and 0 <= target[2] < len(raw):
            if addr != base+target[2]:
                return
        elif target[:2] == (".rodata", 0) and rodata and 0 <= target[2] < rodata["size"]:
            if addr != image.origin+rodata["offset"]+target[2]:
                return
        else:
            return
        slots.append((off, addr))
        result[off:off+4] = bytes(4)
    if result == raw:
        return slots


def zero_interval(visible, images, layout, region, total):
    """Bracket repeated zero scalars by unique symbols. Check every gap and extent."""
    if not visible or total > 64:
        return
    positions = set()
    for x, label, size, owner in visible:
        records = layout.owners.get((owner, label), ())
        if not owner or len(records) != 1 or size not in (1, 2, 4, 8):
            return
        section, pos, length = records[0]
        if section != region["output"] or size != length:
            return
        positions.add(pos-x)
    if len(positions) != 1:
        return
    base, = positions
    seq = [base]
    for direction in (-1, 1):
        while True:
            here = seq[0 if direction < 0 else -1]
            row = layout.get((section, here))
            if not row or len(seq) > 16:
                return
            at = layout.previous.get((section, here)) if direction < 0 else row[2]
            other = layout.get((section, at))
            if not other or (at-here)*direction <= 0:
                return
            seq.insert(0 if direction < 0 else len(seq), at)
            if all(other[0] in im.bases for im in images):
                break
    if seq[-1] < base+total:
        return
    result = {"members": []}
    for tag, im in zip(SIDES, images):
        first = corpus_data.address(im, layout[section, seq[0]][0])
        delta = first-seq[0]
        end = seq[-1]+layout[section, seq[-1]][1]
        lo, hi = region[tag]
        if (tag == "linked" and delta or not lo <= first < end+delta <= hi or end-seq[0] > 256
                or im.data[first-im.origin:end+delta-im.origin] != bytes(end-seq[0])):
            return
        for index, at in enumerate(seq):
            label, size, after, _, _ = layout[section, at]
            pos = at+delta
            if (pos not in im.addresses.get(label, ()) or not 0 < size <= after-at
                    or index+1 < len(seq) and (after != seq[index+1] or after-at-size > 3)
                    or (im.bases.get(label) or im.repeated_sites.get((label, pos))) != ("d", after-at)):
                return
            if tag == "stock":
                result["members"].append((at-base, label, size, after-at))
        result[tag] = base+delta
    return result


def placement(source, caller, section, module, entries, claims, images, regions, layout, prior, *, warnings=False):
    warning = warnings and section == ".data.unlikely"
    if (section not in PLAIN and not warning) or section not in module.sections or section not in regions:
        return
    raw, refs = module.sections[section]
    zero = section == ".bss"
    if zero and (raw or set(refs) != {("size", 0)}):
        return
    total = refs.get(("size", 0), 0) if zero else len(raw)
    rows = sorted((x, n, length) for (s, i, x), (n, length) in entries.items() if s == section and not i)
    if not rows or rows[0][0] != 0:
        return
    tail = rows[-1][0]+rows[-1][2]
    if tail != total and not (section == ".rodata" and tail < total and raw[-1:] == b"\0"
                              and raw[tail:-1].isalpha() and all(p+4 <= tail for p, _ in refs)):
        return
    visible = []
    end = 0
    for x, label, length in rows:
        claim = claims.get((section, 0, x))
        if (not claim or claim[1:] != (label, length) or x < end or length <= 0
                or claim[0] and (claim[0] != Path(source).name or claims.files[claim[0]] != 1)):
            return
        end = x+length
        if label.startswith(".L"):
            if any(im.addresses.get(label) for im in images):
                return
        else:
            visible.append((x, label, length, claim[0]))
    if len(rows) != sum(k[0] == section for k in claims):
        return
    # The address of a stripped table is sometimes independently identifiable
    # from the entire unique, pointer-free read-only input, including its peers.
    anonymous = not visible
    if anonymous and (section != ".rodata" or refs or total < 24 or len(rows) < 2):
        return
    info = dict(section=section, size=total, members=rows, sha256=None if zero else digest(raw))
    if (section == ".data..read_mostly" or warning) and not refs and raw == bytes(total):
        bracket = zero_interval(visible, images, layout, regions[section], total)
        if bracket:
            info["bracket"] = bracket
    if warning and ("bracket" not in info or len(visible) != len(rows)
                    or any(size != 1 or not label.endswith(".__warned") for _, label, size, _ in visible)):
        return
    peers = None
    for side, image in zip(SIDES, images):
        bounds = corpus_extents.bounds(image, section, regions, side)
        if not bounds:
            return
        output, kind, lo, hi = bounds
        starts = {addr-x for x, label, _, _ in visible if (addr := corpus_data.address(image, label)) is not None}
        if "bracket" in info:
            starts.add(info["bracket"][side])
        if anonymous:
            found = image.data.find(raw)
            if found < 0 or image.data.find(raw, found+1) != -1:
                return
            starts = {found+image.origin}
        if len(starts) != 1:
            return
        base, = starts
        if not lo <= base < base+total <= hi:
            return
        for x, label, length, owner in visible:
            pos = base+x
            if pos not in image.addresses.get(label, ()):
                return
            site = image.bases.get(label) or image.repeated_sites.get((label, pos))
            if not site or site[0] != kind or site[1] < length or (x+length == tail and site[1] < total-x):
                return
            if side == "linked":
                if owner and layout.files[owner] != 1 and "bracket" not in info:
                    peers = peers or scout_owners.peers(module, entries, layout, claims, owner, caller)
                    if not peers:
                        return
                    records = layout.data_blocks.get((owner, peers["block"], label))
                else:
                    records = layout.owners.get((owner, label))
                entry = layout.get((output, pos))
                if (records != [(output, pos, length)] or not entry
                        or entry[:2] != (label, length) or x+length == tail and entry[2] < base+total):
                    return
        slots = [] if zero else compare_bytes(image.data, base, raw, refs, entries, section, image,
                                               prior.get(".rodata", {}).get(side))
        if slots is None:
            return
        info[side] = dict(offset=base-image.origin, size=total, pointers=slots)
    if peers:
        info["peers"] = peers
    return info


def verify(name, body, images, ordinary, entries, proofs):
    bases, private, details = ordinary
    fresh = {}
    for key in sorted(targets(body)-bases.keys()):
        section, which, offset = key
        if section in proofs and not which and key in entries:
            fresh[key] = (f"\0section:{section}:{offset}:{entries[key][0]}", entries[key][1])
    if not fresh:
        return
    seen = set()
    for (pos, kind), options in body[1].items():
        if len(options) != 1 or pos in seen or pos % 4 or not 0 <= pos <= len(body[0])-4:
            return
        seen.add(pos)
        if options[0] in fresh:
            word, = struct.unpack_from("<I", body[0], pos)
            if word >> 28 == 15 or word & 0x0ff00000 != {43: 0x03000000, 44: 0x03400000}.get(kind):
                return
    original, old = corpus_locals.rewrite(body, bases)
    converted, used = corpus_locals.rewrite(body, bases | fresh)
    labels = {bases[k][0] for k in old}
    external = {t[1] for options in body[1].values() for t in options if t[0] in ("external", "function")}
    tokens = {v[0] for v in fresh.values()}
    if (len(images) != 2 or used != old | fresh.keys() or len(labels | tokens) != len(used)
            or external & tokens):
        return
    result = dict(references=sorted(fresh), locals=[(k, bases[k][0], details.get(k)) for k in sorted(old)],
                  sections=proofs)
    for side, image in zip(SIDES, images):
        local = {n: private[side][n] for n in labels if n in private[side]}
        if (external.intersection(local) or any(n in image.addresses or n in private[side] for n in tokens)
                or any(len(v) != 1 or (n in image.addresses and image.addresses[n] != v) for n, v in local.items())):
            return
        scoped = ChainMap(local, image.addresses)
        if image.compare(name, original, scoped) != "unresolved":
            return
        choices = {v[0]: {image.origin+proofs[k[0]][side]["offset"]+k[2]} for k, v in fresh.items()}
        addresses = scoped.new_child(choices)
        span = image.spans[name]
        check = driver.compare_body(image.data, image.origin, span, converted, addresses)
        if check["status"] != "agree" or not (labels | tokens) <= set(check["checked_targets"]):
            return
        negatives = 0
        for k, (label, size) in fresh.items():
            addr, = choices[label]
            wrong = (set(image.addresses.get(entries[k][0], ())) | {addr+1, addr+size})-{addr}
            for alt in sorted(wrong):
                bad = driver.compare_body(image.data, image.origin, span, converted,
                                          addresses.new_child({label: {alt}}))
                if bad.get("status") != "target-diff" or bad.get("target") != label:
                    return
                negatives += 1
        start = span["offset"]
        result[side] = dict(span, checked_targets=check["checked_targets"], substitutions=negatives,
                            sha256=digest(image.data[start:start+span["size"]]))
    return result


def merged_constants(pairs, units, tree, out, images, regions, layout, **_):
    """Prove shared SHF_MERGE constants from both contributing source files."""
    from .scout_named_constants import sections
    records = {}
    for pair in pairs:
        owners, payloads = {}, set()
        for source, symbol in sorted(pair.items()):
            path, module, entries, claims, _ = read_unit(units[source], tree, out)
            keys = [k for k, v in entries.items() if v[0] == symbol]
            cp.require(len(keys) == 1, "missing merged input")
            key, = keys
            sec, which, start = key
            size = entries[key][1]
            owner = Path(source).name
            data, refs = module.sections[sec]
            cp.require(not which and not start and size in (16, 32) and sec == f".rodata.cst{size}"
                       and sections(path)[sec] == ("SHT_PROGBITS", 18, size) and not refs
                       and 0 <= start <= len(data)-size and not start % size
                       and claims[key] == (owner, symbol, size) and claims.files[owner] == layout.files[owner] == 1
                       and symbol not in owners, "ambiguous merged input")
            owners[symbol] = (source, key)
            payloads.add(data[start:start+size])
        cp.require(len(owners) == 2 and len(payloads) == 1, "different merged constants")
        raw, = payloads
        info = dict(members=owners, sha256=digest(raw), size=len(raw))
        for side, im in zip(SIDES, images):
            loc = im.data.find(raw)
            addr = loc+im.origin
            lo, hi = regions[".rodata"][side]
            cp.require(loc >= 0 and im.data.find(raw, loc+1) == -1 and lo <= addr < addr+len(raw) <= hi
                       and all(im.addresses.get(n) == {addr} for n in owners)
                       and {n for n, addresses in im.addresses.items()
                            if any(addr <= x < addr+len(raw) for x in addresses)} == owners.keys(),
                       "wrong merged sites")
            info[side] = dict(offset=loc)
        for symbol, (source, key) in owners.items():
            cp.require(layout.owners.get((Path(source).name, symbol)) == [(".rodata", addr, len(raw))]
                       and (source, key) not in records, "wrong merged owner")
            records[source, key] = dict(info, section=key[0])
    return records


def inspect(unit, rows, tree, out, images, regions, layout, literals, merged):
    path, module, entries, claims, bodies = read_unit(unit, tree, out)
    pending = {}
    for row in rows:
        name = row["symbol"]
        opts = bodies[name]
        if (len(opts) == 1 and opts[0] and len(opts[0][0]) == int(row["size"])
                and images[0].spans.get(name, {}).get("offset") == int(row["offset"])
                and all(im.spans.get(name, {}).get("size") == int(row["size"]) for im in images)):
            pending[name] = opts[0]
    needed = set().union(*(targets(v) for v in pending.values()))
    ordinary = corpus_locals.resolve(path, entries, needed, *images, [i.bases for i in images],
                                     regions, layout, function_literals=literals)
    for name, body in pending.items():
        proofs = {}
        for key in targets(body)-ordinary[0].keys():
            found = merged.get((unit["source"], key))
            if found and key[2] == 0 and len([k for k in targets(body) if k[0] == key[0]]) == 1:
                proofs[key[0]] = found
        wanted = {key[0] for key in targets(body)-ordinary[0].keys()} & PLAIN
        if ".data" in wanted:
            wanted.add(".rodata")
        for section in sorted(wanted, key=lambda s: (s != ".rodata", s)):
            record = placement(unit["source"], name, section, module, entries, claims, images, regions, layout, proofs)
            if record:
                proofs[section] = record
        yield name, verify(name, body, images, ordinary, entries, proofs)


def warning_groups(records):
    """Require independent callers for the same private warning flag, even with two anchors."""
    from .scout_scalars import independent
    groups = {}
    for item in records:
        groups.setdefault(tuple(item["references"][0]), []).append(item)
    for key, group in groups.items():
        if (not independent(group) or any(r["references"] != [key] for r in group)
                or any(len({r[side]["sha256"] for r in group}) < 2 for side in SIDES)):
            continue
        for record in group:
            yield record["symbol"], record


def warning_callers(unit, rows, tree, out, images, regions, layout, literals):
    from . import scout_scalars
    source = unit["source"]
    path, module, entries, claims, _ = read_unit(unit, tree, out)
    owner = Path(source).name
    section = ".data.unlikely"
    if section not in scout_scalars.storage_sections(path) or claims.files != {owner: 1}:
        return
    bodies = module.bodies()
    records = []
    for row in rows:
        name = row["symbol"]
        caller = scout_scalars.caller(name, row, owner, images, entries, claims, layout, module, bodies)
        if not caller:
            continue
        site, body = caller
        ordinary = corpus_locals.resolve(path, entries, targets(body), *images, [i.bases for i in images],
                                         regions, layout, function_literals=literals)
        missing = targets(body)-ordinary[0].keys()
        if len(missing) != 1 or next(iter(missing))[0] != section:
            continue
        proof = placement(source, name, section, module, entries, claims, images, regions, layout, {}, warnings=True)
        if not proof:
            continue
        result = verify(name, body, images, ordinary, entries, {section: proof})
        if result:
            records.append(dict(symbol=name, input=site, **result))
    yield from warning_groups(records)


def run(dev, spec, control):
    pins, units, jobs, context = load_control(dev, spec["primary"], spec["checkpoint"], control, spec["sources"])
    merged = merged_constants(spec.get("merged", []), units, **context)
    results = {}
    for source, rows in sorted(jobs.items()):
        if spec.get("warning_flags") is True:
            cp.require(not merged, "unrelated merged constants in warning proof")
            candidates = warning_callers(units[source], rows, **context)
        else:
            candidates = inspect(units[source], rows, merged=merged, **context)
        for name, record in candidates:
            if record:
                cp.require(name not in results, "duplicate section caller")
                results[name] = dict(source=source, **record)
    return dict(control=control, inputs=pins, units=units, matches=results)


def signature(report):
    """Only link addresses and peer text bases may differ across the two controls."""
    stable = {}
    for name, record in report["matches"].items():
        stable[name] = {k: v for k, v in record.items() if k not in ("linked", "sections")}
        # Same-unit callbacks must move by exactly the caller's link displacement.
        # Keep raw addresses in the proof and every stock field in the signature.
        local = []
        for key, label, details in record["locals"]:
            if details and "callback_entry" in details and tuple(key[:2]) == (".text", 0):
                callback = json.loads(details["callback_entry"])
                callback["linked_minus_caller_offset"] = callback.pop("linked")-record["linked"]["offset"]
                details = dict(details, callback_entry=callback)
            local.append((key, label, details))
        stable[name]["locals"] = local
        sections = stable[name]["sections"] = {}
        for sec, data in record.get("sections", {}).items():
            fields = sections[sec] = {k: v for k, v in data.items() if k != "linked"}
            if "peers" in fields:
                fields["peers"] = {k: v for k, v in fields["peers"].items() if k != "text_base"}
            if "bracket" in fields:
                fields["bracket"] = {k: v for k, v in fields["bracket"].items() if k != "linked"}
    return digest(json.dumps(stable, sort_keys=True).encode())


def paired(a, b, expected):
    cp.require(a["control"] != b["control"] and a["matches"] and signature(a) == signature(b) == expected
               and a["units"].keys() == b["units"].keys()
               and all(a["inputs"][k] == b["inputs"][k] for k in ("stock", "summary", "inventory"))
               and all(a["inputs"][k] != b["inputs"][k] for k in ("manifest", "objects", "image", "vmlinux")),
               "inconsistent section comparisons")
    for source, unit in a["units"].items():
        other = b["units"][source]
        cp.require(all(unit[k] == other[k] for k in ("source", "source_sha256", "object", "emitted_sha256"))
                   and all(unit[k] != other[k] for k in ("command_sha256", "object_sha256")),
                   f"insufficient independent evidence for {source}")
    offsets = {r["stock"]["offset"] for r in a["matches"].values()}
    cp.require(len(offsets) == len(a["matches"]), "aliased section callers")
    return a["matches"]


def replay(dev, spec, inputs, attachments):
    reports = []
    for control in spec["controls"]:
        report = run(dev, spec, control)
        filename = f"sections-{control}.json"
        attachments[filename] = json.dumps(report, sort_keys=True, indent=2)+"\n"
        inputs[filename] = digest(attachments[filename].encode())
        reports.append(report)
    return paired(*reports, spec["fingerprint"])

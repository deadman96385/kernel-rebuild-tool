"""Find private compiler constant objects independently of their ARM consumers."""
from hashlib import sha256
import re
import struct


def occurrences(data, text, lo, hi):
    at = data.find(text, lo, hi)
    while at >= 0:
        yield at
        at = data.find(text, at+1, hi)


def locate(image, bounds, buf, pointers):
    """Return the sole complete copy. Never derive an address from a caller."""
    lo, hi = (p-image.origin for p in bounds)
    if not 0 <= lo < hi <= len(image.data) or not buf or len(buf) > hi-lo:
        return
    expected = bytearray(buf)
    strings, labels = {}, []
    for offset, target in sorted(pointers.items()):
        if offset % 4 or not 0 <= offset <= len(buf)-4:
            return
        kind, value = target
        if kind == "string":
            strings[offset] = value+b"\0"
            labels.append((offset, "string", sha256(strings[offset]).hexdigest()))
        elif kind == "function":
            addresses = image.addresses.get(value, ())
            if len(addresses) != 1 or image.bases.get(value, ("",))[0] != "t":
                return
            address, = addresses
            if address % 4 or not image.origin <= address < image.origin+len(image.data):
                return
            struct.pack_into("<I", expected, offset, address)
            labels.append((offset, "function", value))
        else:
            return
    # With no string slots the complete materialized object is the search key.
    if not strings:
        pos = image.data.find(expected, lo, hi)
        if pos >= 0 and image.data.find(expected, pos+1, hi) < 0:
            return pos+image.origin, labels
        return
    # Search via the longest string and check every pointer in each possible table.
    field = max(strings, key=lambda p: len(strings[p]))
    found = None
    for i, address in enumerate(occurrences(image.data, strings[field], lo, hi)):
        if i >= 64:
            return  # a common string is too weak to bound the search
        pattern = struct.pack("<I", image.origin+address)
        for pos in occurrences(image.data, pattern, lo+field, hi):
            start = pos-field
            if start+len(buf) > hi or (image.origin+start) % 4:
                continue
            view = bytearray(image.data[start:start+len(buf)])
            for off, text in strings.items():
                dest = struct.unpack_from("<I", view, off)[0]-image.origin
                if not lo <= dest < hi or not image.data.startswith(text, dest, hi):
                    break
                view[off:off+4] = bytes(4)
            else:
                if view == expected:
                    if found is not None:
                        return
                    found = start+image.origin
    if found is not None:
        return found, labels


def function_literal(module, entries, target, images, regions):
    """Check a function-local Clang object by its complete relocated contents."""
    section, which, _ = target
    if (section != ".rodata" or which or section not in module.sections or section not in regions
            or len(images) != 2 or target not in entries):
        return
    label, size = entries[target]
    match = re.fullmatch(r"\.L([A-Za-z_]\w*)\.[A-Za-z_]\w*", label)
    if (not match or size <= 0 or sum(name == label for name, _ in entries.values()) != 1
            or any(im.addresses.get(label) for im in images)):
        return
    owner = match[1]
    locations = [sites for (_, name), sites in module.functions.items() if name == owner]
    if len(locations) != 1 or len(locations[0]) != 1:
        return
    proof = _complete(module, entries, target, images, regions)
    if proof:
        return dict(proof, owner=owner, method="unique function-local constant")


def resolve(module, entries, target, images, regions):
    section, which, start = target
    if (which or section not in (".rodata", ".rodata.cst16", ".rodata.cst32") or
            section not in module.sections or ".rodata" not in regions or len(images) != 2):
        return
    label, size = entries[target]
    if (not label.startswith((".Lswitch.table.", ".L__const.", ".L.str.")) or
            any(im.addresses.get(label) for im in images)):
        return
    return _complete(module, entries, target, images, regions)


def _complete(module, entries, target, images, regions, imports=False):
    section, _, start = target
    _, size = entries[target]
    buf, refs = module.sections[section]
    end = start+size
    if not 0 <= start < end <= len(buf):
        return
    if any(s == section and not i and p != start and p < end and p+n > start
           for (s, i, p), (_, n) in entries.items()):
        return
    pointers = {}
    for (site, kind), targets in refs.items():
        if site >= end or site+4 <= start:
            continue
        if kind != 2 or len(targets) != 1 or site % 4 or site < start or site+4 > end:
            return
        entry = targets[0]
        if entry[0] == "string":
            pointers[site-start] = entry
        elif imports and entry[0] == "external" and entry[2] == 0 and entry[1] in module.imports:
            pointers[site-start] = ("function", entry[1])
        elif entry in entries and entry[:2] == (".text", 0):
            name, extent = entries[entry]
            if module.functions.get((".text", name)) != [(entry[2], extent)]:
                return
            pointers[site-start] = ("function", name)
        else:
            return
    blob = buf[start:end]
    result = {}
    for im, key in zip(images, ("stock", "linked")):
        hit = locate(im, regions[".rodata"][key], blob, pointers)
        if not hit:
            return
        result[key] = hit[0]
        result["pointers"] = hit[1]
    return dict(**result, sha256=sha256(blob).hexdigest())


def named(module, entries, target, images, regions, layout, claims):
    """Prove a named read-only object when kallsyms spans other unnamed content.

    The ET_REL and vmlinux STT_OBJECT sizes must agree. Locate exactly one complete
    relocated copy per image and require the same following symbol and distance.
    No trailing bytes are added to the object or inferred from the caller.
    """
    from . import corpus_data, corpus_extents, corpus_owners, kernel_trial
    section, which, start = target
    name, size = entries[target]
    if (section != ".rodata" or which or len(images) != 2 or not name or name.startswith(".L")
            or size < 4 or section not in regions or section not in module.sections
            or not isinstance(layout, corpus_owners.Layout) or not isinstance(claims, corpus_owners.Claims)
            or target not in claims or claims[target][1:] != (name, size)):
        return
    owner = claims[target][0]
    if owner is not None and (claims.files[owner] != 1 or layout.files[owner] != 1):
        return
    linked = corpus_data.address(images[1], name)
    if linked is None or layout.owners.get((owner, name)) != [(section, linked, size)]:
        return
    pair = layout.get((section, linked))
    if not pair or pair[:2] != (name, size):
        return
    _, _, end, neighbor, length = pair
    distance = end-linked
    if distance <= size or not neighbor or neighbor.startswith(".L") or length <= 0:
        return
    sites = {}
    for im, key in zip(images, ("stock", "linked")):
        rule = corpus_extents.bounds(im, section, regions, key)
        pos = corpus_data.address(im, name)
        if not rule or pos is None:
            return
        output, kinds, lo, hi = rule
        kind, span = im.bases.get(name, (None, None))
        if (not kind or kind not in kinds or output != section or span != distance
                or not lo <= pos < pos+distance+length <= hi
                or not corpus_extents.successor(im, neighbor, pos+distance, kind, length,
                                               layout, output, end)):
            return
        sites[key] = pos
    proof = _complete(module, entries, target, images, regions, imports=True)
    if not proof or any(proof[key] != value for key, value in sites.items()):
        return
    meta = dict(tables={name: size}, external_callbacks=sorted(module.imports))
    for im in images:
        result = kernel_trial.compare_tables(module, entries, meta, im.data, im.origin, im.addresses)
        if result[name]["status"] != "agree":
            return
    return dict(**proof, owner=owner, next_object=neighbor, next_distance=distance, next_size=length)


def anchored(module, entries, target, images, regions, layout, claims):
    """Place a hidden constant from two named members of one input .rodata section.

    Require independent ownership, identical relative positions, and the entire
    unrelocated interval between the surrounding kallsyms starts in both images,
    clipped to the ET_REL input section. Exclude the named neighbors themselves.
    """
    from . import corpus_data, corpus_extents, corpus_owners
    section, which, start = target
    name, size = entries[target]
    if (section != ".rodata" or which or section not in module.sections or section not in regions
            or not isinstance(layout, corpus_owners.Layout) or not isinstance(claims, corpus_owners.Claims)
            or not name.startswith((".L.str", ".L__const.", ".Lswitch.table."))
            or len(images) != 2 or any(im.addresses.get(name) for im in images)):
        return
    buf, refs = module.sections[section]
    owner, label, length = claims.get(target, (None, None, None))
    if (not owner or claims.files[owner] != 1 or (label, length) != (name, size)
            or not 0 <= start < start+size <= len(buf)):
        return
    positions, anchors = set(), []
    for loc, (other, extent) in sorted(entries.items()):
        sec, idx, offset = loc
        if sec != section or idx or loc == target:
            continue
        if offset < start+size and offset+extent > start:
            return
        if (not other or other.startswith(".L") or extent <= 0
                or not all(other in im.bases for im in images)):
            continue
        seen = claims.get(loc)
        if not seen or seen[0] not in (owner, None) or seen[1:] != (other, extent):
            return
        stock, linked = [corpus_data.address(im, other) for im in images]
        if (stock is None or linked is None or not 0 <= offset < offset+extent <= len(buf)
                or layout.owners.get((seen[0], other)) != [(section, linked, extent)]
                or layout.get((section, linked), ())[:2] != (other, extent)):
            return
        for im, pos, key in zip(images, (stock, linked), ("stock", "linked")):
            _, allowed, lo, hi = corpus_extents.bounds(im, section, regions, key)
            kind, span = im.bases[other]
            if kind not in allowed or span < extent or not lo <= pos < pos+extent <= hi:
                return
        positions.add((stock-offset, linked-offset))
        anchors.append((offset, other, extent, seen[0]))
    if len(positions) != 1 or len(anchors) < 2 or not any(a[3] for a in anchors):
        return
    stock, linked = positions.pop()
    # Bracket the literal even at an input section boundary. For a leading
    # literal the previous symbol may belong to a different input file.
    nearby = [a for a in anchors if a[0] < start]
    if nearby:
        before = linked+nearby[-1][0]
    else:
        before = layout.previous.get((section, linked+anchors[0][0]))
    pair = layout.get((section, before))
    if not pair:
        return
    first, extent, after, last, length = pair
    left, right = max(0, before+extent-linked), min(len(buf), after-linked)
    if (not left <= start < start+size <= right or not first or not last
            or first.startswith(".L") or last.startswith(".L")
            or any(p < right and p+4 > left for p, _ in refs)):
        return
    for im, base, key in zip(images, (stock, linked), ("stock", "linked")):
        _, allowed, lo, hi = corpus_extents.bounds(im, section, regions, key)
        a, b = base+before-linked, base+after-linked
        kind, distance = im.bases.get(first, (None, 0))
        if (not kind or kind not in allowed or distance != after-before
                or not lo <= a < b < b+length <= hi or corpus_data.address(im, first) != a
                or not corpus_extents.successor(im, last, b, kind, length, layout, section, after)
                or im.data[base+left-im.origin:base+right-im.origin] != buf[left:right]):
            return
    return dict(method="same input read-only interval", owner=owner, stock=stock+start, linked=linked+start,
                anchors=anchors, first=first, last=last, interval=[left, right],
                sha256=sha256(buf[left:right]).hexdigest())

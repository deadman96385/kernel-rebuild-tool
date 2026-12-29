"""Distinguish ELF object sizes from distances between adjacent kallsyms names."""
from collections import Counter, defaultdict
import struct

from elftools.elf.elffile import ELFFile

from . import corpus_data, corpus_owners


def symbols(path):
    """Index unique adjacent STT_OBJECTs in allocated ARM output data sections."""
    if not path.is_file():
        return {}
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        if (elf["e_machine"] != "EM_ARM" or not elf.little_endian or elf.elfclass != 32 or
                elf["e_type"] != "ET_EXEC"):
            return {}
        sections = list(elf.iter_sections())
        counts = Counter(section.name for section in sections)
        groups = defaultdict(list)
        table = elf.get_section_by_name(".symtab")
        if not table or table["sh_entsize"] != 16:
            return {}
        strings = sections[table["sh_link"]].data()
        result = corpus_owners.Layout()
        file = None
        for offset, pos, size, info, _, index in struct.iter_unpack("<IIIBBH", table.data()):
            if info == 4:
                file = strings[offset:strings.index(0, offset)].decode("utf-8", "replace")
                result.files[file] += 1
                continue
            if info & 15 == 2 and size and 0 < index < len(sections):
                section = sections[index]
                result.starts[section.name, pos] += 1
                start = section["sh_addr"]
                if (info in (2, 18) and (file or info == 18) and counts[section.name] == 1
                        and section["sh_type"] == "SHT_PROGBITS" and section["sh_flags"] & 6 == 6
                        and start <= pos < pos+size <= start+section["sh_size"]):
                    name = strings[offset:strings.index(0, offset)].decode("utf-8", "replace")
                    result.functions[file if info == 2 else None, name].append((section.name, pos, size))
                    if info == 2:
                        result.file_blocks[section.name, pos] = result.files[file]
                continue
            if info & 15 != 1 or not size or not 0 < index < len(sections):
                continue
            section = sections[index]
            if counts[section.name] != 1 or section["sh_flags"] & 6 != 2:
                continue
            kind = "SHT_NOBITS" if section.name == ".bss" else "SHT_PROGBITS"
            start = section["sh_addr"]
            if section["sh_type"] != kind or not start <= pos < pos+size <= start+section["sh_size"]:
                continue
            name = strings[offset:strings.index(0, offset)].decode("utf-8", "replace")
            groups[section.name].append((pos, name, size))
            result.add(file, name, section.name, pos, size, info)
    for section, items in groups.items():
        items.sort()
        high = 0
        for (pos, name, size), (end, after, length) in zip(items, items[1:]):
            if high <= pos and pos+size <= end:
                result[section, pos] = (name, size, end, after, length)
                result.previous[section, end] = pos
            high = max(high, pos+size)
    return result


def successor(image, label, pos, kind, size, layout, output, linked_pos):
    """Bind a repeated next label only at the already established boundary.

    No ordinal pairing or global address-map changes. Require a second ELF
    extent for that exact site, plus its own unaliased kallsyms extent.
    """
    if corpus_data.address(image, label) == pos:
        letter, span = image.bases.get(label, (None, 0))
        return letter == kind and span >= size
    addresses = image.addresses.get(label, ())
    record = layout.get((output, linked_pos))
    if (len(addresses) < 2 or pos not in addresses or not record
            or record[:2] != (label, size) or record[2]-linked_pos < size):
        return False
    return image.repeated_sites.get((label, pos)) == (kind, record[2]-linked_pos)


def adjacent(module, entries, target, images, regions, layout):
    """Prove the named neighbors in both images and both input/output ELF layouts.

    Require the entire inter-object interval to be accounted for. No extra bytes
    are added to an object. The caller must still verify its initialized contents.
    """
    section, which, offset = target
    if which or len(images) != 2 or section not in module.sections:
        return
    name, size = entries[target]
    left, right = images
    expected = left.bases.get(name)
    if not expected or size <= 0 or expected[1] <= size:
        return
    distance = expected[1]
    following = entries.get((section, 0, offset+distance))
    if not following or not following[0] or following[0].startswith(".L") or following[1] <= 0:
        return
    if section == ".bss":
        output, kinds = ".bss", ("b", "b")
    elif section in regions and section in corpus_data.REGIONS:
        output = regions[section]["output"]
        kinds = corpus_data.REGIONS[section][3], regions[section]["linked_type"]
    else:
        return
    data, refs = module.sections[section]
    end = offset+distance
    if offset < 0 or any(s == section and not i and p != offset and p < end and p+n > offset
                         for (s, i, p), (_, n) in entries.items()):
        return
    if section == ".bss":
        if data or end+following[1] > refs.get(("size", 0), 0):
            return
    elif (end+following[1] > len(data) or
          any(p < end and p+4 > offset+size for p, _ in refs)):
        return
    linked_pos = corpus_data.address(right, name)
    if linked_pos is None:
        return
    for image, key, kind in zip(images, ("stock", "linked"), kinds):
        pos = corpus_data.address(image, name)
        if (pos is None or image.bases.get(name) != (kind, distance)
                or not successor(image, following[0], pos+distance, kind, following[1],
                                 layout, output, linked_pos+distance)):
            return
        if section != ".bss":
            lo, hi = regions[section][key]
            at = pos-image.origin
            if (not lo <= pos < pos+distance+following[1] <= hi or
                    image.data[at+size:at+distance] != data[offset+size:end]):
                return
        if key == "linked" and layout.get((output, pos)) != (name, size, pos+distance, *following):
            return
    return dict(next_object=following[0], next_offset=end)


def bss_labels(table, length):
    """Keep only a contiguous run of B/b labels beyond the initialized image."""
    names = []
    for offset, kind, name in table:
        if offset < length:
            continue
        if kind not in "Bb":
            break
        names.append(name)
    return names


def bss_window(images, layout):
    """Bracket the common NOBITS interior when stock lacks linker boundary labels."""
    stock, linked = images
    if any(stock.addresses.get(n) for n in ("__bss_start", "__bss_stop")):
        return
    shared = set(linked.bss_labels)
    matches = []
    for name in stock.bss_labels:
        if name not in shared or name.startswith(".L"):
            continue
        a, b = (corpus_data.address(im, name) for im in images)
        record = layout.get((".bss", b))
        if not record or record[0] != name or a is None:
            continue
        if all(im.bases.get(name) == ("b", record[1]) for im in images):
            matches.append((name, a, b))
    if len(matches) < 2:
        return
    first, start, base = matches[0]
    last, stop, end = matches[-1]
    if start < stop and base < end:
        return dict(first=first, last=last, output=".bss", stock=(start, stop),
                    linked=(base, end), kind="named NOBITS interior")


def bounds(image, section, regions, key):
    if section == ".bss":
        lo, hi = (corpus_data.address(image, s) for s in ("__bss_start", "__bss_stop"))
        if lo is not None and hi is not None and image.origin <= lo < hi:
            return ".bss", "b", lo, hi
        if key == "stock" and ".bss" in regions:
            return ".bss", "b", *regions[".bss"][key]
    elif section in regions and section in corpus_data.REGIONS:
        region = regions[section]
        kinds = corpus_data.REGIONS[section][3] if key == "stock" else region["linked_type"]
        return region["output"], kinds, *region[key]


def terminal(module, entries, target, images, regions, layout):
    """Verify an input section's final object and its next linked neighbor.

    The gap is outside the input object. Never extend its size or synthesize bytes.
    """
    section, which, offset = target
    if which or offset < 0 or len(images) != 2 or section not in module.sections:
        return
    name, size = entries[target]
    buf, relocs = module.sections[section]
    if size <= 0 or offset+size != (relocs.get(("size", 0)) if section == ".bss" else len(buf)):
        return
    if section == ".bss" and buf:
        return
    if any(s == section and not i and p != offset and p+n > offset
           for (s, i, p), (_, n) in entries.items()):
        return
    linked = images[1]
    region = bounds(linked, section, regions, "linked")
    if not region:
        return
    pos = corpus_data.address(linked, name)
    pair = layout.get((region[0], pos))
    if not pair or pair[:2] != (name, size):
        return
    _, _, end, neighbor, length = pair
    distance = end-pos
    if not neighbor or neighbor.startswith(".L") or distance <= size or length <= 0:
        return
    for image, key in zip(images, ("stock", "linked")):
        rule = bounds(image, section, regions, key)
        start = corpus_data.address(image, name)
        if not rule or start is None:
            return
        _, kinds, lo, hi = rule
        after = start+distance
        kind, extent = image.bases.get(name, (None, 0))
        if (not kind or kind not in kinds or extent != distance
                or not lo <= start < after < after+length <= hi
                or not successor(image, neighbor, after, kind, length, layout, region[0], end)):
            return
        if section != ".bss":
            gap = image.data[start+size-image.origin:after-image.origin]
            if len(gap) != distance-size or any(gap):
                return
    return dict(next_object=neighbor, next_distance=distance, next_size=length)


def repeated(module, entries, target, images, regions, layout):
    """Identify a repeated private label by an adjoining unique object in the same input.

    Look up each pair independently in both images. A pair must be contiguous,
    unaliased and have the exact input sizes at both sites. No caller is inspected.
    """
    section, which, offset = target
    if which or offset < 0 or len(images) != 2 or section not in module.sections:
        return
    name, size = entries[target]
    if (not name or name.startswith(".L") or size <= 0 or
            not any(len(im.addresses.get(name, ())) > 1 for im in images)):
        return
    buf, refs = module.sections[section]
    length = refs.get(("size", 0), 0) if section == ".bss" else len(buf)
    if offset+size > length or section == ".bss" and buf:
        return
    # Resolve initialized scalar objects only. Pointer-bearing objects require
    # their own relocation evidence and stay on the ordinary table path.
    if section != ".bss" and any(p < offset+size and p+4 > offset for p, _ in refs):
        return
    neighbors = []
    for (s, i, p), (label, extent) in entries.items():
        if s != section or i or p == offset:
            continue
        if p < offset+size and p+extent > offset:
            return
        if (p+extent == offset or offset+size == p) and label and not label.startswith(".L"):
            if 0 <= p < p+extent <= length and all(label in im.bases for im in images):
                neighbors.append((p, label, extent))
    if not neighbors:
        return
    result = dict(anchors=[dict(name=n, delta=p-offset, size=l) for p, n, l in sorted(neighbors)])
    for image, key in zip(images, ("stock", "linked")):
        rule = bounds(image, section, regions, key)
        if not rule:
            return
        output, kinds, lo, hi = rule
        positions = set()
        for p, label, extent in neighbors:
            anchor = corpus_data.address(image, label)
            if anchor is None:
                return
            kind, distance = image.bases[label]
            if (kind not in kinds or distance != extent or not lo <= anchor < anchor+extent <= hi
                    or key == "linked" and layout.get((output, anchor), ())[:2] != (label, extent)):
                return
            pos = anchor+offset-p
            site = image.repeated_sites.get((name, pos), image.bases.get(name))
            if (pos not in image.addresses.get(name, ()) or site != (kind, size)
                    or not lo <= pos < pos+size <= hi
                    or key == "linked" and layout.get((output, pos), ())[:2] != (name, size)):
                return
            positions.add(pos)
        if len(positions) != 1:
            return
        pos, = positions
        if section != ".bss" and image.data[pos-image.origin:pos-image.origin+size] != buf[offset:offset+size]:
            return
        result[key] = pos
    return result

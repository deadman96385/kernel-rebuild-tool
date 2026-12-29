"""Disambiguate named data from ELF ownership and two-sided symbol neighborhoods."""
from collections import ChainMap, Counter, defaultdict
from copy import copy
import struct

from elftools.elf.elffile import ELFFile

from . import corpus_data, kernel_trial

TEXT = {".text": ("_stext", "_etext"), ".init.text": ("_sinittext", "_einittext")}


class Layout(dict):
    """Adjacent output objects with an independent index of ELF source ownership."""

    def __init__(self):
        super().__init__()
        self.files = Counter()
        self.owners = defaultdict(list)
        self.previous = {}
        self.functions = defaultdict(list)
        self.starts = Counter()
        self.file_blocks = {}
        self.data_blocks = defaultdict(list)

    def add(self, file, name, section, address, size, info):
        if info == 1 and file:  # STB_LOCAL, STT_OBJECT
            self.owners[file, name].append((section, address, size))
            self.data_blocks[file, self.files[file], name].append((section, address, size))
        elif info == 17:  # STB_GLOBAL, STT_OBJECT
            self.owners[None, name].append((section, address, size))


class Claims(dict):
    """Keep ET_REL file multiplicity separate from its named entries."""

    def __init__(self):
        super().__init__()
        self.files = Counter()


def inputs(path):
    """Read ownership from the symbols, without guessing from a build filename."""
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        if (elf.elfclass != 32 or not elf.little_endian or elf["e_machine"] != "EM_ARM"
                or elf["e_type"] != "ET_REL"):
            return {}
        sections = list(elf.iter_sections())
        table = elf.get_section_by_name(".symtab")
        if not table or table["sh_entsize"] != 16:
            return {}
        strings = sections[table["sh_link"]].data()
        owner = None
        result = Claims()
        for offset, pos, size, info, _, index in struct.iter_unpack("<IIIBBH", table.data()):
            if info not in (1, 2, 4, 17, 18):
                continue
            name = strings[offset:strings.index(0, offset)].decode("utf-8", "replace")
            if info == 4:
                owner = name
                result.files[name] += 1
            elif 0 < index < len(sections) and size:
                if info in (1, 2) and not owner:
                    continue
                result[sections[index].name, 0, pos] = (owner if info in (1, 2) else None, name, size)
        return result


def interval(layout, output, pos, images):
    """Walk to unique anchors in each direction without crossing a repeated target."""
    def unique(name):
        return all(name in im.bases for im in images)

    key = (output, pos)
    if key not in layout:
        return
    target = layout[key][0]
    left, right = [], []
    for direction, part in ((-1, left), (1, right)):
        at = pos
        while True:
            key = (output, at)
            at = layout.previous.get(key) if direction == -1 else layout[key][2]
            record = layout.get((output, at))
            if not record or (at-pos)*direction <= 0:
                return
            name, size, end, _, _ = record
            if not name or name == target or name.startswith(".L") or not 0 < size <= end-at:
                return
            if part and (at-part[-1])*direction <= 0:
                return
            part.append(at)
            if unique(name):
                break
    return [*reversed(left), pos, *right]


def placement(owner, name, size, images, region, layout, *, block=None):
    """Find the linked instance by owner and the stock instance by both neighbors."""
    output, kinds, ranges = region
    if block is None:
        if owner is not None and layout.files[owner] != 1:
            return
        sites = layout.owners.get((owner, name), ())
    else:
        if owner is None or not 0 < block <= layout.files[owner]:
            return
        sites = layout.data_blocks.get((owner, block, name), ())
    if len(sites) != 1:
        return
    section, pos, extent = sites[0]
    if section != output or extent != size or layout.get((output, pos), ())[:2] != (name, size):
        return
    addresses = interval(layout, output, pos, images)
    if not addresses:
        return
    first, last = addresses[0], addresses[-1]
    left, right = [layout[output, p][0] for p in (first, last)]
    proof = dict(owner=owner, first=left, last=right, distances=[pos-first, last-pos],
                 sequence=[layout[output, p][0] for p in addresses])
    for im, tag, allowed, (lo, hi) in zip(images, ("stock", "linked"), kinds, ranges):
        a, b = corpus_data.address(im, left), corpus_data.address(im, right)
        if a is None or b is None or b-a != last-first or (tag == "linked" and a != first):
            return
        delta = a-first
        for at in addresses:
            label, length, end, _, _ = layout[output, at]
            here = at+delta
            if not lo <= here < here+length <= hi or here not in im.addresses.get(label, ()):
                return
            kind, distance = im.repeated_sites.get((label, here), im.bases.get(label, (None, 0)))
            if not kind or kind not in allowed or distance != end-at or distance < length:
                return
            if at != last and output != ".bss" and distance > length:
                off = here-im.origin
                gap = im.data[off+length:off+distance]
                if len(gap) != distance-length or any(gap):
                    return
        proof[tag] = pos+delta
    return proof


def verify(module, entries, target, images, regions, layout, claims, *, block=None):
    """Require the full target, including all relocations, at the independently found sites."""
    from .corpus_extents import bounds
    section, which, offset = target
    name, size = entries[target]
    if (which or offset < 0 or size <= 0 or name.startswith(".L") or section not in module.sections
            or target not in claims or claims[target][1:] != (name, size) or len(images) != 2):
        return
    owner = claims[target][0]
    rules = [bounds(im, section, regions, key) for im, key in zip(images, ("stock", "linked"))]
    if not all(rules) or rules[0][0] != rules[1][0]:
        return
    region = rules[0][0], [r[1] for r in rules], [r[2:] for r in rules]
    proof = placement(owner, name, size, images, region, layout, block=block)
    if not proof:
        return
    raw, refs = module.sections[section]
    if any(s == section and not i and p != offset and p < offset+size and p+n > offset
           for (s, i, p), (_, n) in entries.items()):
        return
    if section == ".bss":
        if not raw and offset+size <= refs.get(("size", 0), 0):
            return proof
        return
    if offset+size > len(raw):
        return
    for (p, kind), targets in refs.items():
        if p >= offset+size or p+4 <= offset:
            continue
        if (p < offset or p+4 > offset+size or (p-offset) % 4 or kind != 2 or len(targets) != 1
                or targets[0][:2] == ("external", name)):
            return
    meta = dict(tables={name: size}, external_callbacks=sorted(module.imports))
    for im, tag in zip(images, ("stock", "linked")):
        scoped = copy(im)
        scoped.addresses = ChainMap({name: {proof[tag]}}, im.addresses)
        view, fields = corpus_data.relocate_self(module, entries, {name}, scoped)
        verdict = kernel_trial.compare_tables(view, entries, meta, im.data, im.origin, scoped.addresses)[name]
        if verdict["status"] != "agree":
            return
        proof[tag+"_self"] = sorted(fields.get(name, []))
    if proof["stock_self"] == proof["linked_self"]:
        return proof


def co_owned(module, entries, target, layout, claims, base):
    """Identify a repeated STT_FILE by local functions in one linked symbol block.

    Exact section-relative displacements, sizes, unique entries, and two other
    names must agree. This only proves the owner in the linked ELF. The stock
    entry still needs both neighbors and the first instruction.
    """
    owner, name, size = claims[target]
    section, _, offset = target
    block = layout.file_blocks.get((section, base))
    if (not isinstance(claims, Claims) or claims.files[owner] != 1 or not block
            or not 1 <= block <= layout.files[owner] or base < offset):
        return
    siblings = []
    high = 0
    for loc, (file, label, length) in sorted(claims.items()):
        sec, which, pos = loc
        if file != owner or sec != section or which or (sec, label) not in module.functions:
            continue
        if (not label or length < 4 or pos % 4 or length % 4 or pos < high or
                pos+length > len(module.sections[sec][0]) or
                module.functions[sec, label] != [(pos, length)]):
            return
        high = pos+length
        if loc == target:
            continue
        linked = base + pos - offset
        if (layout.starts[sec, linked] != 1 or layout.file_blocks.get((sec, linked)) != block
                or (sec, linked, length) not in layout.functions.get((owner, label), ())):
            return
        if (entries.get(loc) == (label, length) and len(layout.functions[owner, label]) == 1
                and label != name and not label.startswith(".L")):
            siblings.append((label, pos-offset, length))
    if len({name for name, _, _ in siblings}) >= 2:
        return sorted(siblings, key=lambda item: abs(item[1]))[:2]


def entry(module, entries, target, images, layout, claims):
    """Prove a pointer to byte zero of a callback. Never credit the callback body."""
    section, which, offset = target
    name, size = entries[target]
    if (section not in TEXT or which or offset < 0 or offset % 4 or size < 4 or size % 4
            or not name or name.startswith(".L") or target not in claims or len(images) != 2
            or claims[target][1:] != (name, size) or module.functions.get((section, name)) != [(offset, size)]):
        return
    owner = claims[target][0]
    sites = layout.functions.get((owner, name), ())
    if len(sites) != 1:
        return
    peers = None
    if owner is not None and layout.files[owner] != 1:
        peers = co_owned(module, entries, target, layout, claims, sites[0][1])
        if not peers:
            return
    code, refs = module.sections[section]
    if offset+size > len(code) or any(offset <= p < offset+4 for p, _ in refs):
        return
    sec, base, length = sites[0]
    if sec != section or length != size or layout.starts[section, base] != 1:
        return
    head = code[offset:offset+4]
    matches = []
    for im in images:
        lo, hi = [corpus_data.address(im, label) for label in TEXT[section]]
        if lo is None or hi is None or not im.origin <= lo < hi <= im.origin+len(im.data):
            return
        viable = []
        for pos in im.addresses.get(name, ()):
            kind, span = im.repeated_sites.get((name, pos), im.bases.get(name, (None, 0)))
            at = pos-im.origin
            if kind != "t" or pos % 4 or span % 4 or span < 4 or not lo <= pos < pos+span < hi:
                continue
            previous = im.text_before.get(pos)
            successor = im.rows.get(at+span, {}).get("symbol")
            if (not previous or not successor or im.bases.get(successor, (None,))[0] != "t"
                    or im.data[at:at+4] != head):
                continue
            viable.append((previous, successor, pos, span))
        matches.append(viable)
    linked = [r for r in matches[1] if r[2:] == (base, size)]
    if len(linked) != 1:
        return
    stock = [r for r in matches[0] if r[:2] == linked[0][:2]]
    if len(stock) != 1:
        return
    previous, successor, start, extent = stock[0]
    return dict(owner=owner, previous=previous, successor=successor, stock=start, linked=base,
                stock_extent=extent, linked_extent=size, scope="entry address only",
                **({"owner_peers": peers} if peers else {}))

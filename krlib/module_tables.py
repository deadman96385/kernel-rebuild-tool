"""Proofs for initialized objects referenced by independently linked ARM modules."""
from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import sha256
import re


def data_site(index, ref):
    """Locate one sized data symbol, rejecting aliases and overlapping ranges."""
    section, which, pos = ref
    if which or section not in index.data_sections:
        return
    item = index.identity(section, pos)
    if not item:
        return index.locals.object(section, pos)
    name, size, delta = item
    base = pos-delta
    if (not name or index.entries.get((section, 0, base)) != (name, size) or
            sum(start < base+size and end > base for start, end in index.data_ranges[section]) != 1):
        return
    return name, size, delta


def contents(index, section, start, size):
    """Return the normalized bytes and every intersecting relocation, relative to the object."""
    data, refs = index.module.sections[section]
    end = start+size
    if start < 0 or size <= 0:
        return
    if not data:
        if end <= refs.get(("size", 0), 0):
            return "zero-filled", {}
        return
    if end > len(data):
        return
    slots = {}
    for (pos, kind), targets in refs.items():
        if pos >= end or pos+4 <= start:
            continue
        if kind != 2 or pos % 4 or len(targets) != 1 or pos < start or pos+4 > end:
            return
        slots[pos-start] = targets[0]
    return sha256(data[start:end]).hexdigest(), slots


def callback(index, section, pos):
    marks = index.positions[section]
    i = bisect_right(marks, pos)-1
    if pos % 4 == 0 and i >= 0 and index.marks[section][marks[i]] == {"$a"}:
        return index.branch(section, pos)


def private_children(index, sites):
    """Find callbacks unique at a given slot among every same-named sibling."""
    anchors = []
    for section, base, length in sites:
        value = contents(index, section, base, length)
        if not value:
            return
        for off, target in value[1].items():
            if target[0] in index.exec and target[1] == 0:
                label = callback(index, target[0], target[2])
                if label:
                    anchors.append((base, off, label))
    counts = Counter((off, label) for _, off, label in anchors)
    for base, off, label in sorted(anchors):
        if counts[off, label] == 1:
            yield base, off, label


def compiler_leaves(index, by_site, by_name, children, constants):
    """Identify numbered Clang switch tables and slot-owned C compound literals."""
    switches, literals = defaultdict(list), {}
    for (section, start, size), labels in by_site.items():
        if section not in index.data_sections or len(labels) != 1:
            continue
        (binding, name), = labels
        switch = re.fullmatch(r"(\.Lswitch\.table\.([A-Za-z_]\w*))(?:\.\d+)?", name, re.ASCII)
        if ((not switch and not re.fullmatch(r"\.compoundliteral(?:\.\d+)?", name))
                or binding != "STB_LOCAL" or index.data_sections[section][0] != "SHT_PROGBITS"):
            continue
        value = contents(index, section, start, size)
        if not value or value[1] or value[0] == "zero-filled":
            continue
        if switch:
            if section.startswith(".rodata") and not index.data_sections[section][1] & 1:
                switches[section, switch[1], size, value[0]].append((start, name))
        elif section == ".data" or section.startswith(".rodata"):
            literals[section, start] = size

    def isolated(section, start, size):
        return sum(lo < start+size and start < hi for lo, hi in index.data_ranges[section]) == 1

    for (section, label, size, digest), sites in switches.items():
        if len(sites) != 1:
            continue
        start, name = sites[0]
        key = f"{label}@{section}:{size}:{digest}"
        if (key not in by_name and isolated(section, start, size)
                and index.entries.get((section, 0, start)) == (name, size)):
            constants[section, start] = key, size, name
    if not literals:
        return
    # A writable literal is identified by its sole incoming pointer in a named
    # parent, never by the compiler's numeric suffix or a content search.
    incoming = defaultdict(list)
    for src, (data, refs) in index.module.sections.items():
        if not data:
            continue
        for (at, kind), targets in refs.items():
            for target in targets:
                if (len(target) == 3 and target[1] == 0 and target[0] in index.data_sections
                        and isinstance(target[2], int)):
                    incoming[target[0], target[2]].append((src, at, kind, len(targets)))
    positions = defaultdict(list)
    for section, pos in sorted(incoming):
        positions[section].append(pos)
    for (section, start), size in literals.items():
        edges = incoming.get((section, start), [])
        if len(edges) != 1 or not isolated(section, start, size):
            continue
        sites = positions[section]
        following = bisect_right(sites, start)
        if following < len(sites) and sites[following] < start+size:
            continue
        src, at, kind, count = edges[0]
        if kind != 2 or count != 1 or at % 4 or src not in index.data_sections:
            continue
        owner = index.identity(src, at)
        if not owner:
            continue
        parent, length, slot = owner
        key = f".compoundliteral@{src}:{parent}+{slot}"
        if (not re.fullmatch(r"[A-Za-z_]\w*", parent, re.ASCII) or key in by_name or slot+4 > length
                or len(by_name[parent]) != 1 or not isolated(src, at-slot, length)):
            continue
        children[section, start] = key, size, dict(parent=parent, parent_section=src, slot=slot)


def table_identities(index, sections, symbols):
    """Supplement layout() with checked aliases, callbacks and compiler-owned data."""
    by_site, by_name = defaultdict(list), defaultdict(list)
    for sym in symbols:
        idx = sym["st_shndx"]
        if not isinstance(idx, int) or not sym["st_size"] or sym["st_info"]["type"] != "STT_OBJECT":
            continue
        site = sections[idx].name, sym["st_value"], sym["st_size"]
        by_name[sym.name].append(site)
        by_site[site].append((sym["st_info"]["bind"], sym.name))

    def isolated(section, start, size, count):
        return sum(lo < start+size and start < hi for lo, hi in index.data_ranges[section]) == count

    children, constants = {}, {}
    for name, sites in by_name.items():
        section, start, size = sites[0]
        if not name or section not in index.data_sections or index.data_sections[section][1] & 1:
            continue
        labels = by_site[sites[0]]
        if ("STB_LOCAL", name) not in labels:
            continue
        if len(labels) == 2 and len(sites) == 1:
            # MODULE_DEVICE_TABLE emits a global alias for the private array.
            binding, alias = min(labels)
            if (binding == "STB_GLOBAL" and len(by_name[alias]) == 1
                    and re.fullmatch(r"__mod_[A-Za-z0-9]+__"+re.escape(name)+"_device_table", alias)
                    and isolated(section, start, size, 2)):
                children[section, start] = (alias, size, dict(local=name, alias=alias))
        elif len(labels) == 1 and len(sites) > 1:
            if any(site[0] != section or site[2] != size or by_site[site] != labels
                   or not isolated(*site, 1) for site in sites):
                continue
            for base, off, label in private_children(index, sites):
                key = f"{name}@{section}+{base}:{label}"
                if key not in by_name:
                    proof = dict(local=name, callback=label, offset=off, siblings=len(sites))
                    children.setdefault((section, base), (key, size, proof))
        elif len(labels) == 1 and section.startswith(".rodata"):
            # Clang changed .Lfunction.variable into .L__const.function.variable.
            match = re.fullmatch(r"\.L(?:__const\.)?([A-Za-z_]\w*\.[A-Za-z_]\w*)", name, re.ASCII)
            if not match:
                continue
            plain, tagged = ".L"+match[1], ".L__const."+match[1]
            if ((tagged if name == plain else plain) not in by_name
                    and index.entries.get((section, 0, start)) == (name, size)
                    and isolated(section, start, size, 1)):
                constants[section, start] = plain, size, name
    compiler_leaves(index, by_site, by_name, children, constants)
    return children, constants


class Tables:
    """Resolve complete connected data sets. Never cache a partially checked cycle."""
    def __init__(self, stock, trial):
        self.a, self.b = stock, trial
        self.records = {}

    def pair(self, left, right):
        section = left[0]
        if section != right[0] or section not in self.a.data_sections or section not in self.b.data_sections:
            return
        if self.a.data_sections[section] != self.b.data_sections[section]:
            return
        identity = data_site(self.a, left)
        if identity and identity == data_site(self.b, right):
            name, size, delta = identity
            return name, section, size, left[2]-delta, right[2]-delta, delta

    def pointer(self, left, right, pending, parent=None):
        if left[0] != right[0]:
            return
        section = left[0]
        if section == "string" and left == right:
            return dict(string_sha256=sha256(left[1]+b"\0").hexdigest())
        if section == "external" and left == right and left[1] and left[2] == 0:
            return dict(external=left[1])
        if left == right == ("module", "__this_module", 0):
            return dict(module=left[1])
        if left[1] != 0 or right[1] != 0:
            return
        if section in self.a.exec and section in self.b.exec:
            label = callback(self.a, section, left[2])
            if label and label == callback(self.b, section, right[2]):
                return dict(callback=label, section=section, stock=left[2], trial=right[2])
            return
        child = self.pair(left, right)
        if (not child and section in self.a.data_sections and
                self.a.data_sections[section] == self.b.data_sections.get(section)):
            extra = self.a.children.get((section, left[2]))
            if extra and extra == self.b.children.get((section, right[2])):
                proof = extra[2]
                if "parent" in proof and (proof["parent"], proof["parent_section"], proof["slot"]) != parent:
                    return
                child = extra[0], section, extra[1], left[2], right[2], 0
        if child:
            pending.append(child)
            return dict(object=child[0], displacement=child[-1])

    def prove(self, left, right, caller=None):
        root = self.pair(left, right)
        identity = None
        if not root and left[:2] == right[:2] and left[1] == 0:
            section = left[0]
            a = self.a.constants.get((section, left[2]))
            b = self.b.constants.get((section, right[2]))
            if (a and b and a[:2] == b[:2] and a[2] != b[2]
                    and self.a.data_sections[section] == self.b.data_sections[section]):
                if a[0].startswith(".Lswitch.table.") and a[0].split("@")[0] != ".Lswitch.table."+str(caller):
                    return
                root = a[0], section, a[1], left[2], right[2], 0
                identity = dict(stock_label=a[2], trial_label=b[2])
        if not root or root[-1]:
            return
        pending, checked = [root], {}
        while pending:
            name, section, size, old, new, _ = pending.pop()
            prior = checked.get(name) or self.records.get(name)
            if prior:
                if (prior["section"], prior["stock"], prior["trial"], prior["size"]) != (section, old, new, size):
                    return
                continue
            a = contents(self.a, section, old, size)
            b = contents(self.b, section, new, size)
            if not a or not b or a[0] != b[0] or a[1].keys() != b[1].keys():
                return
            slots = []
            for offset, dest in sorted(a[1].items()):
                link = self.pointer(dest, b[1][offset], pending, (name, section, offset))
                if not link:
                    return
                slots.append(dict(offset=offset, **link))
            checked[name] = dict(section=section, stock=old, trial=new, size=size,
                                 normalized=a[0], pointers=slots)
            if (section, old) in self.a.children:
                checked[name]["identity"] = self.a.children[section, old][2]
            elif name == root[0] and identity:
                checked[name]["identity"] = identity
        self.records.update(checked)
        return root[0]

    def used(self, roots):
        pending, result = list(roots), {}
        while pending:
            name = pending.pop()
            if name not in result:
                result[name] = self.records[name]
                pending.extend(p["object"] for p in result[name]["pointers"] if "object" in p)
        return result

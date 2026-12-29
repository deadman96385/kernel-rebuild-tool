"""Additional data proofs for 32-bit ARM linked comparisons."""
from collections import defaultdict
from copy import copy
from hashlib import sha256
import struct

from elftools.elf.elffile import ELFFile

from .config import ConfigError


# Input section -> output section, linker anchors, allowed stock/linked kallsyms types.
# GNU and LLVM linkers can propagate SHF_WRITE from .data..ro_after_init
# to the entire output .rodata section. A kallsyms letter alone cannot settle this.
REGIONS = {
    ".rodata": (".rodata", "__start_rodata", "__start_data_ro_after_init", "r", "dr"),
    ".data..ro_after_init": (".rodata", "__start_data_ro_after_init", "__end_data_ro_after_init", "r", "dr"),
    "__trace_printk_fmt": (".data", "__start___trace_bprintk_fmt", "__stop___trace_bprintk_fmt", "d", "d"),
    ".data..percpu": (".data..percpu", "__per_cpu_start", "__per_cpu_end", "d", "d"),
    ".data..percpu..shared_aligned": (".data..percpu", "__per_cpu_start", "__per_cpu_end", "d", "d"),
    ".init.data": (".init.data", "__pv_table_end", "__start_ftrace_events", "t", "d"),
    ".data": (".data", "_sdata", "_edata", "d", "d"),
    ".data..cacheline_aligned": (".data", "_sdata", "_edata", "d", "d"),
    ".data..read_mostly": (".data", "_sdata", "_edata", "d", "d"),
    ".data.unlikely": (".data", "_sdata", "_edata", "d", "d"),
}


def address(image, name):
    values = image.addresses.get(name, ())
    return next(iter(values)) if len(values) == 1 else None


def projections(path, linked):
    """Only data sections independently reproduced in the archived Image."""
    if not path.is_file():
        return {}
    candidates = defaultdict(list)
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        if (elf["e_type"] != "ET_EXEC" or elf["e_machine"] != "EM_ARM" or
                elf.elfclass != 32 or not elf.little_endian):
            raise ConfigError("expected a linked ARM vmlinux")
        names = {v[0] for v in REGIONS.values()}
        for section in elf.iter_sections():
            if section.name in names:
                candidates[section.name].append(section)
        result = {}
        for name, sections in candidates.items():
            if len(sections) != 1:
                continue
            section = sections[0]
            start, size, flags = section["sh_addr"], section["sh_size"], section["sh_flags"]
            at = start-linked.origin
            if (section["sh_type"] != "SHT_PROGBITS" or flags not in (2, 3) or
                    not 0 <= at < at+size <= len(linked.data)):
                continue
            data = section.data()
            if data != linked.data[at:at+size]:
                raise ConfigError(f"vmlinux {name} differs from the linked Image")
            result[name] = dict(start=start, end=start+size, flags=flags, sha256=sha256(data).hexdigest())
    return result


def regions(stock, linked, output):
    """Bind regions to ordered anchors in both images and an independently checked ELF section."""
    result = {}
    for name, (section, first, last, _, _) in REGIONS.items():
        if section not in output:
            continue
        ranges = []
        for im in (stock, linked):
            lo, hi = address(im, first), address(im, last)
            if lo is None or hi is None or not im.origin <= lo < hi <= im.origin+len(im.data):
                break
            if section == ".rodata":
                points = [address(im, n) for n in ("__start_rodata", "__start_data_ro_after_init",
                                                    "__end_data_ro_after_init", "__end_rodata")]
                if None in points or not points[0] < points[1] < points[2] <= points[3]:
                    break
            ranges.append((lo, hi))
        if len(ranges) != 2:
            continue
        elf = output[section]
        # Some anchors include an alignment gap at either end of the output section.
        # Only the intersection is admissible. Never infer the gap's contents.
        start, end = max(ranges[1][0], elf["start"]), min(ranges[1][1], elf["end"])
        if start < end:
            result[name] = dict(output=section, first=first, last=last, stock=ranges[0],
                                linked=(start, end), linked_type="d" if elf["flags"] & 1 else "r")
    return result


def bounded(section, label, size, images, regions):
    if section not in regions or section not in REGIONS or size <= 0:
        return False
    rule = regions[section]
    for image, key, kinds in zip(images, ("stock", "linked"), REGIONS[section][3:]):
        pos = address(image, label)
        kind, extent = image.bases.get(label, ("", 0))
        lo, hi = rule[key]
        if (not kind or kind not in kinds or extent != size or pos is None or not lo <= pos < pos+size <= hi
                or key == "linked" and kind != rule["linked_type"]):
            return False
    return len(images) == 2


def relocate_self(module, entries, tables, image):
    """Apply only ABS32 references to fields inside their own fully bounded data object.

    Use the base from kallsyms and the relative field offset from the input ELF.
    Do not read the value at the linked pointer site. The ordinary table comparator
    must still verify every byte, including all newly materialized pointers.
    """
    view, details = module, {}
    for section in REGIONS:
        view, records = relocate_section(view, entries, tables, image, section)
        details.update(records)
    return view, details


def relocate_section(module, entries, tables, image, section):
    if section not in module.sections:
        return module, {}
    raw, refs = module.sections[section]
    updates = {}
    details = defaultdict(list)
    for (sec, which, base), (name, size) in entries.items():
        if sec != section or which or name not in tables or not 0 <= base < base+size <= len(raw):
            continue
        pos = address(image, name)
        if pos is None or not 0 <= pos < pos+size <= 1 << 32:
            continue
        if any(s == sec and i == which and start != base and start < base+size and start+length > base
               for (s, i, start), (_, length) in entries.items()):
            continue
        for (site, kind), targets in refs.items():
            if kind != 2 or len(targets) != 1 or site % 4 or not base <= site <= base+size-4:
                continue
            target = targets[0]
            if target[:2] != (section, 0) or not base < target[2] < base+size:
                continue
            if any(abs(p-site) < 4 and (p, k) != (site, kind) for p, k in refs):
                continue
            delta = target[2]-base
            updates[site] = pos+delta
            details[name].append((site-base, delta))
    if not updates:
        return module, {}
    linked = bytearray(raw)
    remaining = refs.copy()
    for site, value in updates.items():
        struct.pack_into("<I", linked, site, value)
        del remaining[site, 2]
    view = copy(module)
    view.sections = dict(module.sections)
    view.sections[section] = bytes(linked), remaining
    return view, dict(details)

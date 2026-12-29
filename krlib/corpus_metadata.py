"""Estimate A32 metadata in a pinned census without changing any recovery verdict."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

from . import builtins, corpus_delta, linked, stock
from .config import ConfigError, Device
from .corpus_profile import LEVELS, checked_file, require
from .workspace import identifier


LEVEL_NAMES = ("early", "0", "1", "2", "3", "4", "5", "rootfs", "6", "7")
INIT_LEVELS = ("__initcall_start", *("__initcall"+n+"_start" for n in LEVEL_NAMES[1:]))
ARCHIVE = ("__initramfs_start", "__irf_end", "__initramfs_size")
BOUNDARIES = ("_einittext", "__arch_info_begin", "__tagtable_begin", "__smpalt_begin",
              "__pv_table_begin", "__pv_table_end", "__setup_start", *INIT_LEVELS, "__initcall_end", *ARCHIVE)
SECTIONS = (".exit.text", ".init.arch.info", ".init.tagtable", ".init.smpalt", ".init.pv_table", ".init.data")


def calls(data, origin, groups, anchors):
    """Match every main-table word to one named A32 entry and its registration level."""
    result = []
    levels = [anchors[k] for k in (*INIT_LEVELS, "__initcall_end")]
    for level, start, stop in zip(LEVEL_NAMES, levels, levels[1:]):
        require(start % 4 == stop % 4 == 0 and start < stop, "unsupported initcall level")
        for offset in range(start, stop, 4):
            pointer, = struct.unpack_from("<I", data, offset)
            dest = pointer-origin
            names = groups.get(dest, ())
            require(0 <= dest < anchors["_einittext"] and dest % 4 == 0
                    and len(names) == 1 and names[0][0] in "Tt", "ambiguous initcall destination")
            target = names[0][1]
            labels = tuple(name for _, name in groups.get(offset, ()))
            registration = "__initcall_"+target+level
            entries = [n for n in labels if n not in (*INIT_LEVELS, "__setup_end")]
            require(len(entries) == 1 and entries[0] in (registration, registration+"s"),
                    "initcall name, level or destination differs")
            result.append((labels, target, entries[0]))
    return result


def match_calls(stock_calls, linked_calls, base):
    """Stock may add unambiguous single registrations. Reject swaps and substitutions."""
    stock_count, known = Counter(stock_calls), set(linked_calls)
    extras = []
    j = 0
    for i, item in enumerate(stock_calls):
        if j < len(linked_calls) and item == linked_calls[j]:
            j += 1
            continue
        labels, target, registration = item
        require(item not in known and stock_count[item] == 1 and labels == (registration,),
                "reordered or ambiguous initcalls")
        extras.append(dict(index=i, registration=registration, target=target, offset=base+4*i))
    require(j and j == len(linked_calls), "missing or changed linked initcall")
    return dict(stock=len(stock_calls), linked=len(linked_calls), ordered_matches=j, stock_only=extras)


def region(data, origin, symbols, *, control=False):
    groups, points = defaultdict(list), defaultdict(list)
    for pos, kind, name in symbols:
        groups[pos].append((kind, name))
        if name in BOUNDARIES:
            points[name].append(pos)
    require(all(len(points[n]) == 1 for n in BOUNDARIES), "missing or repeated metadata anchor")
    at = {n: points[n][0] for n in BOUNDARIES}
    places = list(at.values())
    require(0 <= places[0] and places[-1]+4 <= len(data)
            and all(a < b for a, b in zip(places, places[1:])), "unordered metadata anchors")
    exit_start, begin, main, stop = (at[k] for k in ("_einittext", "__arch_info_begin",
                                                     "__initcall_start", "__initcall_end"))
    archive, end, size = (at[k] for k in ARCHIVE)
    require(size == (end+3) & ~3 and struct.unpack_from("<I", data, size)[0] == end-archive,
            "invalid initramfs size or alignment")
    names = {p: tuple(n for _, n in labels) for p, labels in groups.items() if begin <= p <= size}
    positions = list(names)
    require(positions == sorted(positions) and positions[-3:] == [archive, end, size]
            and "__irf_start" in names[archive], "unexpected archive entries")
    require(all(k in ("RrDd" if control else "Tt") for p in positions for k, _ in groups[p]),
            "unexpected metadata symbol classes")
    exits = {p for p in groups if exit_start <= p < begin}
    require(all(k in "Tt" for p in exits for k, _ in groups[p]), "unexpected exit-text classes")
    require([p for p in positions if main <= p < stop] == list(range(main, stop, 4)),
            "main initcalls must be contiguous word slots")
    prefix = [p for p in positions if p < main]
    suffix = [p for p in positions if stop <= p < archive]
    require(suffix == list(range(stop, archive, 4)), "unexpected post-initcall extents")
    return dict(anchors=at, names=names, prefix=prefix, suffix=suffix, exits=exits,
                calls=calls(data, origin, groups, at), origin=origin)


def expected_sections(block):
    at = block["anchors"]
    pv_end = at["__pv_table_end"]
    data_start = min(p for p in block["prefix"] if p > pv_end)
    return {**{name: (at[start], at[stop]) for name, start, stop in zip(SECTIONS[:-1], BOUNDARIES, BOUNDARIES[1:])},
            ".init.data": (data_start, at["__initramfs_size"]+4)}


def validate_sections(block, entries):
    """The PV table end can be an end label before an alignment gap."""
    bounds = expected_sections(block)
    result = {}
    for name, (start, stop) in bounds.items():
        section = entries[name]
        flags = section["flags"]
        require(section["offset"] == start and section["size"] == stop-start and flags & 2
                and bool(flags & 4) == (name == ".exit.text"), f"wrong ELF extent or flags for {name}")
        result[name] = dict(offset=start, size=stop-start, flags=flags, executable=bool(flags & 4))
    alignment = entries[".init.data"]["alignment"]
    require(alignment > 0 and alignment & (alignment-1) == 0, "invalid init-data alignment")
    address = block["origin"]+block["anchors"]["__pv_table_end"]
    require((address+alignment-1) & -alignment == block["origin"]+bounds[".init.data"][0],
            "unexplained gap after the PV table")
    return result


def elf_sections(path, image, block):
    """Bind all relevant loaded section extents and bytes to the pinned linked Image."""
    origin = block["origin"]
    start = block["anchors"]["_einittext"]
    end = block["anchors"]["__initramfs_size"]+4
    entries = {}
    with path.open("rb") as f:
        elf = ELFFile(f)
        require(elf.elfclass == 32 and elf.little_endian and elf["e_machine"] == "EM_ARM"
                and elf["e_type"] == "ET_EXEC", "expected an ARM kernel ELF")
        for sec in elf.iter_sections():
            offset = sec["sh_addr"]-origin
            size = sec["sh_size"]
            if not sec["sh_flags"] & 2 or not size or offset >= end or offset+size <= start:
                continue
            require(sec.name in SECTIONS and sec.name not in entries and sec["sh_type"] == "SHT_PROGBITS"
                    and 0 <= offset < offset+size <= len(image) and sec.data() == image[offset:offset+size],
                    "unexpected mapped section or linked bytes")
            entries[sec.name] = dict(offset=offset, size=size, flags=sec["sh_flags"], alignment=sec["sh_addralign"])
    require(set(entries) == set(SECTIONS), "missing metadata or exit ELF section")
    return validate_sections(block, entries), entries[".init.data"]["alignment"]


def ordered(stock_block, donor, alignment):
    """Align names at every address, including aliases, and record variable extents."""
    sa, da = stock_block["anchors"], donor["anchors"]
    for group in ("prefix", "suffix"):
        require([stock_block["names"][p] for p in stock_block[group]]
                == [donor["names"][p] for p in donor[group]], "metadata order or aliases changed")
    require(all(stock_block["names"][sa[n]] == donor["names"][da[n]] for n in ARCHIVE),
            "archive anchors changed")
    base = stock_block["origin"]
    require((base+sa["__pv_table_end"]+alignment-1) & -alignment
            == base+expected_sections(stock_block)[".init.data"][0], "unexpected stock data boundary")
    changes = []
    left = stock_block["prefix"]+[sa["__initcall_start"]]
    right = donor["prefix"]+[da["__initcall_start"]]
    for p, q, r, s in zip(left, left[1:], right, right[1:]):
        if q-p != s-r:
            changes.append(dict(symbol=stock_block["names"][p][0], stock=q-p, linked=s-r))
    return changes, match_calls(stock_block["calls"], donor["calls"], sa["__initcall_start"])


def totals(verified, total):
    require(0 <= verified <= total and total, "invalid denominator")
    return dict(total=total, verified=verified, remaining=total-verified, verified_percent=round(100*verified/total, 2))


def reconcile(summary, rows, block):
    """Subtract only still-open addresses and leave the census and module rows untouched."""
    inventory = [r for r in rows if r["scope"] == "builtin"]
    sites = {int(r["offset"]): r for r in inventory}
    positions = list(block["names"])
    require(len(sites) == len(inventory) == summary["builtin"]["total"]
            and set(positions) == {p for p, r in sites.items() if r["section"] == "likely-init-data"}
            and len(positions) == summary["likely_init_data"], "metadata sites differ from profile")
    for i, p in enumerate(positions):
        row = sites[p]
        require([row["symbol"], *filter(None, row["aliases"].split("|"))] == sorted(set(block["names"][p]))
                and row["status"] in ("open", "ambiguous") and row["object_status"] == "no-candidate"
                and (i+1 == len(positions) or int(row["size"]) == positions[i+1]-p),
                "unverified metadata identity or conflicting body evidence")
    exits = block["exits"]
    require(exits <= sites.keys() and exits.isdisjoint(positions), "exit text excluded from inventory")
    overall = summary["overall"]
    visible = totals(overall["verified"], overall["total"])
    require(visible["remaining"] == overall["remaining"], "inconsistent visible denominator")
    estimated = totals(visible["verified"], visible["total"]-len(positions))
    statuses = dict(Counter(sites[p]["status"] for p in positions))
    exit_count = sum(sites[p]["status"] in LEVELS for p in exits)
    return visible, estimated, statuses, exit_count


def estimate(dev, run, control, *, profile=None):
    """Read a pinned live or staged census. Return separate, non-crediting JSON evidence."""
    folder = Path(profile) if profile else dev.reports/"corpus"/identifier(run)
    raw, summary, rows = corpus_delta.read(folder)
    require(run == summary["run"] and dev.name == summary["device"], "wrong census or device")
    root = linked.location(dev, control)
    out = root/"out/kernel"
    prefix = "" if control == run else control+"/"
    pins = summary["inputs"]
    manifest = root/"linked.json"
    checked_file(manifest, pins[prefix+"linked.json"])
    info = json.loads(manifest.read_bytes())
    checked_file(dev.stock_kernel, summary["stock_sha256"])
    require(info["stock_sha256"] == summary["stock_sha256"], "control built against different stock")
    elf = out/"vmlinux"
    checked_file(elf, pins[prefix+"vmlinux"])
    require(info["artifacts"]["vmlinux"] == pins[prefix+"vmlinux"], "control ELF binding differs")
    link = (out/"arch/arm/boot/Image").read_bytes()
    digest = sha256(link).hexdigest()
    require(digest == info["artifacts"]["arch/arm/boot/Image"], "linked Image changed")
    data = stock.kernel_bytes(dev.stock_kernel)
    block = region(data, *builtins.symbol_table(data))
    donor = region(link, *builtins.symbol_table(link), control=True)
    sections, alignment = elf_sections(elf, link, donor)
    changes, main = ordered(block, donor, alignment)
    visible, estimated, statuses, retained = reconcile(summary, rows.values(), block)
    at, other = block["anchors"], donor["anchors"]
    n, exits = len(block["names"]), len(block["exits"])
    return dict(scope="Estimate only. Counts visible addresses, retains executable exit text and all module rows. "
                      "Initcall matches concern registration order and callback names only. No new body credit.",
                run=run, control=control, visible=visible, estimated=estimated,
                metadata=dict(locations=n, before_initramfs=n-len(ARCHIVE), archive_markers=len(ARCHIVE),
                              statuses=statuses, extent_changes=changes, stock_anchors=at, linked_anchors=other,
                              archive_bytes=dict(stock=at["__irf_end"]-at["__initramfs_start"],
                                                 linked=other["__irf_end"]-other["__initramfs_start"])),
                initcalls=main, exit_text=dict(stock=exits, linked=len(donor["exits"]),
                                               verified=retained, remaining=exits-retained),
                sections=sections, inputs=dict(stock=info["stock_sha256"], linked_image=digest,
                                              vmlinux=pins[prefix+"vmlinux"], manifest=pins[prefix+"linked.json"],
                                              summary=sha256(raw["summary.json"]).hexdigest(),
                                              inventory=summary["reports"]["functions.tsv"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-d", "--device", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--control", required=True)
    parser.add_argument("--profile", type=Path)
    args = parser.parse_args()
    try:
        result = estimate(Device(args.device), args.run, args.control, profile=args.profile)
    except (ConfigError, OSError, ValueError, KeyError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()

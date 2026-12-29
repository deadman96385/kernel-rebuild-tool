"""Read-only A32 replay for callers of default DEFINE_TRACE descriptors."""
import argparse
from collections import ChainMap, Counter, defaultdict
from copy import copy
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import struct

from elftools.elf.elffile import ELFFile

from . import builtins, corpus_delta, corpus_locals, driver, kernel_trial, linked, native, stock
from . import corpus_data, corpus_diagnostics, corpus_extents, corpus_owners
from .config import ConfigError, Device
from .corpus_profile import Image, checked_file, require
from .elfmod import Module
from .workspace import identifier

DESC = "__tracepoints"
NAMES = "__tracepoints_strings"
PTRS = "__tracepoints_ptrs"
START, STOP = "__start_"+PTRS, "__stop_"+PTRS


class Index:
    """Keep exact symbol types and require both a unique name and a unique extent."""
    def __init__(self, data, origin, table):
        self.data, self.origin = data, origin
        counts = Counter(n for _, _, n in table)
        starts = Counter(p for p, _, _ in table)
        self.addresses = defaultdict(set)
        self.anchors, self.sites = {}, {}
        for i, (pos, kind, name) in enumerate(table):
            self.addresses[name].add(origin+pos)
            if counts[name] != 1 or not 0 <= pos <= len(data):
                continue
            if name in (START, STOP):
                self.anchors[name] = pos, kind
            if starts[pos] == 1 and i+1 < len(table):
                end = table[i+1][0]
                if pos < end <= len(data):
                    self.sites[name] = pos, kind, end-pos

    def descriptor(self, label, string, cell, text):
        start, kind = self.anchors.get(START, (-1, ""))
        stop, other = self.anchors.get(STOP, (-1, ""))
        if kind not in ("R", "D") or other != kind or start % 4 or stop % 4:
            return None
        positions = []
        for name, expected in ((label, ("D", 20)), (string, (kind.lower(), len(text))),
                               (cell, (kind.lower(), 4))):
            site = self.sites.get(name)
            if not site or site[1:] != expected:
                return None
            positions.append(site[0])
        desc, name, ptr = positions
        if (desc % 4 or ptr % 4 or not start <= ptr < stop
                or (desc < stop and desc+20 > start) or (name < stop and name+len(text) > start)):
            return None
        if (self.data[name:name+len(text)] != text
                or self.data[ptr:ptr+4] != struct.pack("<I", self.origin+desc)
                or self.data[desc:desc+20] != struct.pack("<I", self.origin+name)+bytes(16)):
            return None
        return dict(descriptor=desc, string=name, cell=ptr)

    def compare(self, name, body):
        site = self.sites.get(name)
        if not site or site[1] not in ("t", "T") or site[0] % 4 or site[2] % 4:
            return dict(status="ambiguous")
        return driver.compare_body(self.data, self.origin, dict(offset=site[0], size=site[2]),
                                   body, self.addresses)


def layout(obj):
    """Filter the standard layout to allocated, non-executable named trace objects."""
    entries = kernel_trial.layout(obj)
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        sections = list(elf.iter_sections())
        accepted = {}
        for i, section in enumerate(sections):
            if section.name not in (DESC, NAMES, PTRS):
                continue
            flags = 3 if section.name == DESC else 2
            if section["sh_type"] != "SHT_PROGBITS" or section["sh_flags"] != flags:
                return {}
            accepted[i] = section.name
        for section in sections:
            if section["sh_type"] in ("SHT_REL", "SHT_RELA") and section["sh_info"] in accepted:
                if section["sh_type"] != "SHT_REL" or any(
                        r["r_info_type"] != 2 for r in section.iter_relocations()):
                    return {}
        valid = {}
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            sec = accepted.get(sym["st_shndx"])
            if not sec:
                continue
            key = sec, 0, sym["st_value"]
            bind = "STB_GLOBAL" if sec == DESC else "STB_LOCAL"
            if (sym["st_info"]["type"] == "STT_OBJECT" and sym["st_info"]["bind"] == bind
                    and entries.get(key) == (sym.name, sym["st_size"])):
                valid[key] = entries[key]
        return valid


def proof(module, entries, key, images):
    """Prove one object graph without reading the caller's target or inferring a delta."""
    label, size = entries.get(key, ("", 0))
    tag = re.fullmatch(r"__tracepoint_([A-Za-z_][A-Za-z_0-9]*)", label)
    if not tag or key[:2] != (DESC, 0) or size != 20 or len(images) != 2:
        return None
    suffix = tag[1]
    string, cell = "__tpstrtab_"+suffix, "__tracepoint_ptr_"+suffix
    text = suffix.encode("ascii")+b"\0"
    by_name = defaultdict(list)
    for loc, (name, _) in entries.items():
        by_name[name].append(loc)
    if any(len(by_name[name]) != 1 for name in (label, string, cell)):
        return None
    skey, pkey = by_name[string][0], by_name[cell][0]
    if skey[:2] != (NAMES, 0) or pkey[:2] != (PTRS, 0):
        return None
    # The only supported form is STATIC_KEY_INIT_FALSE, no reg/unreg, no funcs.
    for loc, expected, links in ((skey, text, {}), (key, bytes(20), {(0, 2): (skey,)}),
                                 (pkey, bytes(4), {(0, 2): (key,)})):
        sec, _, pos = loc
        end = pos+len(expected)
        if pos < 0 or (sec != NAMES and pos % 4) or entries[loc][1] != len(expected):
            return None
        if any(alt != loc and alt[:2] == loc[:2] and alt[2] < end and alt[2]+n > pos
               for alt, (_, n) in entries.items()):
            return None
        data, refs = module.sections.get(sec, (b"", {}))
        if data[pos:end] != expected or any(not isinstance(p, int) for p, _ in refs):
            return None
        if {(p-pos, k): v for (p, k), v in refs.items() if pos-4 < p < end} != links:
            return None
    stock_site, linked_site = (im.descriptor(label, string, cell, text) for im in images)
    if not stock_site or not linked_site:
        return None
    return dict(symbol=label, object_offset=key[2], size=size, stock=stock_site, linked=linked_site)


def compare(row, body, module, entries, images):
    """Return separate evidence only for a new, whole-body agreement in both images."""
    name = row["symbol"]
    keys = {target for group in body[1].values() for target in group if target[0] == DESC}
    if not keys:
        return "no-local-descriptor", None
    pos, size = int(row["offset"]), int(row["size"])
    if len(images) != 2 or images[0].sites.get(name, ()) not in ((pos, "T", size), (pos, "t", size)):
        return "wrong-stock-site", None
    positions = set()
    for (at, kind), targets in body[1].items():
        if at < 0 or at % 4 or at+4 > len(body[0]) or at in positions or len(targets) != 1:
            return "unsupported-caller", None
        positions.add(at)
        if targets[0][0] == DESC:
            word, = struct.unpack_from("<I", body[0], at)
            if kind not in (43, 44) or word & 0x0ff00000 != (0x03000000 if kind == 43 else 0x03400000):
                return "unsupported-caller", None
    bases, evidence = {}, []
    for key in sorted(keys):
        item = proof(module, entries, key, images)
        if not item:
            return "unsupported-descriptor", None
        bases[key] = entries[key]
        evidence.append(item)
    converted, used = corpus_locals.rewrite(body, bases)
    if used != keys or any(im.compare(name, body)["status"] != "unresolved" for im in images):
        return "unsupported-caller", None
    results = [im.compare(name, converted) for im in images]
    if any(r["status"] != "agree" for r in results):
        return "/".join(r["status"] for r in results), None
    if any(not {item["symbol"] for item in evidence} <= set(r["checked_targets"]) for r in results):
        return "unchecked-target", None
    return "agree", dict(symbol=name, offset=pos, size=size, source=row["source"],
                         linked_offset=images[1].sites[name][0], descriptors=evidence,
                         stock=results[0], linked=results[1])


def typed_caller(row, images, pairs, symbols, regions, entries, claims):
    """Scope one local text entry when only a different file's BSS object shares its name."""
    name, size, owner = row["symbol"], int(row["size"]), Path(row["source"]).name
    keys = [k for k, entry in entries.items() if entry == (name, size)]
    if (len(images) != 2 or len(pairs) != 2 or not isinstance(claims, corpus_owners.Claims)
            or len(keys) != 1 or keys[0][:2] != (".text", 0) or claims.files != {owner: 1}
            or claims.get(keys[0]) != (owner, name, size) or symbols.files[owner] != 1):
        return
    objects = [(file, site) for (file, label), sites in symbols.owners.items() if label == name for site in sites]
    if len(objects) != 1:
        return
    other, (section, address, length) = objects[0]
    if not other or other == owner or symbols.files[other] != 1 or section != ".bss" or length <= 0:
        return
    views = []
    proof = dict(owner=owner, object_offset=keys[0][2], other_owner=other, other_size=length)
    for tag, im, pair in zip(("stock", "linked"), images, pairs):
        span = pair.spans.get(name, {})
        if span.get("size") != size or pair.validate(name, span)["status"] != "open":
            return
        pos = im.origin+span["offset"]
        if (im.addresses.get(name) != pair.addresses.get(name) or len(im.addresses[name]) != 2
                or pair.repeated_sites.get((name, pos)) != ("t", size) or pos not in im.addresses[name]):
            return
        data, = im.addresses[name]-{pos}
        rule = corpus_extents.bounds(pair, ".bss", regions, tag)
        if (pair.repeated_sites.get((name, data)) != ("b", length) or not rule
                or not rule[2] <= data < data+length <= rule[3] or data < im.origin+len(im.data)):
            return
        if tag == "linked" and (address != data or symbols.starts[".text", pos] != 1 or
                                 symbols.functions.get((owner, name)) != [(".text", pos, size)]):
            return
        # Never remove the other spelling from relocation lookup.
        view = copy(im)
        view.sites = ChainMap({name: (span["offset"], "t", size)}, im.sites)
        views.append(view)
        proof[tag] = dict(text=pos, bss=data)
    return views, proof


def local_bindings(obj, bodies, group, pairs, regions, symbols, literals):
    """Request only ordinary targets touched by a pending descriptor caller in this object."""
    targets = set()
    for row in group:
        opts = bodies[row["symbol"]]
        if len(opts) != 1 or not opts[0]:
            continue
        refs = opts[0][1]
        if not any(t[0] == DESC for vs in refs.values() for t in vs):
            continue
        targets.update(v[0] for (_, kind), v in refs.items() if kind in (43, 44) and len(v) == 1
                       and (v[0][0].startswith(".") or v[0][0] in corpus_data.REGIONS))
    if not targets:
        return
    entries = kernel_trial.layout(obj)
    if targets.intersection(entries):
        return entries, corpus_locals.resolve(obj, entries, targets, *pairs, [im.bases for im in pairs],
                                              regions, symbols, function_literals=literals)


def compare_mixed(row, body, module, descriptors, images, ordinary):
    """Prove all ordinary targets first, then reuse the unchanged descriptor comparison."""
    if not any(t[0] == DESC for vs in body[1].values() for t in vs):
        return "no-local-descriptor", None
    if not ordinary:
        return "no-ordinary-binding", None
    entries, (bases, private, details) = ordinary
    rewritten, used = corpus_locals.rewrite(body, bases)
    if not used:
        return "no-ordinary-binding", None
    if len(images) != 2 or set(private) != {"stock", "linked"}:
        return "missing-image", None
    labels = {bases[t][0] for t in used}
    if len(labels) != len(used):
        return "conflicting-locals", None
    for (at, kind), refs in body[1].items():
        if len(refs) != 1 or at < 0 or at % 4 or at+4 > len(body[0]):
            return "unsupported-caller", None
        if refs[0] in used:
            word, = struct.unpack_from("<I", body[0], at)
            if word >> 28 == 15 or word & 0x0ff00000 != {43: 0x03000000, 44: 0x03400000}.get(kind):
                return "unsupported-caller", None
    records = []
    for key in sorted(used):
        if (key not in entries or key[0] in (DESC, NAMES, PTRS)
                or bases[key][1] != entries[key][1] or entries[key][1] <= 0):
            return "invalid-local", None
        name, size = entries[key]
        label = bases[key][0]
        if (not label or label.startswith("__tracepoint_") or
                (label in private["stock"]) != (label in private["linked"])):
            return "invalid-binding", None
        records.append(dict(location=key, name=name, size=size, binding=label, proof=details.get(key)))
    external = {t[1] for vs in body[1].values() for t in vs if t[0] in ("external", "function")}
    scoped = []
    for tag, im in zip(("stock", "linked"), images):
        if im.compare(row["symbol"], body)["status"] != "unresolved":
            return "unsupported-original", None
        local = {n: private[tag][n] for n in labels if n in private[tag]}
        if external.intersection(local):
            return "shadowed-external", None
        view = copy(im)
        view.addresses = ChainMap(local, im.addresses)
        for record in records:
            label = record["binding"]
            values = view.addresses.get(label, ())
            if (len(values) != 1 or (label in local and label in im.addresses and im.addresses[label] != values)):
                return "ambiguous-local", None
            record[tag], = values
        scoped.append(view)
    verdict, result = compare(row, rewritten, module, descriptors, scoped)
    if not result:
        return verdict, None
    if any(not labels <= set(result[tag]["checked_targets"]) for tag in ("stock", "linked")):
        return "unchecked-local", None
    return verdict, dict(result, locals=records)


def candidates(rows, direct, sources):
    grouped, seen = defaultdict(list), set()
    for row in direct:
        site = tuple(row[k] for k in corpus_delta.IDENTITY[:4])
        require(site not in seen, "duplicate control location")
        seen.add(site)
        if (site[:3] != ("builtin", "kernel", "kallsyms") or row["status"] != "open"
                or row["aliases"] or not row["source"] or row["object_status"] != "unresolved/unresolved"
                or (sources and row["source"] not in sources)):
            continue
        current = rows.get(site)
        require(current and all(row[k] == current[k] for k in corpus_delta.IDENTITY),
                "direct control and census disagree on the stock location")
        if current["status"] == "open":
            grouped[row["source"]].append(row)
    return grouped


def replay(dev, run, control, *, profile=None, checkpoint=None, sources=(), mixed=False):
    """Consume the pinned direct tables. Never edit the profile or any trial artifacts."""
    require(not (checkpoint and profile), "choose profile or checkpoint")
    require(identifier(control) != identifier(run), "select an independent direct control")
    base = Path(profile) if profile else dev.reports/"corpus"/run
    folder = corpus_delta.basis(dev, run, checkpoint)[0] if checkpoint else base
    raw, summary, rows = corpus_delta.read(folder)
    require(dev.arch == "arm" and dev.name == summary["device"] and run == summary["run"],
            "wrong architecture, device or run")
    pins, reports = summary["inputs"], summary["reports"]
    inputs = dict(summary=sha256(raw["summary.json"]).hexdigest(), inventory=reports["functions.tsv"],
                  stock=summary["stock_sha256"], manifest=pins[control+"/linked.json"],
                  vmlinux=pins[control+"/vmlinux"])

    def table(kind):
        name = f"{kind}-{control}.tsv"
        inputs[kind] = reports[name]
        blob = (base/name).read_bytes()
        require(sha256(blob).hexdigest() == inputs[kind], f"control table changed: {name}")
        return csv.DictReader(io.StringIO(blob.decode()), delimiter="\t")

    grouped = candidates(rows, table("functions"), sources)
    objects = defaultdict(list)
    for unit in table("objects"):
        objects[unit["source"]].append(unit)
    root = linked.location(dev, control)
    out = root/"out/kernel"
    checked_file(dev.stock_kernel, inputs["stock"])
    checked_file(root/"linked.json", inputs["manifest"])
    checked_file(out/"vmlinux", inputs["vmlinux"])
    info = json.loads((root/"linked.json").read_bytes())
    require(info["stock_sha256"] == inputs["stock"] and info["artifacts"]["vmlinux"] == inputs["vmlinux"],
            "control input mismatch")
    image = "arch/arm/boot/Image"
    link = (out/image).read_bytes()
    inputs["linked_image"] = sha256(link).hexdigest()
    require(inputs["linked_image"] == info["artifacts"][image], "linked image changed")
    counts, matches, rejected = compare_build(stock.kernel_bytes(dev.stock_kernel), link, root/"tree", out, grouped,
                                              objects, mixed, "external_compiler" in info)
    additional = {"method": "trace-locals"} if mixed else {}
    return dict(**additional, scope="Separate evidence only for open, unaliased unresolved/unresolved A32 callers. "
                      "No profile changes or driver-level credit.",
                run=run, control=control, checkpoint=checkpoint, inputs=inputs, sources=sorted(set(sources)),
                candidates=sum(counts.values()), verdicts=dict(counts),
                descriptors=len({d["symbol"] for m in matches for d in m["descriptors"]}),
                agreements=len(matches), matches=sorted(matches, key=lambda m: m["offset"]),
                rejected_callers=sorted(rejected, key=lambda m: m["offset"]))


def compare_build(blob, link, tree, out, grouped, objects, mixed, external):
    """Check selected callers in one built kernel, whether a linked trial or a standalone build."""
    images, pairs = [], []
    for data in (blob, link):
        table = builtins.symbol_table(data)
        images.append(Index(data, *table))
        if mixed:
            pairs.append(Image(data, table))
    if mixed:
        regions = corpus_data.regions(*pairs, corpus_data.projections(out/"vmlinux", pairs[1]))
        symbols = corpus_extents.symbols(out/"vmlinux")
        if window := corpus_extents.bss_window(pairs, symbols):
            regions[".bss"] = window
    counts, matches, rejected = Counter(), [], []
    for source, group in sorted(grouped.items()):
        if len(objects[source]) != 1:
            counts["ambiguous-source"] += len(group)
            continue
        unit = objects[source][0]
        obj = out/native.relative(unit["object"])
        checked_file(obj, unit["object_sha256"])
        checked_file(tree/native.relative(source), unit["source_sha256"])
        checked_file(obj.with_name("."+obj.name+".cmd"), unit["command_sha256"])
        module = Module(obj, named_arm_calls=True)
        if DESC not in module.sections:
            counts["no-local-descriptor"] += len(group)
            continue
        bodies = defaultdict(list)
        for (_, name), body in module.bodies().items():
            bodies[name].append(body)
        entries = layout(obj)
        if mixed:
            command = obj.with_name("."+obj.name+".cmd")
            corpus_diagnostics.arguments(command.read_bytes(), unit["command_sha256"],
                                         tree/native.relative(source), obj.relative_to(out))
            ordinary = local_bindings(obj, bodies, group, pairs, regions, symbols, external)
        for row in group:
            opts = bodies[row["symbol"]]
            if len(opts) != 1 or not opts[0]:
                counts["ambiguous-body"] += 1
                continue
            if mixed:
                views, typed = images, None
                if ordinary and any(row["symbol"] not in im.sites for im in images):
                    unique = typed_caller(row, images, pairs, symbols, regions, ordinary[0], corpus_owners.inputs(obj))
                    if unique:
                        views, typed = unique
                verdict, evidence = compare_mixed(row, opts[0], module, entries, views, ordinary)
                if typed and evidence:
                    evidence["caller_identity"] = typed
            else:
                verdict, evidence = compare(row, opts[0], module, entries, images)
            counts[verdict] += 1
            if evidence:
                matches.append(dict(evidence, object=unit["object"], object_sha256=unit["object_sha256"]))
            elif verdict != "no-local-descriptor":
                rejected.append(dict(symbol=row["symbol"], offset=int(row["offset"]),
                                     source=source, verdict=verdict))
    return counts, matches, rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-d", "--device", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--control", required=True)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--profile", type=Path)
    group.add_argument("--checkpoint")
    parser.add_argument("--source", action="append", default=[], help="limit to this exact C path (repeatable)")
    parser.add_argument("--mixed", action="store_true", help="require both a descriptor and ordinary local proofs")
    args = parser.parse_args()
    try:
        result = replay(Device(args.device), args.run, args.control, profile=args.profile,
                        checkpoint=args.checkpoint, sources=args.source, mixed=args.mixed)
    except (ConfigError, OSError, ValueError, KeyError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()

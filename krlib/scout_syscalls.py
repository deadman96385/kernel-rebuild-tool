"""Replay ARM SyS_*/sys_* aliases against one pinned linked build, without census credit."""
import argparse
from collections import ChainMap, Counter, defaultdict
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import struct

from elftools.elf.elffile import ELFFile

from . import corpus_data, corpus_delta, corpus_diagnostics, corpus_extents, corpus_locals
from . import corpus_profile as cp, driver, kernel_trial, linked, native, stock
from .config import ConfigError, Device
from .elfmod import Module
from .workspace import identifier

SIDES = ("stock", "linked")


def pending(rows, direct):
    """A pair is one stock address. Preserve the ordinary ambiguous verdict."""
    seen, selected = set(), {}
    for row in direct:
        if (row["scope"], row["image"], row["section"]) != ("builtin", "kernel", "kallsyms"):
            continue
        pos = int(row["offset"])
        cp.require(pos not in seen, "duplicate direct address")
        seen.add(pos)
        symbol = row["symbol"]
        if (not symbol.startswith("SyS_") or row["aliases"] != "sys_"+symbol[4:]
                or row["status"] != "ambiguous" or row["object_status"] != "ambiguous"):
            continue
        site = tuple(row[k] for k in corpus_delta.IDENTITY[:4])
        current = rows.get(site)
        cp.require(current and all(current[k] == row[k] for k in corpus_delta.IDENTITY),
                   "inconsistent stock alias identity")
        if current["status"] == "ambiguous" and not current["source"]:
            selected[pos] = row
    counts = Counter(row["symbol"] for row in selected.values())
    return {row["symbol"]: row for row in selected.values() if counts[row["symbol"]] == 1}


def definitions(blob, wanted):
    """Index all named definitions including weak fallbacks, never references."""
    if b"SyS_" not in blob and b"sys_" not in blob:
        return {}
    elf = ELFFile(io.BytesIO(blob))
    table = elf.get_section_by_name(".symtab")
    cp.require(elf["e_machine"] == "EM_ARM" and elf["e_type"] == "ET_REL" and elf.elfclass == 32
               and elf.little_endian and table and table["sh_entsize"] == 16, "invalid ARM object")
    names = elf.get_section(table["sh_link"]).data()
    found = defaultdict(list)
    for start, pos, size, kind, other, sec in struct.iter_unpack("<IIIBBH", table.data()):
        if sec and names.startswith((b"SyS_", b"sys_"), start):
            name = names[start:names.index(0, start)].decode()
            if name in wanted or name == "sys_ni_syscall":
                found[name].append((kind, other, sec, pos, size))
    return found


def inputs(unit, tree, out):
    obj = out/native.relative(unit["object"])
    src = tree/native.relative(unit["source"])
    cmd = obj.with_name("."+obj.name+".cmd")
    cp.checked_file(src, unit["source_sha256"])
    corpus_diagnostics.arguments(cmd.read_bytes(), unit["command_sha256"], src, obj.relative_to(out))
    return src, obj


def weak_default(name, definition, local, source):
    """A disabled syscall's weak name can coexist with one strong implementation."""
    kind, other, sec, pos, size = definition
    return (name.startswith("sys_") and kind == 0x22 and not other and size > 0
            and local.get("sys_ni_syscall") == [(0x12, 0, sec, pos, size)]
            and len(re.findall(r"(?m)^cond_syscall\("+re.escape(name)+r"\);[ \t]*$", source)) == 1)


def owners(units, tree, out, selected):
    """Require a single strong owner for both spellings across the entire pinned inventory."""
    wanted = set(selected) | {row["aliases"] for row in selected.values()}
    paths = Counter(unit["source"] for unit in units)
    cp.require(len({u["object"] for u in units}) == len(units), "duplicate object path")
    found, defaults = defaultdict(list), defaultdict(list)
    for i, unit in enumerate(units):
        blob = (out/native.relative(unit["object"])).read_bytes()
        cp.require(sha256(blob).hexdigest() == unit["object_sha256"], "object inventory changed")
        local = definitions(blob, wanted)
        text = ""
        if unit["source"] == "kernel/sys_ni.c" and paths[unit["source"]] == 1 and "sys_ni_syscall" in local:
            text = inputs(unit, tree, out)[0].read_text()
        for name in wanted.intersection(local):
            for definition in local[name]:
                if text and weak_default(name, definition, local, text):
                    defaults[name].append(unit["object"])
                else:
                    found[name].append((i, definition))
    groups = defaultdict(dict)
    for name, row in selected.items():
        alias = row["aliases"]
        if len(found[name]) != 1 or found[name] != found[alias] or len(defaults[alias]) > 1:
            continue
        i, (kind, other, _, pos, size) = found[name][0]
        if (kind != 0x12 or other or not size or size % 4 or pos % 4
                or paths[units[i]["source"]] != 1):
            continue
        groups[i][name] = dict(input_offset=pos, size=size, weak_fallback=defaults[alias])
    return groups


def paired_body(row, evidence, owner, bodies, images):
    """Require the same span under both spellings in the object and each image."""
    name, alias = row["symbol"], row["aliases"]
    if (not evidence or evidence["symbol"] != name or evidence["alias"] != alias
            or evidence["input_offset"] != owner["input_offset"] or not evidence["slots"]
            or evidence["size"] != owner["size"] or evidence["size"] != int(row["size"])
            or evidence["stock"]["offset"] != int(row["offset"]) or len(images) != 2):
        return
    for key, im in zip(SIDES, images):
        span = evidence[key]
        if span["size"] != evidence["size"] or span["offset"] % 4:
            return
        for spelling in (name, alias):
            if im.spans.get(spelling) != span:
                return
            site = im.validate(spelling, span)
            if not site or (site["symbol"], site["aliases"], site["status"]) != (name, alias, "ambiguous"):
                return
    options = [(sec, sym, body) for (sec, sym), body in bodies.items() if sym in (name, alias)]
    if len(options) != 2 or options[0][0] != options[1][0]:
        return
    body = options[0][2]
    if not body or body != options[1][2] or len(body[0]) != evidence["size"]:
        return
    if len({p for p, _ in body[1]}) != len(body[1]) or any(p < 0 for p, _ in body[1]):
        return
    return body


def verify(body, proof, images, *, entries=None, bindings=None):
    """Retain original comparator verdicts. Only private per-image local proofs can retry."""
    def check(candidate, addresses):
        return {key: driver.compare_body(im.data, im.origin, proof[key], candidate, table)
                for key, im, table in zip(SIDES, images, addresses)}

    initial = check(body, [im.addresses for im in images])
    statuses = [initial[k]["status"] for k in SIDES]
    if statuses == ["agree", "agree"]:
        return "direct", dict(initial=initial, locals=[])
    if statuses != ["unresolved", "unresolved"] or not bindings:
        return "/".join(statuses), None
    bases, private, details = bindings
    revised, used = corpus_locals.rewrite(body, bases)
    if not used:
        return "unresolved/unresolved", None
    # Do not let a private name resolve a separate external reference in this caller.
    names = {bases[t][0] for t in used}
    external = {r[1] for refs in body[1].values() for r in refs if r[0] in ("external", "function")}
    if names & external or len(names) != len(used):
        return "conflicting-binding", None
    locals_used, tables = [], []
    for key, im in zip(SIDES, images):
        mapping = {n: private[key][n] for n in names if n in private[key]}
        if any(len(addrs) != 1 for addrs in mapping.values()):
            return "ambiguous-binding", None
        tables.append(ChainMap(mapping, im.addresses))
    for target in sorted(used):
        label, size = entries[target]
        bound = bases[target][0]
        if ((bound in private["stock"]) != (bound in private["linked"])
                or any(len(t.get(bound, ())) != 1 for t in tables)):
            return "missing-binding", None
        locals_used.append(dict(location=target, name=label, size=size, details=details.get(target),
                                addresses={k: next(iter(t[bound])) for k, t in zip(SIDES, tables)}))
    results = check(revised, tables)
    if any(r["status"] != "agree" for r in results.values()):
        return "/".join(results[k]["status"] for k in SIDES), None
    if any(not names <= set(r["checked_targets"]) for r in results.values()):
        return "unchecked-binding", None
    return "locals", dict(initial=initial, resolved=results, locals=locals_used)


def branch_records(path):
    """Read the actual relocation symbol. An address matching an alias is insufficient."""
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        sections = list(elf.iter_sections())
        code = [i for i, sec in enumerate(sections) if sec.name == ".text"]
        if len(code) != 1:
            return {}
        index, = code
        rel = [sec for sec in sections if sec["sh_type"] in ("SHT_REL", "SHT_RELA") and sec["sh_info"] == index]
        if len(rel) != 1 or rel[0]["sh_type"] != "SHT_REL":
            return {}
        symtab = sections[rel[0]["sh_link"]]
        if symtab.name != ".symtab":
            return {}
        data = sections[index].data()
        found, seen = {}, set()
        for record in rel[0].iter_relocations():
            pos, kind = record["r_offset"], record["r_info_type"]
            if pos in seen:
                found.pop(pos, None)
                continue
            seen.add(pos)
            if kind not in (28, 29) or pos % 4 or pos+4 > len(data):
                continue
            word, = struct.unpack_from("<I", data, pos)
            # Plain A32 BL or B with the normal PC-relative -8 addend.
            if word >> 28 == 15 or word & 0x0fffffff != (0x0bfffffe if kind == 28 else 0x0afffffe):
                continue
            sym = symtab.get_symbol(record["r_info_sym"])
            if (sym["st_info"]["type"] == "STT_FUNC" and sym["st_info"]["bind"] == "STB_GLOBAL"
                    and sym["st_shndx"] == index and sym["st_other"]["visibility"] == "STV_DEFAULT"):
                found[pos] = kind, sym.name, sym["st_value"], sym["st_size"]
    return found


def follow(body, proof, images, records, prior):
    """Use only previously agreed targets from this object. No cycles or unproven aliases."""
    refs = dict(body[1])
    calls = []
    for (offset, kind), targets in body[1].items():
        if kind not in (28, 29) or len(targets) != 1 or targets[0][:2] != (".text", 0):
            continue
        record = records.get(proof["input_offset"]+offset)
        if not record or record[0] != kind:
            return
        _, label, pos, size = record
        callee = prior.get(label)
        if (not callee or callee["source"] != proof["source"] or callee["symbol"] == proof["symbol"]
                or (pos, size) != (callee["input_offset"], callee["size"]) or targets[0][2] != pos-8
                or any(im.addresses.get(label) != {im.origin+callee[k]["offset"]}
                       for k, im in zip(SIDES, images))):
            return
        refs[offset, kind] = (("function", label, -8),)
        calls.append(dict(offset=offset, kind=kind, symbol=label, target=callee["symbol"], input_offset=pos))
    if not calls:
        return
    _, result = verify((body[0], refs), proof, images)
    if not result or any(not {c["symbol"] for c in calls} <= set(check["checked_targets"])
                         for check in result["initial"].values()):
        return
    initial = {k: driver.compare_body(im.data, im.origin, proof[k], body, im.addresses)
               for k, im in zip(SIDES, images)}
    if all(r["status"] == "unresolved" for r in initial.values()):
        return dict(initial=initial, resolved=result["initial"], calls=calls, locals=[])


def inspect(unit, group, selected, tree, out, ctx, images, regions, layout, literals):
    from . import syscall_aliases as sa
    source, obj = inputs(unit, tree, out)
    rejected = {}
    proofs = sa.candidates(ctx, source, obj, selected=set(group), rejected=rejected)
    module = Module(obj, named_arm_calls=True)
    cp.require(sha256(json.dumps(sorted(module.functions)).encode()).hexdigest() == unit["emitted_sha256"],
               "function inventory changed")
    bodies = module.bodies()
    prepared, targets = {}, set()
    for name, owner in group.items():
        proof = proofs.get(name)
        if not proof or proof["source"] != unit["source"]:
            yield name, rejected.get(name, "unproved-registration-or-symbol"), None
            continue
        body = paired_body(selected[name], proof, owner, bodies, images)
        if not body:
            yield name, "unproved-body-identity", None
            continue
        prepared[name] = body, proof
        targets.update(refs[0] for (_, kind), refs in body[1].items() if kind in (43, 44)
                       and len(refs) == 1 and (refs[0][0].startswith(".") or refs[0][0] in corpus_data.REGIONS))
    entries = kernel_trial.layout(obj) if targets else {}
    bindings = None
    if targets.intersection(entries):
        bindings = corpus_locals.resolve(obj, entries, targets, *images, [im.bases for im in images],
                                          regions, layout, function_literals=literals)
    checks, prior = {}, {}
    for name, (body, proof) in prepared.items():
        checks[name] = verify(body, proof, images, entries=entries, bindings=bindings)
        if checks[name][1]:
            prior[proof["symbol"]] = prior[proof["alias"]] = proof
    records = None
    for name, (body, proof) in prepared.items():
        verdict, results = checks[name]
        if verdict == "unresolved/unresolved" and prior:
            if records is None:
                records = branch_records(obj)
            results = follow(body, proof, images, records, prior)
            if results:
                verdict = "alias-call"
        if results:
            results = dict(proof, checks=results, method=verdict, weak_fallback=group[name]["weak_fallback"],
                           unit={k: unit[k] for k in ("source_sha256", "object", "object_sha256", "command_sha256")})
        yield name, verdict, results


def inventory(dev, run, control, profile=None, checkpoint=None):
    cp.require(dev.arch == "arm" and not (profile and checkpoint), "need one ARM census")
    run, control = identifier(run), identifier(control)
    base = Path(profile) if profile else dev.reports/"corpus"/run
    folder = corpus_delta.basis(dev, run, checkpoint)[0] if checkpoint else base
    raw, meta, rows = corpus_delta.read(folder)
    cp.require(meta["run"] == run and meta["device"] == dev.name, "wrong run or device")
    prefix = control+"/" if control != run else ""
    pins = dict(summary=sha256(raw["summary.json"]).hexdigest(), inventory=meta["reports"]["functions.tsv"],
                stock=meta["stock_sha256"], manifest=meta["inputs"][prefix+"linked.json"],
                vmlinux=meta["inputs"][prefix+"vmlinux"])

    def table(kind):
        filename = kind+("-"+control if prefix else "")+".tsv"
        blob = (base/filename).read_bytes()
        pins[kind] = meta["reports"][filename]
        cp.require(sha256(blob).hexdigest() == pins[kind], "changed control inventory")
        return csv.DictReader(io.StringIO(blob.decode()), delimiter="\t")

    selected = pending(rows, table("functions") if prefix else rows.values())
    units = list(table("objects"))
    root = linked.location(dev, control)
    cp.checked_file(dev.stock_kernel, pins["stock"])
    cp.checked_file(root/"linked.json", pins["manifest"])
    _, manifest, out, data = linked.artifacts(dev, control)
    cp.checked_file(out/"vmlinux", pins["vmlinux"])
    pins["image"] = sha256(data).hexdigest()
    cp.require(manifest["stock_sha256"] == pins["stock"] and manifest["artifacts"]["vmlinux"] == pins["vmlinux"]
               and manifest["artifacts"]["arch/arm/boot/Image"] == pins["image"], "wrong control artifacts")
    return root/"tree", out, data, manifest, selected, units, pins


def select(group, unit, sources, exclude, verdicts):
    included = {}
    for name, owner in group.items():
        if sources and unit["source"] not in sources:
            verdicts[name] = "outside-source-selection"
        elif name in exclude:
            verdicts[name] = "excluded-symbol"
        else:
            included[name] = owner
    return included


def run(dev, run, control, *, profile=None, checkpoint=None, sources=(), exclude=()):
    tree, out, data, manifest, selected, units, pins = inventory(dev, run, control, profile, checkpoint)
    results, verdicts, registration, excluded = compare(
        stock.kernel_bytes(dev.stock_kernel), tree, out, data, selected, units, "external_compiler" in manifest,
        sources, exclude)
    return dict(scope="ARM syscall alias scout only. One address per pair, no census credit.",
                run=run, control=control, checkpoint=checkpoint, sources=sorted(set(sources)), inputs=pins,
                excluded_symbols=sorted(set(exclude)), omitted=excluded, omitted_count=len(excluded),
                registration=registration, candidates=len(selected), verdicts=dict(Counter(verdicts.values())),
                agreements=len(results), matches=[results[p] for p in sorted(results)],
                unresolved={n: v for n, v in verdicts.items() if v not in ("direct", "locals", "alias-call")})


def compare(blob, tree, out, data, selected, units, external, sources=(), exclude=()):
    """Check every selected pair in one built kernel, whether a linked trial or a standalone build."""
    from . import syscall_aliases as sa
    groups = owners(units, tree, out, selected)
    images = cp.Image(blob), cp.Image(data)
    ctx = sa.prepare(tree, out, *images)
    regions = corpus_data.regions(*images, corpus_data.projections(out/"vmlinux", images[1]))
    layout = corpus_extents.symbols(out/"vmlinux")
    if window := corpus_extents.bss_window(images, layout):
        regions[".bss"] = window
    results, verdicts = {}, dict.fromkeys(selected, "no-unique-owner")
    for i, group in sorted(groups.items()):
        unit = units[i]
        group = select(group, unit, sources, exclude, verdicts)
        if not group:
            continue
        for name, verdict, evidence in inspect(unit, group, selected, tree, out, ctx, images, regions, layout,
                                               external):
            verdicts[name] = verdict
            if evidence:
                pos = evidence["stock"]["offset"]
                cp.require(pos not in results and pos == int(selected[name]["offset"]), "stock address reused")
                results[pos] = evidence
    excluded = {name: units[i]["source"] for i, group in groups.items() for name in group
                if verdicts[name] in ("outside-source-selection", "excluded-symbol")}
    return results, verdicts, ctx.proof, excluded


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-d", "--device", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--control", required=True)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--profile", type=Path)
    group.add_argument("--checkpoint")
    parser.add_argument("--source", action="append", default=[], help="limit to exact C path (repeatable)")
    parser.add_argument("--exclude-symbol", action="append", default=[], help="skip this SyS_ name (repeatable)")
    args = parser.parse_args()
    try:
        report = run(Device(args.device), args.run, args.control, profile=args.profile,
                     checkpoint=args.checkpoint, sources=args.source, exclude=args.exclude_symbol)
    except (ConfigError, ValueError, OSError, KeyError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()

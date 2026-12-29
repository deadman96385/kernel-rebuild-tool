"""Recover C callers shadowed by weak fallbacks or a separate ARM boot link."""
from collections import ChainMap, defaultdict
import csv
import io
import json
from pathlib import Path
import shlex
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

from . import corpus_delta, corpus_locals, corpus_profile as cp, driver, native, scout_mov_halves
from .scout_callback_users import SIDES, digest, load_control, read_unit, targets


def definitions(blob, names):
    """Retain every definition of a requested spelling, even if not a function."""
    elf = ELFFile(io.BytesIO(blob))
    table = elf.get_section_by_name(".symtab")
    cp.require(elf["e_machine"] == "EM_ARM" and elf["e_type"] == "ET_REL" and elf.elfclass == 32
               and elf.little_endian and table and table["sh_entsize"] == 16, "invalid ARM input")
    strings = elf.get_section(table["sh_link"]).data()
    for start, pos, size, info, other, idx in struct.iter_unpack("<IIIBBH", table.data()):
        if not idx:
            continue
        name = strings[start:strings.index(0, start)].decode("utf-8", "replace")
        if name in names:
            sec = elf.get_section(idx) if idx < elf.num_sections() else None
            cp.require(sec and sec["sh_type"] == "SHT_PROGBITS" and sec["sh_flags"] & 6 == 6
                       and not other and info in (2, 18, 34) and 0 < size <= sec["sh_size"]-pos
                       and not (pos % 4 or size % 4), f"non-A32 definition of {name}")
            yield name, dict(section=sec.name, binding=info >> 4, offset=pos, size=size)


def boot_link(out, path, pins):
    """Authenticate a second link domain through the complete archived zImage."""
    exe = out/native.relative(path)
    cmd = exe.with_name("."+exe.name+".cmd")
    prefix = "cmd_"+path+" := "
    line = cmd.read_text().splitlines()[0]
    cp.require(line.startswith(prefix), "wrong boot link command")
    argv = shlex.split(line[len(prefix):])
    cp.require(argv[-2:] == ["-o", path] and argv.count("-o") == 1, "wrong boot output")
    objects = [native.relative(arg) for arg in argv[:-2] if arg.endswith(".o")]
    cp.require(objects and len(set(objects)) == len(objects), "duplicate boot input")
    zimage = (out/"arch/arm/boot/zImage").read_bytes()
    cp.require(digest(zimage) == pins["zImage"], "changed boot image")
    elf_bytes = exe.read_bytes()
    elf = ELFFile(io.BytesIO(elf_bytes))
    cp.require(elf["e_type"] == "ET_EXEC" and elf["e_machine"] == "EM_ARM" and elf.little_endian
               and elf.elfclass == 32, "invalid boot executable")
    # Let the same ARM objcopy account for ELF alignment between sections.
    # Compare the entire output, including the inter-section bytes.
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp)/"vmlinux"
        target = source.with_name("zImage")
        source.write_bytes(elf_bytes)
        subprocess.run(["arm-linux-gnueabihf-objcopy", "-O", "binary", "-R", ".comment", "-S",
                        source, target], check=True)
        cp.require(target.read_bytes() == zimage, "boot projection differs")
    pins.update(boot_elf=digest(elf_bytes), boot_link=digest(cmd.read_bytes()))
    return set(objects), elf


def select(options, boot):
    """Choose ownership before comparing code. Unknown or duplicate owners stay open."""
    if len(options) != 2 or any(options[0][k] == options[1][k] for k in ("source", "object")):
        return
    sides = [r for r in options if r["object"] in boot]
    if not sides:
        if sorted(r["binding"] for r in options) != [1, 2]:
            return
        strong, weak = sorted(options, key=lambda r: r["binding"])
        return strong, weak, "weak fallback"
    if len(sides) != 1:
        return
    other, = sides
    main, = [r for r in options if r["object"] not in boot]
    if main["binding"] == other["binding"] and main["binding"] in (0, 1):
        return main, other, "boot executable"


def projected(elf, options):
    """Require a common relocation of at least two distinct boot functions per object."""
    grouped = defaultdict(list)
    symtab = elf.get_section_by_name(".symtab")
    for name, (_, other, reason) in options.items():
        if reason != "boot executable":
            continue
        defs = symtab.get_symbol_by_name(name) or []
        if len(defs) != 1:
            continue
        sym, = defs
        idx = sym["st_shndx"]
        if (not isinstance(idx, int) or not idx or sym["st_info"]["type"] != "STT_FUNC"
                or sym["st_info"]["bind"] != ("STB_LOCAL", "STB_GLOBAL")[other["binding"]]
                or sym["st_size"] != other["size"]):
            continue
        sec = elf.get_section(idx)
        addr = sym["st_value"]
        if sec["sh_flags"] & 6 == 6 and sec["sh_addr"] <= addr < addr+other["size"] <= sec["sh_addr"]+sec["sh_size"]:
            grouped[other["object"], other["section"]].append((name, addr, addr-other["offset"]))
    result = {}
    for peers in grouped.values():
        if (len({addr for _, addr, _ in peers}) == len(peers) >= 2
                and len({delta for _, _, delta in peers}) == 1 and all(addr % 4 == 0 for _, addr, _ in peers)):
            result.update({n: addr for n, addr, _ in peers})
    return result


def verify(name, owner, images, context, source, unit):
    """Bind the selected ET_REL function to the linked ELF and both complete images."""
    path, module, entries, claims, bodies = unit
    loc = owner["section"], 0, owner["offset"]
    size = owner["size"]
    file = Path(source).name if owner["binding"] == 0 else None
    if (entries.get(loc) != (name, size) or claims.get(loc) != (file, name, size)
            or module.functions.get((loc[0], name)) != [(loc[2], size)]
            or len(bodies[name]) != 1 or not bodies[name][0] or len(bodies[name][0][0]) != size):
        return
    for im in images:
        span = im.spans.get(name, {})
        if span.get("size") != size or "reason" in span or im.addresses.get(name) != {im.origin+span["offset"]}:
            return
        row = im.validate(name, span)
        if row["symbol"] != name or row["aliases"] or row["status"] != "open":
            return
    linked = images[1]
    address = linked.origin+linked.spans[name]["offset"]
    layout = context["layout"]
    if (layout.functions.get((file, name)) != [(loc[0], address, size)]
            or layout.starts[loc[0], address] != 1 or file and layout.files[file] != 1):
        return
    body, = bodies[name]
    bases, private, details = corpus_locals.resolve(path, entries, targets(body), *images,
                                                     [im.bases for im in images], context["regions"], layout,
                                                     function_literals=context["literals"])
    fresh, used = corpus_locals.rewrite(body, bases)
    if scout_mov_halves.plan(fresh):
        return scout_mov_halves.verify(name, body, images, (bases, private, details), context["regions"])
    result = dict(locals=[(key, bases[key], details.get(key)) for key in sorted(used)])
    for tag, im in zip(SIDES, images):
        span = im.spans[name]
        addresses = ChainMap(private[tag], im.addresses)
        v = driver.compare_body(im.data, im.origin, span, fresh, addresses)
        if v["status"] != "agree" or not {bases[k][0] for k in used} <= set(v["checked_targets"]):
            return
        result[tag] = dict(span, checked_targets=v["checked_targets"])
    return result


def run(dev, spec, control):
    primary, checkpoint = spec["primary"], spec["checkpoint"]
    folder = dev.reports/"corpus"/primary
    snapshot, _ = corpus_delta.basis(dev, primary, checkpoint)
    _, summary, census = corpus_delta.read(snapshot)
    wanted = set(spec["symbols"])
    cp.require(wanted and len(wanted) == len(spec["symbols"]), "missing or duplicate owner requests")
    raw = (folder/f"objects-{control}.tsv").read_bytes()
    cp.require(digest(raw) == summary["reports"][f"objects-{control}.tsv"], "wrong input inventory")
    units = list(csv.DictReader(io.StringIO(raw.decode()), delimiter="\t"))
    cp.require(len({u["object"] for u in units}) == len(units), "ambiguous object paths")
    pins, selected, _, ctx = load_control(dev, primary, checkpoint, control, spec["sources"])
    out = ctx["out"]
    manifest = json.loads((out.parents[1]/"linked.json").read_bytes())
    cp.require(digest((out.parents[1]/"linked.json").read_bytes()) == pins["manifest"], "changed linked build")
    pins["zImage"] = manifest["artifacts"]["arch/arm/boot/zImage"]
    boot, exe = boot_link(out, spec["boot"], pins)
    found = defaultdict(list)
    for unit in units:
        obj = out/native.relative(unit["object"])
        blob = obj.read_bytes()
        cp.require(digest(blob) == unit["object_sha256"], "modified definition input")
        for name, record in definitions(blob, wanted):
            found[name].append(dict(record, object=unit["object"], source=unit["source"]))
    cp.require(found.keys() == wanted, "missing definition")
    owners = {name: select(options, boot) for name, options in found.items()}
    cp.require(all(owners.values()) and {item["source"] for x, y, _ in owners.values() for item in (x, y)}
               == selected.keys(), "ambiguous fallback or boot membership")
    members = projected(exe, owners)
    modules = {src: read_unit(unit, ctx["tree"], out) for src, unit in selected.items()}
    matches = {}
    for name, (owner, other, reason) in sorted(owners.items()):
        if reason == "boot executable":
            cp.require(name in members, f"unproved decompressor identity for {name}")
        source = owner["source"]
        result = verify(name, owner, ctx["images"], ctx, source, modules[source])
        cp.require(result, f"unproved selected definition for {name}")
        row = census["builtin", "kernel", "kallsyms", str(result["stock"]["offset"])]
        cp.require(row["status"] == "open" and not row["aliases"] and row["symbol"] == name
                   and int(row["size"]) == owner["size"] and not row["source"], "unexpected owner selection")
        matches[name] = dict(source=source, selected=owner, alternate=other, reason=reason,
                             boot_address=members.get(name), **result)
    return dict(inputs=pins, units=selected, matches=matches, control=control)


def paired(a, b):
    cp.require(a["control"] != b["control"] and a["matches"] and a["matches"].keys() == b["matches"].keys()
               and all(a["inputs"][k] == b["inputs"][k] for k in ("summary", "inventory", "stock"))
               and all(a["inputs"][k] != b["inputs"][k] for k in ("manifest", "image", "vmlinux", "objects")),
               "inconsistent ownership controls")
    for name, record in a["matches"].items():
        other = b["matches"][name]
        cp.require(all(record[k] == other[k] for k in ("source", "selected", "alternate", "stock", "reason")),
                   f"different selected function for {name}")
        for key in ("selected", "alternate"):
            source = record[key]["source"]
            x, y = a["units"][source], b["units"][source]
            cp.require(all(x[k] == y[k] for k in ("source", "source_sha256", "object", "emitted_sha256"))
                       and x["command_sha256"] != y["command_sha256"] and x["object_sha256"] != y["object_sha256"],
                       f"inconsistent input units for {source}")
    return a["matches"]


def replay(dev, spec, inputs, attachments):
    reports = []
    for control in spec["controls"]:
        report = run(dev, spec, control)
        filename = f"definitions-{control}.json"
        attachments[filename] = json.dumps(report, sort_keys=True, indent=2)+"\n"
        inputs[filename] = digest(attachments[filename].encode())
        reports.append(report)
    return paired(*reports)

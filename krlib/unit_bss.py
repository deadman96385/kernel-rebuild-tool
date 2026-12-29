"""Verify a terminal NOBITS object base across an isolated C trial and Kbuild."""
from pathlib import Path
import shlex
import subprocess

from elftools.elf.elffile import ELFFile

from . import build, corpus_extents, corpus_owners, kernel_trial, native
from .corpus_profile import Image, checked_file, require
from .elfmod import Module


def layout(path):
    with path.open("rb") as f:
        elf = ELFFile(f)
        require(elf.elfclass == 32 and elf.little_endian and elf["e_machine"] == "EM_ARM"
                and elf["e_type"] == "ET_REL", "expected a little-endian ARM object")
        candidates = [(i, s) for i, s in enumerate(elf.iter_sections()) if s.name == ".bss"]
        require(len(candidates) == 1, "expected one BSS section")
        (index, sec), = candidates
        require(sec["sh_type"] == "SHT_NOBITS" and sec["sh_flags"] == 3, "expected writable NOBITS")
        items = []
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            kind, bind = s["st_info"]["type"], s["st_info"]["bind"]
            if s["st_shndx"] != index or kind == "STT_SECTION":
                continue
            if s.name == "$d" and kind == "STT_NOTYPE" and bind == "STB_LOCAL" and not s["st_size"]:
                continue
            items.append((s["st_value"], s.name, s["st_size"], kind, bind))
        return sec["sh_addralign"], sec["sh_size"], sorted(items)


def sole(record):
    align, length, items = record
    if len(items) == 1:
        pos, name, size, kind, binding = items[0]
        if (align > 0 and not align & (align-1) and pos == 0 and name and size == length > 0
                and kind == "STT_OBJECT" and binding == "STB_LOCAL"):
            return name, size


def relink(out, obj, candidate, cfg):
    combined = obj.parent/"built-in.o"
    command = (out/combined).with_name(".built-in.o.cmd")
    checked_file(command, cfg["command_sha256"])
    checked_file(out/combined, cfg["group_sha256"])
    ld = Path(cfg["linker"])
    require(ld.is_absolute(), "expected an absolute linker path")
    checked_file(ld, cfg["linker_sha256"])
    key, _, value = command.read_text().partition(" := ")
    args = shlex.split(value)
    require(key == "cmd_"+str(combined) and args[:5] == [ld.name, "-EL", "-r", "-o", str(combined)],
            "unsupported partial link")
    objects = [Path(native.relative(s)) for s in args[5:]]
    require(len(objects) == len(set(objects)) and obj in objects and all(
        p.parent == obj.parent and p.suffix == ".o" and (out/p).resolve().parent == (out/obj.parent).resolve()
        for p in objects), "unexpected partial-link inputs")
    index = objects.index(obj)
    require(index+1 < len(objects), "expected an independent successor object")
    pins = {str(p): build.digest(out/p) for p in objects}
    result = candidate.parent/"rebuilt-group.o"
    for replacement in (obj, candidate):
        members = objects.copy()
        members[index] = replacement
        subprocess.run([ld, "-EL", "-r", "-o", result, *members], check=True, cwd=out,
                       env=dict(PATH="/usr/bin:/bin", LC_ALL="C", TMPDIR=str(candidate.parent)))
        if replacement == obj:
            checked_file(result, cfg["group_sha256"])
    require(layout(out/combined) == layout(result), "candidate changed group BSS layout")
    return objects[index+1], pins, layout(result)[2]


def verify(out, obj, candidate, cfg, images):
    baseline = layout(out/obj)
    require(sole(baseline) and layout(candidate) == baseline, "expected identical isolated BSS object")
    name, size = sole(baseline)
    successor, members, symbols = relink(out, obj, candidate, cfg)
    next_record = layout(out/successor)
    require(sole(next_record), "expected a single local BSS successor")
    adjacent, length = sole(next_record)
    starts = [i for i, item in enumerate(symbols) if item[1] == name]
    require(len(starts) == 1 and 0 < starts[0] < len(symbols)-1, "missing or repeated group BSS anchor")
    i = starts[0]
    offset = symbols[i][0]
    align = next_record[0]
    distance = ((offset+size+align-1) & -align)-offset
    require(symbols[i][2] == size and symbols[i+1][:3] == (offset+distance, adjacent, length)
            and distance > size, "BSS alignment does not explain object spacing")
    loc = ".bss", 0, 0
    obj_layout = kernel_trial.layout(candidate)
    entries = corpus_extents.symbols(out/"vmlinux")
    owners = corpus_owners.inputs(out/obj)
    linked = images[1]
    owner = obj.with_suffix(".c").name
    require(owners.get(loc) == (owner, name, size) and entries.files[owner] == owners.files[owner] == 1
            and obj_layout.get(loc) == (name, size) and len(linked.addresses.get(name, ())) == 1,
            "unproven BSS ownership")
    address, = linked.addresses[name]
    require(entries.owners.get((owner, name)) == [(".bss", address, size)], "wrong linked BSS object")
    regions = {}
    window = corpus_extents.bss_window(images, entries)
    if window:
        regions[".bss"] = window
    proof = corpus_extents.terminal(Module(candidate), obj_layout, loc, images, regions, entries)
    require(proof == dict(next_object=adjacent, next_distance=distance, next_size=length),
            "BSS successor or address differs")
    previous, anchor, extent = symbols[i-1][:3]
    require(previous+extent == offset, "missing preceding BSS boundary")
    for im in images:
        require(im.bases.get(anchor) == ("b", extent) and len(im.addresses.get(anchor, ())) == 1
                and im.addresses.get(name) == {next(iter(im.addresses[anchor]))+extent},
                "wrong preceding BSS object")
    return dict(name=name, size=size, previous=anchor, linked=address, stock=next(iter(images[0].addresses[name])),
                alignment=align, members=members, **proof)


def retry(out, obj, candidate, cfg, data, origin, table, linked_data, result):
    image = Image(data, (origin, table))
    proof = verify(out, obj, candidate, cfg, (image, Image(linked_data)))
    name = proof["name"]
    tables = result["tables"]
    prior = tables.get(name, {})
    require(prior.get("status") == "extent-diff" and prior["section"] == ".bss"
            and prior["size"] == proof["size"] and prior["image"] == ("b", proof["next_distance"]),
            "unexpected BSS comparison")
    result["terminal_bss"] = dict(proof, original=prior)
    result["bss_bases"] = sorted(set(result["bss_bases"]) | {name})
    tables[name] = dict(status="bss-extent", size=proof["size"])
    module = Module(candidate, named_arm_calls=True)
    selected = {n: image.spans[n] for _, n in module.functions if "offset" in image.spans.get(n, {})}
    meta = dict(verified_bss_bases=result["bss_bases"])
    checked = kernel_trial.compare_functions(module, kernel_trial.layout(candidate), tables, meta,
                                              data, origin, image.addresses, selected)
    for symbol, row in checked.items():
        if row["status"] == "agree" and name in row["checked_targets"]:
            result["functions"][symbol] = row

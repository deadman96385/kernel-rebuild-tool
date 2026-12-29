"""Use the GNU linker to check complete contiguous A32 driver units in two layouts."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

from . import build, builtins, corpus_profile as cp, corpus_sections, driver, kernel_trial, native, stock
from .elfmod import Module, _arm_addend
from .workspace import identifier


def symbol(name):
    cp.require(re.fullmatch(r"[A-Za-z_]\w*", name, re.ASCII), "invalid linker name")
    return name


def replay(dev, spec, inputs, rows):
    name = identifier(spec["unit"])
    proof = run(dev, name, True)
    path = dev.reports/"unit-relink"/name/"proof.json"
    cp.checked_file(path, spec["proof_sha256"])
    inputs["unit-relink/"+name+"/proof.json"] = build.digest(path)
    recipe = proof["recipe"]
    selection = dev.raw["source_bundle"][recipe["bundle"]]
    cp.require(selection["primary"] == spec["primary"] and spec["controls"] == [selection["control"]],
               "incorrect compiler control")
    matches = {}
    for label, span in proof["functions"].items():
        row = rows["builtin", "kernel", "kallsyms", str(span["offset"])]
        cp.require(not row["aliases"] and row["symbol"] == label and int(row["size"]) == span["size"] > 0,
                   "changed unit identity")
        if row["status"] not in cp.LEVELS:
            cp.require(row["status"] in ("open", "ambiguous"), "unsupported unit caller")
            matches[label] = dict(source="unit-relink/"+name+"/"+Path(recipe["source"]).name, stock=span)
    return matches


def entry(image, name):
    values = image.addresses.get(name, ())
    cp.require(len(values) == 1, f"missing or ambiguous {name}")
    return next(iter(values))


def contiguous(entries, size):
    cursor = 0
    ordered = []
    for name, (pos, length) in sorted(entries.items(), key=lambda kv: kv[1]):
        cp.require(pos == cursor and length > 0, "hole, alias or overlap in driver unit")
        ordered.append((pos, name, length))
        cursor += length
    cp.require(cursor == size and ordered, "incomplete unit coverage")
    return ordered


def aligned_fields(entries, size):
    """Only allow natural word alignment after a byte-sized BSS field."""
    spans = {}
    end, following = size, None
    for name, (pos, length) in sorted(entries.items(), key=lambda item: item[1], reverse=True):
        cp.require(0 <= pos < end and (pos+length == end or
                   (length == 1 and following == 4 and pos+length < end == ((pos+4) & ~3))),
                   "unsupported BSS spacing")
        spans[name] = (pos, end-pos)
        end, following = pos, length
    return contiguous(spans, size)


def interval(image, table, base, ordered, kind, next_label):
    begin = base-image.origin
    end = begin+sum(length for _, _, length in ordered)
    actual = [(p-begin, label) for p, cls, label in table if begin <= p < end and cls.lower() == kind]
    cp.require(actual == [(p, label) for p, label, _ in ordered] and
               entry(image, next_label) == end+image.origin, "different ordered unit or boundary")
    for pos, label, length in ordered:
        addr = base+pos
        extent = image.bases.get(label) or image.repeated_sites.get((label, addr))
        cp.require(addr in image.addresses[label] and extent == (kind, length), "unproved unit entry")


def positions(spec, image, table, module, entries, layout):
    bases = {section: entry(image, name) for section, name in spec["starts"].items()}
    expected = {".text", ".exit.text", ".data", ".bss"}
    if ".init.text" in module.sections:
        expected.add(".init.text")
    cp.require(set(bases) == expected,
               "unexpected section anchors")
    rows = contiguous(entries, len(module.sections[".text"][0]))
    interval(image, table, bases[".text"], rows, "t", spec["text_after"])
    fields = {n: (p, size) for (s, i, p), (n, size) in layout.items() if s == ".bss" and i == 0}
    order = aligned_fields if spec.get("word_aligned_bss") else contiguous
    bss = order(fields, module.sections[".bss"][1]["size", 0])
    interval(image, table, bases[".bss"], bss, "b", spec["bss_after"])
    anchor = spec["literal"].encode()+b"\0"
    cp.require(module.sections[".rodata"][0].startswith(anchor) and image.data.count(anchor) == 1,
               "missing or repeated data anchor")
    ptr = image.origin+image.data.index(anchor)
    cp.require(ptr in image.addresses[spec["literal_symbol"]], "different parameter label")
    places = [addr for addr in image.addresses[spec["parameter"]] if image.origin <= addr
              <= image.origin+len(image.data)-4 and struct.unpack_from("<I", image.data, addr-image.origin)[0] == ptr]
    cp.require(len(places) == 1, "ambiguous parameter slot")
    bases.update({".rodata": ptr, "__param": places[0]})
    for section in (".init.text", ".exit.text"):
        if section not in bases:
            continue
        name = spec["starts"][section]
        size = len(module.sections[section][0])
        cp.require(image.bases.get(name) == ("t", size) and module.functions[section, name] == [(0, size)],
                   "different lifecycle entry")
    return bases, rows, bss


def link(obj, linker, directory, image, bases, rows):
    labels = []
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        for item in elf.get_section_by_name(".symtab").iter_symbols():
            if item.name and item["st_shndx"] == "SHN_UNDEF":
                labels.append(f"{symbol(item.name)} = {entry(image, item.name):#x};")
    order = " ".join("*(.text."+symbol(name)+")" for _, name, _ in rows)
    lines = labels+["SECTIONS {", f".text {bases['.text']:#x} : {{ *(.text) {order} }}",
                    ".strings : { *(.rodata.str1.1) }"]
    for section in (".data", ".bss", ".rodata", "__param", ".init.text", ".exit.text"):
        if section not in bases:
            continue
        lines.append(f"{section} {bases[section]:#x} : {{ *({section}) }}")
    lines.extend(["/DISCARD/ : { *(.debug*) *(.ARM*) *(.comment) }", "}"])
    script, dest = directory/"placement.ld", directory/"trial.elf"
    script.write_text("\n".join(lines)+"\n")
    subprocess.run([linker, "-EL", "-T", script, obj, "-o", dest], check=True)
    with dest.open("rb") as stream:
        elf = ELFFile(stream)
        strings = elf.get_section_by_name(".strings")
        symbols = elf.get_section_by_name(".symtab")
        for pos, label, size in rows:
            matches = symbols.get_symbol_by_name(label)
            cp.require(matches and len(matches) == 1 and matches[0]["st_value"] == bases[".text"]+pos
                       and matches[0]["st_size"] == size and matches[0]["st_info"]["type"] == "STT_FUNC",
                       "linked symbol order changed")
        parts = {}
        for sec, addr in bases.items():
            part = elf.get_section_by_name(sec)
            cp.require(part and part["sh_addr"] == addr, "changed linker placement")
            parts[sec] = part.data()
        return parts, strings.data(), strings["sh_addr"], build.digest(script)


def table_equal(stock_bytes, linked, refs, image, strings, string_base):
    cp.require(len(stock_bytes) == len(linked) > 0, "different table size")
    start, count = 0, 0
    for (p, kind), targets in sorted(refs.items()):
        cp.require(kind == 2 and len(targets) == 1 and p % 4 == 0 and start <= p <= len(linked)-4,
                   "unsupported data relocation")
        if targets[0][0] != "string":
            continue
        value = targets[0][1]+b"\0"
        x = struct.unpack_from("<I", linked, p)[0]-string_base
        y = struct.unpack_from("<I", stock_bytes, p)[0]-image.origin
        cp.require(stock_bytes[start:p] == linked[start:p] and 0 <= x and strings.startswith(value, x)
                   and 0 <= y and image.data.startswith(value, y), "changed table or literal")
        start, count = p+4, count+1
    cp.require(stock_bytes[start:] == linked[start:], "changed data or target")
    return count


def text_equal(image, addr, trial, original, strings, string_base):
    code, refs = original
    cp.require(len(trial) == len(code) and addr % 4 == 0, "changed function extent")
    literals = {}
    candidate = bytearray(trial)
    for (p, kind), targets in refs.items():
        cp.require(len(targets) == 1, "ambiguous relocation")
        if targets[0][0] != "string":
            continue
        cp.require(kind in (43, 44) and p % 4 == 0 and 0 <= p <= len(code)-4 and
                   _arm_addend("mov", bytearray(code), p) == 0, "unexpected string reference")
        _arm_addend("mov", candidate, p)
        cp.require(candidate[p:p+4] == code[p:p+4], "changed string instruction")
        literals[p, kind] = targets
    stock_span = dict(offset=addr-image.origin, size=len(code))
    body = bytes(candidate), literals
    if literals:
        # The verifier sees the exact body followed by the independently linked string pool.
        local = driver.compare_body(trial+strings, string_base-len(code),
                                    dict(offset=0, size=len(code)), body, {})
        cp.require(local["status"] == "agree", "unverified linked literal")
    result = driver.compare_body(image.data, image.origin, stock_span, body, {})
    cp.require(result["status"] == "agree", "stock code or target differs")
    changed = bytes([candidate[0] ^ 1])+bytes(candidate[1:])
    cp.require(driver.compare_body(image.data, image.origin, stock_span, (changed, literals), {})["status"]
               != "agree", "instruction mutation accepted")
    return dict(**stock_span, references=len(refs), string_halves=len(literals),
                sha256=sha256(image.data[stock_span["offset"]:stock_span["offset"]+len(code)]).hexdigest())


def export_record(elf, sec, name, suffix):
    """Require zero-addend function and CRC pointers and the actual pointed-to name."""
    crc = elf.get_section_by_name("___kcrctab"+suffix+"+"+name)
    pool = elf.get_section_by_name("__ksymtab_strings")
    cp.require(crc and pool and crc.data() == bytes(4) and sec.data()[:4] == bytes(4),
               "changed export slots")

    def references(section, offsets):
        rel = elf.get_section_by_name(".rel"+section.name)
        cp.require(rel and elf.get_section(rel["sh_info"]).name == section.name, "wrong export owner")
        symtab = elf.get_section(rel["sh_link"])
        records = [(r["r_offset"], r["r_info_type"], symtab.get_symbol(r["r_info_sym"]))
                   for r in rel.iter_relocations()]
        cp.require([(pos, kind) for pos, kind, _ in records] == [(p, 2) for p in offsets],
                   "incorrect export relocations")
        return [sym for _, _, sym in records]

    fn, label = references(sec, [0, 4])
    version, = references(crc, [0])
    cp.require(fn.name == name and fn["st_info"]["type"] == "STT_FUNC" and
               fn["st_info"]["bind"] == "STB_GLOBAL" and version.name == "__crc_"+name and
               isinstance(label["st_shndx"], int) and
               elf.get_section(label["st_shndx"]).name == pool.name, "incorrect export destination")
    pos = struct.unpack_from("<I", sec.data(), 4)[0]+label["st_value"]
    cp.require(pool.data().startswith(name.encode("ascii")+b"\0", pos), "incorrect export label")


def exports(obj, stock_exports, functions):
    """Check each generated CRC and class against the exported stock entry."""
    found, crcs = {}, {}
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        for sec in elf.iter_sections():
            if sec.name.startswith("___ksymtab"):
                kind, sep, name = sec.name.partition("+")
                cp.require(sep and name in functions and name not in found and sec.data_size == 8,
                           "unsupported or repeated unit export")
                suffix = kind[len("___ksymtab"):]
                export_record(elf, sec, name, suffix)
                found[name] = "EXPORT_SYMBOL"+suffix.upper()
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym.name.startswith("__crc_"):
                name = sym.name[6:]
                cp.require(sym["st_shndx"] == "SHN_ABS" and name not in crcs, "invalid unit CRC")
                crcs[name] = sym["st_value"]
    cp.require(found and found.keys() == crcs.keys() and
               all(stock_exports.get(n) == (kind, crcs[n]) for n, kind in found.items()),
               "incorrect unit export version or class")
    return {n: (kind, crcs[n]) for n, kind in found.items()}


def verify(data, normal, split, spec, linker, work):
    from . import bundle_audit
    checked = cp.checked_file
    checked(linker, spec["linker_sha256"])
    origin, table = builtins.symbol_table(data)
    stock_exports = bundle_audit.tables(data, origin, table) if "versions_sha256" in spec else None
    image = cp.Image(data, (origin, table))
    module = Module(normal, named_arm_calls=True)
    entries = corpus_sections.entry_map(module)
    bases, rows, fields = positions(spec, image, table, module, entries, kernel_trial.layout(normal))
    bodies = module.bodies()
    proofs = []
    for obj in (normal, split):
        unit = Module(obj, named_arm_calls=True)
        cp.require((".init.text" in unit.sections) == (".init.text" in bases),
                   "inconsistent initializer placement")
        cp.require({k: v for k, v in kernel_trial.layout(obj).items() if k[0] == ".bss"} ==
                   {k: v for k, v in kernel_trial.layout(normal).items() if k[0] == ".bss"},
                   "different BSS layout")
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            parts, strings, start, script = link(obj, linker, Path(tmp), image, bases, rows)
        cp.require(len(parts[".text"]) == len(module.sections[".text"][0])
                   and len(parts[".bss"]) == sum(n for p, name, n in fields), "changed linked sections")
        functions, tables = {}, {}
        for pos, name, length in rows:
            functions[name] = text_equal(image, bases[".text"]+pos, parts[".text"][pos:pos+length],
                                         bodies[".text", name], strings, start)
        for sec in (".init.text", ".exit.text", ".data", ".rodata", "__param"):
            if sec not in bases:
                continue
            begin = bases[sec]-origin
            end = begin+len(parts[sec])
            length = len(unit.sections[sec][0])
            cp.require(0 <= begin < end <= len(data) and end-begin == length, "different stock extent")
            if sec in (".init.text", ".exit.text"):
                name = spec["starts"][sec]
                functions[name] = text_equal(image, bases[sec], parts[sec], bodies[sec, name], strings, start)
                count = 0
            else:
                count = table_equal(data[begin:end], parts[sec], unit.sections[sec][1], image, strings, start)
            tables[sec] = dict(offset=begin, size=end-begin, string_pointers=count)
        proofs.append(dict(functions=functions, tables=tables, bss=fields, script=script,
                           sections={k: sha256(v).hexdigest() for k, v in parts.items()}))
        if stock_exports is not None:
            proofs[-1]["exports"] = exports(obj, stock_exports, functions)
        if spec.get("word_aligned_bss"):
            sizes = {n: length for (sec, _, pos), (n, length) in kernel_trial.layout(obj).items()
                     if sec == ".bss"}
            with obj.open("rb") as stream:
                elf = ELFFile(stream)
                index = elf.get_section_index(".bss")
                names = [sym.name for sym in elf.get_section_by_name(".symtab").iter_symbols()
                         if sym["st_shndx"] == index and sym["st_info"]["type"] == "STT_OBJECT"]
                cp.require(sorted(names) == sorted(sizes), "untracked BSS objects")
            proofs[-1]["bss_object_sizes"] = sizes
    cp.require(proofs[0] == proofs[1], "independent driver layouts disagree")
    return proofs[0]


def run(dev, label, check=False):
    from . import corpus_diagnostics, independent_build, source_adapt
    from .config import tomllib
    label = identifier(label)
    recipe = dev.root/"trials"/(label+".toml")
    spec = tomllib.loads(recipe.read_text())["unit_relink"]
    bundle, trial = identifier(spec["bundle"]), identifier(spec["trial"])
    base = dev.work/"source-bundles"/bundle
    cp.checked_file(base/"build.json", spec["manifest"])
    cfg = json.loads((base/"build.json").read_bytes())
    cp.require(cfg["selection"] == dev.raw["source_bundle"][bundle], "changed bundle selection")
    cp.checked_file(dev.stock_kernel, cfg["stock_sha256"])
    sdk = Path(spec["sdk"])
    cc = independent_build.sdk_launcher(sdk, cfg["sdk"])
    folder = dev.work/"independent"/bundle/trial
    root = folder/"linked/rebuild"
    out = root/"out/kernel"
    wrapper = root/"bin/kr-trial-cc"
    cp.checked_file(wrapper, spec["wrapper"])
    rel = native.relative(spec["source"])
    path = root/"tree"/rel
    obj = Path(rel).with_suffix(".o")
    cp.checked_file(path, spec["before"])
    cp.checked_file(out/obj, spec["control"])
    cmd = (out/obj).with_name("."+obj.name+".cmd")
    flags = corpus_diagnostics.arguments(cmd.read_bytes(), spec["command"], path, obj)
    genksyms = out/"scripts/genksyms/genksyms"
    cp.checked_file(Path(spec["linker"]), spec["linker_sha256"])
    if "versions_sha256" in spec:
        cp.checked_file(genksyms, spec["genksyms_sha256"])
    files = {str(rel): path.read_bytes()}
    for delta in spec["patches"]:
        diff = dev.root/"trials"/native.relative(delta["file"])
        cp.checked_file(diff, delta["sha256"])
        source_adapt.apply_delta(files, diff.read_bytes())
    candidate = files[str(rel)]
    cp.require(sha256(candidate).hexdigest() == spec["after"], "changed driver source")
    parent = folder/"tmp"
    cp.require(parent.resolve() == parent, "unexpected scratch location")
    parent.mkdir(exist_ok=True)
    hashes, results = {}, {}
    with tempfile.TemporaryDirectory(dir=parent) as temp:
        scratch = Path(temp)

        def compile_one(mode, repeat):
            work = scratch/(mode+str(repeat))
            work.mkdir()
            args = [wrapper, *flags]
            if mode != "control":
                new = work/path.name
                new.write_bytes(candidate)
                overlay = work/"overlay.json"
                overlay.write_text(json.dumps({"version": 0, "use-external-names": False, "roots": [
                    {"type": "file", "name": str(path), "external-contents": str(new)}]}))
                args.extend(["-ivfsoverlay", overlay])
            if mode == "split":
                args.append("-ffunction-sections")
            target = work/obj.name
            env = dict(KR_TRIAL_CC=str(cc), TMPDIR=str(work), PATH="/usr/bin:/bin", LC_ALL="C")
            proc = subprocess.run([*args, "-c", "-o", target, path], cwd=out, capture_output=True, env=env)
            cp.require(proc.returncode == 0, proc.stderr[-800:].decode(errors="replace"))
            if "versions_sha256" in spec:
                pp = subprocess.run([wrapper, "-E", "-D__GENKSYMS__", *args[1:], path],
                                    cwd=out, capture_output=True, env=env, check=True)
                versions = subprocess.run([genksyms, "-r", "/dev/null"], input=pp.stdout, cwd=out,
                                          capture_output=True, env=env, check=True)
                script = work/"versions.lds"
                script.write_bytes(versions.stdout)
                cp.checked_file(script, spec["versions_sha256"])
                result = work/("versioned-"+obj.name)
                subprocess.run([spec["linker"], "-EL", "-r", "-o", result, target, "-T", script],
                               cwd=out, env=env, check=True)
                return result
            return target

        for mode in ("control", "regular", "split"):
            a = compile_one(mode, 0)
            hashes[mode] = build.digest(a)
            if mode == "control":
                cp.checked_file(a, spec["control"])
            else:
                cp.checked_file(compile_one(mode, 1), hashes[mode])
                results[mode] = a
        proof = verify(stock.kernel_bytes(dev.stock_kernel), results["regular"], results["split"],
                       spec, Path(spec["linker"]), scratch)
    proof.update(recipe=spec, stock=cfg["stock_sha256"], objects=hashes, repeated_builds=2,
                 scope="Contiguous driver proof only. No census or hardware credit.")
    cp.save(dev.reports/"unit-relink"/label, {"proof.json": json.dumps(proof, sort_keys=True, indent=2)+"\n",
                                            path.name: candidate.decode()}, check)
    return proof


if __name__ == "__main__":
    from .config import Device
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("name")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    print(len(run(Device(args.device), args.name, args.check)["functions"]))

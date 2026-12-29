"""Source-level hypotheses for compiler-elided functions, checked as whole ARM bodies."""
import ast
from collections import ChainMap
from hashlib import sha256
import json
from pathlib import Path
import re

from elftools.elf.elffile import ELFFile

from . import build, corpus_constants, corpus_data, corpus_locals, donor_functions, driver, kernel_trial, source_trial
from .config import ConfigError
from .elfmod import Module

NOINLINE = b"__attribute__((__noinline__)) "
USED = b"__attribute__((__noinline__, __used__)) "


def messages(data, name, targets, literals):
    """Suggest a single active diagnostic. Retain the arguments and all conversions."""
    _, start, end = donor_functions.definition(data, name)
    clean = donor_functions.mask(data)
    clean = re.sub(rb"^[ \t]*#if[ \t]+0[ \t]*\n[^#{}]*?^[ \t]*#endif[ \t]*$",
                   lambda m: b" " * len(m[0]), clean, flags=re.M)
    prefixes = re.findall(rb'(?m)^#define\s+pr_fmt\(fmt\)[ \t]+"([^"\\]*)"[ \t]+fmt,[ \t]+__func__[ \t]*$', data)
    pattern = rb'\b(dev_dbg|pr_debug)\s*\(\s*(?:[\w.> -]+,\s*)?("(?:[^"\\]|\\.)*")'
    for m in re.compile(pattern).finditer(data, start, end):
        if clean[m.start():m.end(1)] != m[1]:
            continue
        try:
            text = ast.literal_eval(m[2].decode("ascii"))
        except (ValueError, SyntaxError, UnicodeDecodeError):
            continue
        if not text:
            continue
        if m[1] == b"dev_dbg":
            for target, macro in (("_dev_info", b"dev_info"), ("dev_err", b"dev_err"), ("dev_warn", b"dev_warn")):
                if target in targets and text in literals:
                    yield data[:m.start()]+macro+data[m.end(1):], dict(offset=m.start(), target=target,
                                                                     macro=macro.decode(), literal=text)
        elif len(prefixes) == 1 and "printk" in targets:
            for severity, macro in (("3", b"pr_err"), ("4", b"pr_warn"), ("6", b"pr_info")):
                prefix = "\x01"+severity+prefixes[0].decode("ascii", "replace")
                for value in sorted(literals):
                    if not value.startswith(prefix) or not value.endswith(text):
                        continue
                    tag = value[len(prefix):-len(text)]
                    if not re.fullmatch(r"[ A-Za-z0-9_.:-]{0,48}", tag) or value != prefix+tag+text:
                        continue
                    pos = m.start(2)+1
                    yield (data[:m.start()]+macro+data[m.end(1):pos]+tag.encode()+data[pos:],
                           dict(offset=m.start(), target="printk", macro=macro.decode(), literal=value))


def bind_constants(image, obj, module, name, body, *, switch=False):
    """Resolve whole per-function literal arrays with no pointers or overlapping objects."""
    bounds = tuple(corpus_data.address(image, k) for k in corpus_data.REGIONS[".rodata"][1:3])
    if None in bounds:
        return
    entries = kernel_trial.layout(obj)
    targets = {r[0] for (_, k), r in body[1].items() if k in (43, 44) and len(r) == 1 and r[0] in entries}
    if not targets:
        return
    bases, names, proof = {}, {}, []
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        sections = list(elf.iter_sections())
        symbols = list(elf.get_section_by_name(".symtab").iter_symbols())
        for target in sorted(targets):
            section, index, offset = target
            label, size = entries[target]
            owner = (label == ".Lswitch.table."+name if switch else label.startswith(".L__const."+name+"."))
            if (index or section not in (".rodata", ".rodata.cst8", ".rodata.cst16", ".rodata.cst32")
                    or not owner or image.addresses.get(label)):
                return
            sec = elf.get_section_by_name(section)
            if sec["sh_flags"] & 7 != 2 or sec["sh_type"] != "SHT_PROGBITS":
                return
            overlaps = [s for s in symbols if isinstance(s["st_shndx"], int)
                        and sections[s["st_shndx"]].name == section and s["st_size"]
                        and s["st_value"] < offset+size and s["st_value"]+s["st_size"] > offset]
            if (len(overlaps) != 1 or overlaps[0].name != label or overlaps[0]["st_info"]["type"] != "STT_OBJECT"
                    or overlaps[0]["st_info"]["bind"] != "STB_LOCAL"):
                return
            raw, refs = module.sections[section]
            if offset+size > len(raw) or any(at < offset+size and at+4 > offset for at, _ in refs):
                return
            data = raw[offset:offset+size]
            hit = corpus_constants.locate(image, bounds, data, {})
            if not hit or (hit[0]-offset) % max(1, sec["sh_addralign"]):
                return
            bases[target] = label, size
            names[label] = {hit[0]}
            proof.append(dict(symbol=label, address=hit[0], size=size, sha256=sha256(data).hexdigest(),
                              section=section, offset=offset))
    resolved, used = corpus_locals.rewrite(body, bases)
    if used != targets:
        return
    return resolved, names, proof


def constants(image, obj, module, name, body):
    bound = bind_constants(image, obj, module, name, body)
    if not bound:
        return
    resolved, names, proof = bound
    comparison = driver.compare_body(image.data, image.origin, image.spans[name], resolved,
                                     ChainMap(names, image.addresses))
    if comparison["status"] == "agree":
        return comparison, proof


def proposals(cfg, name, image, data):
    if cfg.get("diagnostic_edits") and (b"dev_dbg" in data or b"pr_debug" in data):
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
        cs = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        cs.detail = True
        calls = ("printk", "_dev_info", "dev_err", "dev_warn")
        labels = {next(iter(image.addresses[k]))-image.origin: [k] for k in calls
                  if len(image.addresses.get(k, ())) == 1}
        info, _ = driver.disassemble(cs, image.data, image.origin, labels, image.spans[name])
        literals = {json.loads(s) for s in info["references"] if s.startswith('"') and s.endswith('"')}
        for source, edit in messages(data, name, info["direct_targets"], literals):
            for annotation in (NOINLINE, USED):
                yield source, annotation, [], edit
    limit = cfg.get("unroll", {}).get(name)
    if limit is not None:
        if type(limit) is not int or not 0 < limit <= 10000:
            raise ConfigError("invalid inline unroll threshold")
        yield data, NOINLINE, ["-mllvm", "-unroll-threshold="+str(limit)], dict(unroll=limit)


def retry(cfg, image, data, result, tc, headers, base, work, check):
    name, src, offset = result["symbol"], result["source"], result["offset"]
    if result["original_emitted"] or not result["inline_sites"] or result["status"] == "agree":
        return result
    for i, (source, annotation, flags, edit) in enumerate(proposals(cfg, name, image, data)):
        candidate = source[:offset]+annotation+source[offset:]
        opts = dict(tc, flags=tc["flags"]+flags)
        def compile_one(suffix):
            objects, deps, diagnostics = source_trial.compile_sources(base/(str(i)+suffix), {src: candidate}, opts)
            if deps != headers:
                raise ConfigError(f"changed include set for {name}")
            return objects[src], diagnostics
        path, warnings = compile_one("a")
        module = Module(path, named_arm_calls=True)
        bodies = [b for (_, n), b in module.bodies().items() if n == name]
        if len(bodies) != 1 or not bodies[0]:
            continue
        body = bodies[0]
        proof = []
        verdict = driver.compare_body(image.data, image.origin, image.spans[name], body, image.addresses)
        if verdict["status"] == "unresolved":
            match = constants(image, path, module, name, body)
            if not match:
                continue
            verdict, proof = match
        if verdict["status"] != "agree":
            continue
        second, logs = compile_one("b")
        if path.read_bytes() != second.read_bytes() or logs != warnings:
            raise ConfigError(f"unstable inline adaptation {name}")
        archive = work/"inline-recovery"/name/sha256(candidate+path.read_bytes()).hexdigest()
        for rel, blob in ((src, candidate), (str(Path(src).with_suffix(".o")), path.read_bytes())):
            dest = archive/rel
            if not check and not dest.exists():
                build.put(dest, blob)
            if not dest.is_file() or dest.read_bytes() != blob:
                raise ConfigError(f"missing or changed inline artifact {dest}")
        return dict(result, control=result, trial_sha256=sha256(candidate).hexdigest(),
                    object_sha256=build.digest(path), comparison=verdict, size=len(body[0]), status="agree",
                    annotation=annotation.decode(), warnings=warnings, flags=flags, adaptation=edit,
                    archive=str(archive), constants=proof)
    return result

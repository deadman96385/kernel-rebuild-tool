"""Compare a private platform driver built against prepared ARM Linux headers."""
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

from . import build, driver
from .config import ConfigError
from .elfmod import Module


def layout(obj):
    """Index only unambiguous, sized object and function entries."""
    names, locations = defaultdict(list), defaultdict(list)
    with obj.open("rb") as f:
        elf = ELFFile(f)
        sections = list(elf.iter_sections())
        if elf["e_machine"] != "EM_ARM" or elf["e_type"] != "ET_REL" or not elf.little_endian:
            raise ConfigError("expected a little-endian ARM trial object")
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            index = sym["st_shndx"]
            if not isinstance(index, int) or index == 0 or not sym["st_size"]:
                continue
            kind = sym["st_info"]["type"]
            if kind not in ("STT_FUNC", "STT_OBJECT"):
                continue
            if kind == "STT_FUNC" and sym["st_value"] & 1:
                raise ConfigError("unexpected Thumb code in kernel trial")
            sec = sections[index].name
            entry = (sec, 0, sym["st_value"])
            names[sym.name].append((entry, sym["st_size"]))
            locations[entry].append(sym.name)
    return {items[0][0]: (name, items[0][1]) for name, items in names.items()
            if len(items) == 1 and len(locations[items[0][0]]) == 1
            and len([s for s in sections if s.name == items[0][0][0]]) == 1}


def compare_tables(module, entries, meta, data, origin, addresses):
    """Validate every table byte, resolving each ABS32 pointer to its actual target."""
    tables = meta.get("tables") or {meta["driver"]: 92, meta["match"]: 392, "dev_attr_"+meta["attribute"]: 16}
    if meta.get("family") == "dual-supply":
        # Restrict duplicate dev_attr names to the address in the uniquely named group.
        # Verify the attribute's string, callbacks and every non-relocated byte below.
        addresses = addresses.copy()
        arrays = addresses.get(meta["group"]["array"], ())
        at = next(iter(arrays))-origin if len(arrays) == 1 else -1
        for i, attr in enumerate(meta["group"]["attributes"]):
            name = attr["symbol"]
            if (0 <= at and at+4*i+4 <= len(data) and attr["address"] in addresses.get(name, ())
                    and struct.unpack_from("<I", data, at+4*i)[0] == attr["address"]):
                addresses[name] = {attr["address"]}
            else:
                addresses[name] = set()
    objects = {name: (loc, size) for loc, (name, size) in entries.items()}
    param = meta.get("parameter")
    results = {}
    for name, size in tables.items():
        result = results[name] = dict(status="unresolved")
        if len(addresses.get(name, ())) != 1 or name not in objects:
            continue
        (section, _, start), length = objects[name]
        if size != length:
            result.update(status="size-diff", stock=size, trial=length)
            continue
        if section not in module.sections:
            continue
        buf, refs = module.sections[section]
        if param and name == param["symbol"]:
            if section != "__param" or {(pos-start, kind) for pos, kind in refs if start <= pos < start+size} != {
                    (0, 2), (8, 2), (16, 2)}:
                continue
        at = next(iter(addresses[name]))-origin
        if at < 0 or at+size > len(data) or start+size > len(buf):
            continue
        linked = bytearray(data[at:at+size])
        pointers = []
        for (pos, kind), targets in sorted(refs.items()):
            if not start <= pos < start+size:
                continue
            offset = pos-start
            if kind != 2 or len(targets) != 1 or offset % 4:
                break
            ptr, = struct.unpack_from("<I", linked, offset)
            target = targets[0]
            if param and name == param["symbol"]:
                label = {0: param["string"], 8: param["ops"], 16: param["state"]}[offset]
                equal = addresses.get(label) == {ptr}
                if offset == 0:
                    text = (param["module"]+"."+param["name"]).encode("ascii")+b"\0"
                    obj = module.sections.get(target[0], (b"",))[0]
                    equal = (equal and entries.get(target) == (label, len(text))
                             and obj.startswith(text, target[2]) and ptr >= origin and data.startswith(text, ptr-origin))
                elif offset == 8:
                    equal = equal and target == ("external", label, 0)
                else:
                    equal = equal and target[0] == ".bss" and entries.get(target) == (label, 4)
            elif target[0] == "string":
                label = repr(target[1])
                equal = ptr >= origin and data.startswith(target[1]+b"\0", ptr-origin)
            elif target in entries:
                label = entries[target][0]
                equal = addresses.get(label) == {ptr}
            elif (target[0] == "external" and target[2] == 0
                  and target[1] in meta.get("external_callbacks", ())):
                label = target[1]
                equal = addresses.get(label) == {ptr}
            else:
                break
            if not equal:
                result.update(status="target-diff", offset=offset, target=label)
                break
            pointers.append(label)
            linked[offset:offset+4] = bytes(4)
        else:
            expected = buf[start:start+size]
            if linked != expected:
                result.update(status="data-diff", offset=next(i for i in range(size) if linked[i] != expected[i]))
            else:
                result.update(status="agree", size=size, checked_targets=pointers)
    return results


def compare(obj, meta, data, origin, addresses, selected):
    module = Module(obj, named_arm_calls=True)
    entries = layout(obj)
    tables = compare_tables(module, entries, meta, data, origin, addresses)
    functions = compare_functions(module, entries, tables, meta, data, origin, addresses, selected)
    return dict(tables=tables, functions=functions)


def compare_functions(module, entries, tables, meta, data, origin, addresses, selected):
    """Require local references to resolve independently before comparing code."""
    bodies = module.bodies()
    functions = {}
    for name, span in selected.items():
        matches = [b for (sec, n), b in bodies.items() if n == name]
        if len(matches) != 1 or not matches[0] or "reason" in span:
            functions[name] = dict(status="unresolved")
            continue
        code, refs = matches[0]
        resolved = {}
        for key, targets in refs.items():
            if key[1] in (43, 44) and len(targets) == 1 and targets[0] in entries:
                label = entries[targets[0]][0]
                if (label in tables and tables[label]["status"] == "agree"
                        or targets[0][0] == ".text" and label in selected and (".text", label) in bodies
                        and selected[label].get("size") == entries[targets[0]][1]
                        or targets[0][0] == ".bss" and entries[targets[0]][1] == 4
                        and label in meta.get("state_symbols", ())
                        or targets[0][0] == ".bss" and label in meta.get("verified_bss_bases", ())
                        and tables.get(label) == dict(status="bss-extent", size=entries[targets[0]][1])):
                    targets = (("external", label, 0),)
            resolved[key] = targets
        functions[name] = driver.compare_body(data, origin, span, (code, resolved), addresses)
    return functions


def register_flags(profile):
    """Optional LLVM backend setting. Never apply per symbol."""
    if "arm_csr_order" not in profile:
        return []
    order = profile["arm_csr_order"]
    if (not isinstance(order, list) or not order or any(type(n) is not int or n not in range(4, 12) for n in order)
            or len(set(order)) != len(order)):
        raise ConfigError("arm_csr_order must contain distinct A32 register numbers from 4 through 11")
    return ["-mllvm", "-arm-csr-order="+",".join(map(str, order))]


def kernel_flags(dev, compiler):
    config = dev.out/".config"
    if not config.is_file() or not (dev.out/"include/generated/autoconf.h").is_file():
        raise ConfigError("kernel_trial needs prepared base.out headers")
    resource = subprocess.check_output([compiler, "-print-resource-dir"], text=True).strip()
    src, out = dev.base, dev.out
    includes = [src/"arch/arm/include", out/"arch/arm/include/generated/uapi", out/"arch/arm/include/generated",
                src/"include", out/"include", src/"arch/arm/include/uapi", src/"include/uapi", out/"include/generated/uapi"]
    return ["--target=armv7a-linux-gnueabi", "-march=armv7-a", "-marm", "-msoft-float", "-mabi=aapcs-linux",
             "-fshort-wchar", "-ffreestanding", "-fno-pic", "-fno-strict-aliasing", "-fno-common",
             "-fomit-frame-pointer", "-fstack-protector-strong", "-mno-global-merge", "-O2", "-nostdinc",
             "-isystem", resource+"/include", *("-I"+str(p) for p in includes),
             "-include", str(src/"include/linux/kconfig.h"), "-D__KERNEL__", "-D__LINUX_ARM_ARCH__=7", "-Uarm",
             '-DKBUILD_BASENAME="trial"', '-DKBUILD_MODNAME="trial"', "-std=gnu89",
             "-Werror=implicit-function-declaration", "-Werror=incompatible-pointer-types"]


def run(dev, compiler, source, folder, check, meta, data, origin, addresses, selected, compile_twice, archive,
        replay_rows=None, profile=None):
    """Use a single compiler for the complete built-in. No Kbuild changes or installation."""
    config = dev.out/".config"
    flags = kernel_flags(dev, compiler)+register_flags(profile or {})
    if meta.get("parameter"):
        flags[flags.index('-DKBUILD_MODNAME="trial"')] = '-DKBUILD_MODNAME="'+meta["parameter"]["module"]+'"'
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        obj = compile_twice(Path(tmp), compiler, source, flags)
        results = compare(obj, meta, data, origin, addresses, selected)
        lines = source.splitlines()
        registration = f"module_platform_driver({meta.get('driver')});"
        for name, verdict in results["functions"].items():
            matches = [i for i, line in enumerate(lines, 1)
                       if line.startswith(("static ", "int ")) and " "+name+"(" in line]
            if len(matches) == 1:
                verdict["source_line"] = matches[0]
            elif "driver" in meta and name in (meta["driver"]+"_init", meta["driver"]+"_exit") and lines.count(registration) == 1:
                verdict["source_line"] = lines.index(registration)+1
        if replay_rows:
            from .supply_replay import kernel_replay
            results["replay"] = kernel_replay(data, origin, addresses, replay_rows, meta, obj, Module(obj).imports)
        return dict(compiler=str(compiler), compiler_sha256=build.digest(compiler), flags=flags,
                    base_config_sha256=build.digest(config), base_revision=dev.base_rev,
                    autoconf_sha256=sha256((dev.out/"include/generated/autoconf.h").read_bytes()).hexdigest(),
                    **archive(folder, source, obj, check), **results)

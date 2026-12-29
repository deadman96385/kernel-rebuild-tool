"""Audit independent ARM module provider graphs without granting stock or recovery credit."""
import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
import struct

from elftools.elf.elffile import ELFFile

from . import build, builtins, bundle_audit, elfmod, native, stock
from .config import Device
from .corpus_profile import checked_file, require, save, tsv
from .workspace import identifier


@dataclass
class Module:
    name: str
    imports: set
    versions: dict
    exports: dict
    depends: tuple


def versions(data):
    require(len(data) % 64 == 0, "misaligned ARM __versions")
    result = {}
    for crc, raw in struct.iter_unpack("<I60s", data):
        name, nul, padding = raw.partition(b"\0")
        require(name and nul and not any(padding), "bad version name")
        name = name.decode("ascii")
        require(name not in result, f"duplicate version for {name}")
        result[name] = crc
    return result


def read_module(path):
    """Read ARM metadata and prove exported names, classes and CRC slots without loading .text."""
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        require(elf.elfclass == 32 and elf.little_endian and elf["e_machine"] == "EM_ARM"
                and elf["e_type"] == "ET_REL", f"expected ARM ELF module {path}")
        sections = list(elf.iter_sections())
        named = {s.name: i for i, s in enumerate(sections)}
        counts = Counter(s.name for s in sections)
        for key in (".symtab", ".modinfo", ".gnu.linkonce.this_module"):
            require(counts[key] == 1, f"missing or duplicate {key}")
        require(counts["__versions"] <= 1 and not counts["__version_ext_names"]
                and not counts["__version_ext_crcs"], "unsupported module version format")
        info = sections[named[".modinfo"]].data().split(b"\0")
        names = [x[5:].decode("ascii") for x in info if x.startswith(b"name=")]
        name = elfmod.legacy_name(elf)
        require(name and names in ([], [name]) and name != "vmlinux", "unknown or conflicting module name")
        deps = [x[8:].decode("ascii") for x in info if x.startswith(b"depends=")]
        require(len(deps) == 1, f"missing or duplicate depends for {name}")
        depends = tuple(deps[0].split(",")) if deps[0] else ()
        require(len(set(depends)) == len(depends) and all(depends), f"invalid dependencies for {name}")
        ver = versions(sections[named["__versions"]].data()) if "__versions" in named else {}
        table = sections[named[".symtab"]]
        labels, raw = sections[table["sh_link"]].data(), table.data()
        require(table["sh_entsize"] == 16 and len(raw) % 16 == 0, "invalid ARM symbol table")

        def label(pos):
            end = labels.find(b"\0", pos)
            require(end >= pos, "bad module symbol name")
            return labels[pos:end].decode("ascii")

        imports, crcs = set(), {}
        for pos, value, _, flags, _, idx in struct.iter_unpack("<IIIBBH", raw):
            if not pos:
                continue
            if not idx and flags >> 4 in (1, 2):
                symbol = label(pos)
                require(symbol and symbol not in imports, f"duplicate import {symbol}")
                imports.add(symbol)
            elif idx == 0xfff1 and labels.startswith(b"__crc_", pos):
                symbol = label(pos)[6:]
                require(symbol and symbol not in crcs, f"duplicate export CRC {symbol}")
                crcs[symbol] = value

        def slots(key):
            """R_ARM_ABS32 is the only supported relocation on these legacy tables."""
            require(counts[key] == 1, f"missing or ambiguous {key}")
            sec = sections[named[key]]
            require(sec["sh_flags"] == 2 and sec["sh_type"] == "SHT_PROGBITS", f"bad {key} flags")
            data, result = sec.data(), {}
            for rel in sections:
                if rel["sh_type"] not in ("SHT_REL", "SHT_RELA") or rel["sh_info"] != named[key]:
                    continue
                require(rel["sh_type"] == "SHT_REL" and rel["sh_link"] == named[".symtab"],
                        f"unsupported {key} relocation table")
                for at, tag in struct.iter_unpack("<II", rel.data()):
                    ref = tag >> 8
                    require(tag & 255 == 2 and 0 < ref < len(raw)//16 and at % 4 == 0
                            and at+4 <= len(data) and at not in result, f"invalid {key} reference")
                    pos, value, _, _, _, idx = struct.unpack_from("<IIIBBH", raw, ref*16)
                    addend, = struct.unpack_from("<I", data, at)
                    result[at] = label(pos), idx, value, addend
            require(len(result)*4 == len(data), f"unbound {key} entries")
            return result

        exports = {}
        for suffix in ("", "_gpl", "_unused", "_unused_gpl", "_gpl_future"):
            key, crc_key = "__ksymtab"+suffix, "__kcrctab"+suffix
            if key not in named and crc_key not in named:
                continue
            require(counts["__ksymtab_strings"] == 1, "missing or duplicate export strings")
            strings = sections[named["__ksymtab_strings"]].data()
            table_slots, crc_slots = slots(key), slots(crc_key)
            require(len(table_slots) == 2*len(crc_slots), "unpaired export tables")
            for at in range(0, len(crc_slots)*4, 4):
                symbol, idx, _, addend = table_slots[at*2]
                _, target, base, delta = table_slots[at*2+4]
                require(symbol and 0 < idx < len(sections) and not addend and symbol not in exports
                        and target == named["__ksymtab_strings"]
                        and strings.startswith(symbol.encode("ascii")+b"\0", base+delta),
                        f"unbound export name {symbol}")
                require(crc_slots[at] == ("__crc_"+symbol, 0xfff1, crcs.get(symbol), 0),
                        f"unbound CRC for {symbol}")
                exports[symbol] = "EXPORT_SYMBOL"+suffix.upper(), crcs[symbol]
        require(exports.keys() == crcs.keys(), "orphan module CRC")
    return Module(name, imports, ver, exports, depends)


def crc(value):
    return "" if value is None else f"0x{value:08x}"


def providers(kernel, modules, auxiliary):
    require(auxiliary <= modules.keys() and "vmlinux" not in modules, "invalid module scope")
    result = defaultdict(list)
    for symbol, (kind, value) in kernel.items():
        result[symbol].append(("kernel", "vmlinux", kind, value))
    for name, module in sorted(modules.items()):
        require(name == module.name, "inconsistent module identity")
        for symbol, (kind, value) in module.exports.items():
            result[symbol].append(("auxiliary" if name in auxiliary else "module", name, kind, value))
    return result


def graph(modules, kernel, auxiliary=frozenset()):
    """Resolve one side independently. Never borrow an exporter from the opposite graph."""
    index = providers(kernel, modules, auxiliary)
    links, pairs, metadata = {}, {}, {}
    conflicts = {key: rows for key, rows in sorted(index.items()) if len(rows) != 1}
    for consumer, module in sorted(modules.items()):
        scope = "auxiliary" if consumer in auxiliary else "module"
        seen = defaultdict(list)
        required = set()
        for symbol in sorted(module.imports | module.versions.keys() | {"module_layout"}):
            layout = symbol == "module_layout"
            imported = symbol in module.imports
            version = module.versions.get(symbol)
            matches = index.get(symbol, ())
            issues = []
            owner = kind = owner_scope = ""
            value = None
            if not imported and not layout:
                issues.append("version-without-import")
            if len(matches) != 1:
                issues.append("provider-conflict" if matches else "unresolved")
            else:
                owner_scope, owner, kind, value = matches[0]
                if owner == consumer:
                    issues.append("self-provider")
                elif layout and owner_scope != "kernel":
                    issues.append("nonkernel-layout")
                elif imported and owner_scope != "kernel":
                    seen[owner].append((symbol, version is not None))
                    if version is not None:
                        required.add(owner)
                if version is not None and value != version:
                    issues.append("wrong-crc")
            if version is None:
                issues.append("unversioned")
            links[consumer, symbol] = dict(scope=scope, consumer=consumer, symbol=symbol, imported=imported,
                                          version=crc(version), provider_scope=owner_scope, provider=owner,
                                          export_class=kind, provider_crc=crc(value), issues="|".join(issues))
        declared = set(module.depends)
        metadata[consumer] = dict(scope=scope, declared=list(module.depends), versioned=sorted(required),
                                  missing=sorted(required-declared), extra=sorted(declared-required),
                                  unknown=sorted(declared-modules.keys()))
        for owner, group in sorted(seen.items()):
            count = sum(v for _, v in group)
            coverage = "mixed" if 0 < count < len(group) else "versioned" if count else "unversioned"
            pairs[consumer, owner] = dict(scope=scope, consumer=consumer, provider=owner,
                                         provider_scope="auxiliary" if owner in auxiliary else "module",
                                         imports=len(group), versioned=count, unversioned=len(group)-count,
                                         coverage=coverage, declared=owner in declared)
    return links, pairs, metadata, conflicts


def export_delta(a, b):
    def show(v):
        return dict(export_class=v[0], crc=crc(v[1])) if v is not None else None
    return {key: dict(stock=show(a.get(key)), candidate=show(b.get(key)))
            for key in sorted(a.keys() | b.keys()) if a.get(key) != b.get(key)}


def compare(stock_modules, trial_modules, stock_kernel, trial_kernel):
    require(stock_modules.keys() <= trial_modules.keys(), "unpaired stock modules")
    aux = trial_modules.keys()-stock_modules.keys()
    old = graph(stock_modules, stock_kernel)
    new = graph(trial_modules, trial_kernel, aux)
    report = dict(scope="Dependency evidence only. No stock, function or hardware credit.",
                  paired=sorted(stock_modules), auxiliary=sorted(aux), graphs={},
                  export_differences={}, dependency_differences={})
    for name in sorted(stock_modules.keys() | {"vmlinux"}):
        if name == "vmlinux":
            delta = export_delta(stock_kernel, trial_kernel)
        else:
            a, b = stock_modules[name], trial_modules[name]
            delta = export_delta(a.exports, b.exports)
            if a.depends != b.depends:
                report["dependency_differences"][name] = dict(removed=sorted(set(a.depends)-set(b.depends)),
                                                               added=sorted(set(b.depends)-set(a.depends)))
        if delta:
            report["export_differences"][name] = delta
    links, pairs = [], []
    for side, (imports, edges, metadata, conflicts) in (("stock", old), ("candidate", new)):
        ordinary = [row for row in edges.values() if row["scope"] == row["provider_scope"] == "module"]
        stats = dict(dependencies=metadata, provider_conflicts=conflicts,
                     paired_edges=Counter(r["coverage"] for r in ordinary),
                     paired_imports=sum(r["imports"] for r in ordinary),
                     paired_versioned=sum(r["versioned"] for r in ordinary),
                     auxiliary_edges=len(edges)-len(ordinary),
                     mixed_pairs=[list(k) for k, r in edges.items() if r["coverage"] == "mixed"],
                     issues=Counter(v for r in imports.values() for v in r["issues"].split("|") if v),
                     provider_scopes=Counter(r["provider_scope"] or "unbound" for r in imports.values()),
                     unresolved=[list(k) for k, r in imports.items() if "unresolved" in r["issues"]],
                     dependency_discrepancies=sorted(k for k, r in metadata.items()
                                                      if r["unknown"] or r["missing"] or r["extra"]))
        report["graphs"][side] = stats
        pairs.extend(dict(side=side, **row) for row in edges.values())
        for key, row in imports.items():
            a, b = old[0].get(key), new[0].get(key)
            if row["scope"] == "auxiliary":
                changes = ["auxiliary-only"]
            elif not a or not b:
                changes = ["candidate-only" if b else "stock-only"]
            else:
                changes = [field for field in ("imported", "version", "provider_scope", "provider",
                                                 "export_class", "provider_crc", "issues")
                           if a[field] != b[field]]
            links.append(dict(side=side, **row, changed="|".join(changes)))
    report["versions_added"] = sum(not a["version"] and bool(new[0][k]["version"])
                                   for k, a in old[0].items() if k in new[0])
    report["versions_removed"] = sum(bool(a["version"]) and not new[0][k]["version"]
                                     for k, a in old[0].items() if k in new[0])
    return report, links, pairs


def declarations(lines, owners, modules):
    """Cross-check each independent module's actual export tuple with its own MODPOST manifest."""
    declared = {owner: {} for owner in owners.values()}
    for line in lines:
        parts = line.split("\t")
        require(len(parts) == 4, "unsupported module symvers format")
        value, symbol, path, kind = parts
        require(path in owners and symbol and re.fullmatch(r"0x[0-9a-fA-F]{8}", value),
                f"unknown module export owner or invalid CRC for {symbol}")
        table = declared[owners[path]]
        require(symbol not in table, f"duplicate module manifest export {symbol}")
        table[symbol] = kind, int(value, 16)
    for owner, entries in declared.items():
        require(entries == modules[owner].exports, f"module export manifest differs from ELF for {owner}")


def kernel_exports(data):
    return bundle_audit.tables(data, *builtins.symbol_table(data))


def run(dev, bundle, trial, output=None, check=False):
    require(output is not None or not check, "--check needs --output")
    base = dev.work/"source-bundles"/identifier(bundle)
    root = dev.work/"independent"/bundle/identifier(trial)
    require(root.resolve() == root, "unexpected build root")
    cfg = json.loads((base/"build.json").read_bytes())
    require(cfg["selection"] == dev.raw["source_bundle"][bundle], "changed bundle selection")
    checked_file(dev.stock_kernel, cfg["stock_sha256"])
    files, pins = bundle_audit.paths(root, cfg)
    manifest = list(stock.read(dev.reports/"modules.tsv"))
    require(len(manifest) == len(cfg["module_files"]) and {r["file"] for r in manifest} == cfg["module_files"].keys(),
            "unexpected or duplicate stock module")
    original = kernel_exports(stock.kernel_bytes(dev.stock_kernel))
    actual = kernel_exports(files[bundle_audit.PAYLOAD].read_bytes())
    bundle_audit.check_abi(original, actual, files["Module.symvers"].read_text().splitlines())
    inputs = dict(stock_kernel=cfg["stock_sha256"], build=build.digest(base/"build.json"),
                  artifacts=pins, modules_tsv=build.digest(dev.reports/"modules.tsv"), symvers={})
    before, after, names = {}, {}, {}
    for label, spec in sorted(cfg["modules"].items()):
        owners = {}
        for rel in sorted(spec["files"]):
            key = label+"/"+rel
            path = files["modules/"+key]
            mod = read_module(path)
            require(mod.name not in after and key not in names, f"duplicate candidate {mod.name}")
            names[key] = mod.name
            after[mod.name] = mod
            owners[str(path.with_suffix(""))] = mod.name
        symvers = root/"module-trials"/identifier(label)/"build/Module.symvers"
        require(symvers.is_file() and symvers.resolve() == symvers, f"missing module manifest {label}")
        declarations(symvers.read_text().splitlines(), owners, after)
        inputs["symvers"][label] = build.digest(symvers)
    for row in manifest:
        image = row["file"]
        path = dev.stock/native.relative(image)
        checked_file(path, row["sha256"])
        mod = read_module(path)
        require(mod.name == names.get(cfg["module_files"][image]) == row["name"] and mod.name not in before,
                f"ambiguous stock mapping {image}")
        before[mod.name] = mod
    report, links, pairs = compare(before, after, original, actual)
    report.update(bundle=bundle, trial=trial, inputs=inputs, module_names=names)
    if output is not None:
        data = {"imports.tsv": tsv(links),
                "providers.tsv": tsv(pairs, "side scope consumer provider provider_scope imports versioned "
                                           "unversioned coverage declared".split())}
        report["reports"] = {k: sha256(v.encode()).hexdigest() for k, v in data.items()}
        data["dependencies.json"] = json.dumps(report, indent=2, sort_keys=True)+"\n"
        save(Path(output), data, check)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("device", "bundle", "trial"):
        parser.add_argument(field)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    result = run(Device(args.device), args.bundle, args.trial, args.output, args.check)
    for key, value in result["graphs"].items():
        print(key, value["paired_edges"], value["paired_imports"], value["issues"])
    print("Auxiliary modules", result["auxiliary"])
    print("Changed exports", sum(map(len, result["export_differences"].values())))

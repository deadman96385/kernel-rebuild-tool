"""Compare complete clean builds to each other and to stock without granting any function credit."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct

from . import build, builtins, corpus_metadata, elfmod, image, independent_build, native, stock
from .config import Device
from .corpus_profile import checked_file, require, save
from .workspace import identifier


KERNEL = "arch/arm/boot/zImage"
PAYLOAD = "arch/arm/boot/Image"
ARCHIVE = "usr/initramfs_data.cpio.gz"


def difference(a, b):
    n = min(len(a), len(b))
    first = None
    if a != b:
        first = next((i for i in range(n) if a[i] != b[i]), n)
    return dict(equal=a == b, first_difference=first, stock_bytes=len(a), candidate_bytes=len(b),
                stock_sha256=sha256(a).hexdigest(), candidate_sha256=sha256(b).hexdigest())


def tables(data, origin, symbols):
    """Associate each ARM kernel export with its name, address, export class and exact CRC slot."""
    from collections import defaultdict
    index = defaultdict(list)
    for pos, _, name in symbols:
        index[name].append(pos)
    records = {}
    for suffix in ("", "_gpl", "_unused", "_unused_gpl", "_gpl_future"):
        bounds = []
        for label in ("ksymtab", "kcrctab"):
            for edge in ("start", "stop"):
                places = index[f"__{edge}___{label}{suffix}"]
                require(len(places) == 1, f"missing or repeated {label} boundary")
                bounds.append(places[0])
        a, b, c, d = bounds
        require(0 <= a <= b <= len(data) and 0 <= c <= d <= len(data) and not any(p % 4 for p in bounds)
                and b-a == 2*(d-c), "invalid export table sizes")
        for offset in range(a, b, 8):
            value, pointer = struct.unpack_from("<II", data, offset)
            pos = pointer-origin
            require(0 <= pos < len(data), "bad export name pointer")
            stop = data.find(b"\0", pos, pos+1024)
            require(stop > pos, "bad export name")
            name = data[pos:stop].decode("ascii")
            crc = c+(offset-a)//2
            require(name not in records and value-origin in index[name]
                    and index["__kcrctab_"+name] == [crc], f"unbound export {name}")
            records[name] = ("EXPORT_SYMBOL"+suffix.upper(), struct.unpack_from("<I", data, crc)[0])
    require(records, "no export records")
    return records


def check_abi(original, actual, lines):
    declared = {}
    for line in lines:
        crc, name, owner, kind = line.split("\t")
        require(name not in declared and owner == "vmlinux", "unexpected export owner or duplicate")
        declared[name] = kind, int(crc, 16)
    require(declared == actual, "Module.symvers and linked export tables disagree")
    return dict(identical=original == actual, classes=Counter(x[0] for x in actual.values()),
                changed_classes=sorted(n for n in actual.keys() & original.keys() if actual[n][0] != original[n][0]))


def exports(data, symbols, lines):
    """Check the complete CRC inventory, including absent and additional exports."""
    original, actual = {}, {}
    for pos, kind, name in symbols:
        if name.startswith("__kcrctab_") and kind in "rR":
            label = name[len("__kcrctab_"):]
            require(label and label not in original and 0 <= pos <= len(data)-4 and pos % 4 == 0,
                    "ambiguous stock CRC entry")
            original[label], = struct.unpack_from("<I", data, pos)
    for line in lines:
        value, label, owner, *_ = line.split("\t")
        require(owner == "vmlinux" and label not in actual, "unexpected export owner or duplicate")
        actual[label] = int(value, 16)
    require(original and actual, "empty export set")
    common = original.keys() & actual.keys()
    changed = sorted(name for name in common if original[name] != actual[name])
    return dict(stock=len(original), candidate=len(actual), matching=len(common)-len(changed), changed=changed,
                absent=sorted(original.keys()-actual.keys()), extra=sorted(actual.keys()-original.keys()))


def paths(root, cfg):
    out = root/"linked/rebuild/out/kernel"
    result = {rel: out/rel for rel in (KERNEL, PAYLOAD, ARCHIVE, "vmlinux", "Module.symvers", ".config",
                                      "certs/signing_key.x509")}
    for label, group in cfg["modules"].items():
        folder = root/"module-trials"/identifier(label)/"build"
        require({p.relative_to(folder).as_posix() for p in folder.rglob("*.ko")} == set(group["files"]),
                "changed built module inventory")
        for name in group["files"]:
            result["modules/"+label+"/"+name] = folder/native.relative(name)
    pins = json.loads((root/"artifacts.json").read_bytes())
    require(result.keys() == pins.keys(), "incomplete build manifest")
    for key, path in result.items():
        require(path.resolve() == path and path.is_relative_to(root), "unsafe build artifact")
        checked_file(path, pins[key])
    require(stock.kernel_bytes(result[KERNEL]) == result[PAYLOAD].read_bytes()
            and stock.kernel_facts(result[KERNEL])[1] == result[".config"].read_bytes(),
            "compressed image, payload and configuration disagree")
    return result, pins


def repeat(first, second, deliverables):
    require(first.keys() == second.keys() and set(deliverables) <= first.keys(), "different artifact sets")
    changes = sorted(k for k in first if first[k] != second[k])
    return dict(identical=len(first)-len(changes), total=len(first), different=changes,
                delivery_differences=sorted(set(deliverables) & set(changes)))


def compare(dev, cfg, original, symbols, files, archive, modules):
    description = image.compare(dev.stock_kernel, files[KERNEL])
    body = files[PAYLOAD].read_bytes()
    details = dict(zImage=difference(dev.stock_kernel.read_bytes(), files[KERNEL].read_bytes()),
                   Image=difference(original, body), config=difference(stock.kernel_facts(dev.stock_kernel)[1],
                                                                        files[".config"].read_bytes()),
                   initramfs=difference(archive, files[ARCHIVE].read_bytes()), image=description,
                   exports=exports(original, symbols, files["Module.symvers"].read_text().splitlines()))
    root, _ = builtins.symbol_table(original)
    details["abi"] = check_abi(tables(original, root, symbols), tables(body, *builtins.symbol_table(body)),
                               files["Module.symvers"].read_text().splitlines())
    results = {}
    for name, path in sorted(cfg["module_files"].items()):
        source, candidate = dev.stock/native.relative(name), files["modules/"+path]
        checked_file(source, modules[name]["sha256"])
        diff = elfmod.compare(source, candidate)
        diff.pop("function_rows", None)
        results[name] = dict(raw=difference(source.read_bytes(), candidate.read_bytes()), elf=diff)
    return dict(kernel=details, modules=results, identical_files=sum(r["raw"]["equal"] for r in results.values()),
                elf_status=Counter(r["elf"]["status"] for r in results.values()))


def audit(dev, name, runs, check=False):
    require(1 <= len(runs) <= 2 and len(set(runs)) == len(runs), "choose one run or two distinct runs")
    base = dev.work/"source-bundles"/identifier(name)
    cfg = json.loads((base/"build.json").read_bytes())
    require(cfg["selection"] == dev.raw["source_bundle"][name], "changed source selection")
    checked_file(dev.stock_kernel, cfg["stock_sha256"])
    require(independent_build.sources(base/"inputs") == json.loads((base/"sources.json").read_bytes()),
            "changed bundle")
    modules = {r["file"]: r for r in stock.read(dev.reports/"modules.tsv")}
    require(modules.keys() == cfg["module_files"].keys(), "wrong module selection")
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, symbols = builtins.symbol_table(data)
    anchors = corpus_metadata.region(data, origin, symbols)["anchors"]
    archive = data[anchors["__initramfs_start"]:anchors["__irf_end"]]
    report = dict(bundle=name, inputs={f: build.digest(base/f) for f in ("sources.json", "build.json", "rebuild.py")},
                  runs={}, hardware="untested", scope="Whole files and export CRCs. No function or hardware credit.")
    copies = []
    for label in runs:
        root = dev.work/"independent"/name/identifier(label)
        require(root.resolve() == root, "unexpected build root")
        files, pins = paths(root, cfg)
        results = compare(dev, cfg, data, symbols, files, archive, modules)
        report["runs"][label] = dict(artifacts=pins, **results)
        copies.append(pins)
    if len(copies) == 2:
        report["repeat"] = repeat(*copies, [KERNEL, PAYLOAD, *("modules/"+p for p in cfg["module_files"].values())])
    filename = "comparison-"+"-".join(runs)+".json"
    save(dev.reports/"source-bundles"/name, {filename: json.dumps(report, sort_keys=True, indent=2)+"\n"}, check)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("bundle")
    parser.add_argument("runs", nargs="+")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    result = audit(Device(args.device), args.bundle, args.runs, args.check)
    for label, row in result["runs"].items():
        print(label, {k: v["equal"] for k, v in row["kernel"].items() if "equal" in v},
              row["identical_files"], row["elf_status"], row["kernel"]["exports"]["matching"])
    print(result.get("repeat", "one build only"))

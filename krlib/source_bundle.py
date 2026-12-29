"""Export one pinned Kbuild source tree and external modules for offline clean builds."""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
import re
from pathlib import Path
import shutil
import ssl
import struct
import subprocess

from . import build, compiler_benchmark, independent_build, linked, native, stock
from .config import Device
from .corpus_profile import checked_file, require
from .workspace import identifier


def copy(source, output, rel, pin):
    name = native.relative(rel)
    dest = output/name
    require(dest.resolve() == dest and source.resolve() == source and source.is_file(),
            "unexpected link in selected source")
    checked_file(source, pin)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, dest)
    checked_file(dest, pin)


def initramfs_clock(makefile, epoch):
    """Set only the timestamp of the default archive. Keep the kernel banner clock separate."""
    start = b"cmd_initfs = $(initramfs) -o $@"
    require(makefile.count(start) == 1 and type(epoch) is int and 0 < epoch <= 0xffffffff,
            "unsupported archive recipe")
    return makefile.replace(start, b"cmd_initfs = KBUILD_BUILD_TIMESTAMP=@"+str(epoch).encode()+b" $(initramfs) -o $@")


def write(path, data):
    build.put(path, json.dumps(data, sort_keys=True, indent=2)+"\n")


def bug_entries(data, origin, symbols, prefix):
    """A32 verbose bug records carry a pointer even when the filename follows non-string data."""
    points = []
    for key in ("__start___bug_table", "__stop___bug_table"):
        offsets = [offset for offset, _, name in symbols if name == key]
        require(len(offsets) == 1, "ambiguous ARM bug table bounds")
        points.extend(offsets)
    start, end = points
    require(0 <= start < end <= len(data) and start % 4 == 0 and (end-start) % 12 == 0,
            "unsupported ARM bug table")
    found = defaultdict(list)
    for pc, address, line, flags in struct.iter_unpack("<IIHH", data[start:end]):
        pos = address-origin
        if not 0 <= pos < len(data) or not data.startswith(prefix, pos):
            continue
        stop = data.find(b"\0", pos, pos+1024)
        require(stop > pos and line > 0 and origin <= pc < origin+len(data) and pc % 4 == 0,
                "invalid ARM bug location")
        path = data[pos+len(prefix):stop].decode("ascii")
        found[path].append((pos, line, flags))
    return found


def restore_paths(dev, tree, run, linked_data, files):
    from . import builtins
    original = stock.kernel_bytes(dev.stock_kernel)
    anchors = linked.stock_filenames(original, dev.raw["linked_trial"]["diagnostic_paths"][run])
    first = next(iter(anchors))
    root = anchors[first][:-len(first)]
    candidate = linked.location(dev, run)/"tree"
    a = bug_entries(original, *builtins.symbol_table(original), root.encode())
    b = bug_entries(linked_data, *builtins.symbol_table(linked_data), (str(candidate)+"/").encode())
    records = {}
    for rel, pin in files.items():
        require(native.relative(rel) == rel and rel.endswith(".c") and a[rel] and b[rel]
                and len({p for p, _, _ in a[rel]}) == len({p for p, _, _ in b[rel]}) == 1
                and [r[1:] for r in a[rel]] == [r[1:] for r in b[rel]], "different diagnostic site")
        path = tree/rel
        require(path.resolve() == path, "unexpected diagnostic source path")
        checked_file(path, pin)
        checked_file(candidate/rel, pin)
        records[rel] = dict(stock=a[rel], control=b[rel], filename=root+rel)
        path.write_bytes(linked.diagnostic_marker(rel, root+rel, "preserve-genksyms")+path.read_bytes())
    return records


def peripheral(data, symbols, entry):
    """Allow only an explicitly named and bounded initialized data object."""
    name, start, size = (entry[k] for k in ("name", "start", "bytes"))
    end = start+size
    require(0 <= start < end <= len(data)
            and [(off, kind) for off, kind, n in symbols if n == name] in ([(start, "D")], [(start, "d")])
            and [n for off, _, n in symbols if start <= off < end] == [name]
            and any(off == end and kind in "dD" for off, kind, _ in symbols),
            "ambiguous or unbounded peripheral data")
    blob = data[start:end]
    require(sha256(blob).hexdigest() == entry["sha256"], "peripheral data changed")
    return blob


def module_edit(data, rel, operation):
    """Keep the diagnostic spelling out of genksyms or restore a missing source export."""
    if operation == "relative-diagnostics":
        require(rel.endswith(".c") and re.fullmatch(r"[A-Za-z0-9._/-]+", rel)
                and not data.startswith(b"#line") and not data.startswith(b"#ifdef __GENKSYMS__"),
                "expected unremapped auxiliary source")
        return linked.diagnostic_marker(rel, rel, "preserve-genksyms")+data
    if operation == "preserve-genksyms":
        head, _, body = data.partition(b"\n")
        marker = re.fullmatch(rb'#line 1 "([^"\r\n]+)"', head)
        require(marker and body and rel.endswith(".c"), "expected original module diagnostic path")
        return linked.diagnostic_marker(rel, marker[1].decode("ascii"), operation)+body
    match = re.fullmatch(r"export ([A-Za-z_][A-Za-z_0-9]*)", operation)
    require(match and rel.endswith(".c") and data.endswith(b"\n"), "invalid source export")
    name = match[1].encode("ascii")
    require(name+b"(" in data and not re.search(rb'EXPORT_SYMBOL\w*\s*\(\s*'+name+rb'\b', data),
            "expected a non-exported function")
    return data+b"EXPORT_SYMBOL("+name+b");\n"


def overlay(dev, tree, spec, stock_pin, *, module=None):
    from . import builtins
    folder = dev.root/"trials"/identifier(spec["overlay"])
    checked_file(folder/"overlay.json", spec["overlay_sha256"])
    record = json.loads((folder/"overlay.json").read_bytes())
    require(record["stock_sha256"] == stock_pin, "overlay for a different stock image")
    if module is not None:
        require(record.get("module") == module and not record.get("peripheral")
                and "config_sha256" not in record and record["files"]
                and all(e["before"] for e in record["files"].values()), "unexpected module overlay")
    else:
        require("module" not in record, "expected a kernel overlay")
    for rel, pin in record.get("proofs", {}).items():
        checked_file(dev.root/native.relative(rel), pin)
    for rel, entry in record["files"].items():
        name = native.relative(rel)
        path = tree/name
        require(path.name in ("Makefile", "Kbuild", "Kconfig") or path.suffix in (".c", ".h", ".inc", ".S")
                or name == "net/wireless/db.txt",         # source of the built-in regulatory rules
                "expected a source or build file")
        if entry["before"] is None:
            require(not path.exists(), "overlay would replace an unexpected source")
        else:
            checked_file(path, entry["before"])
        if "patch" in entry:
            from . import source_adapt
            require(path.resolve() == path and path.suffix in (".c", ".h") and entry["before"]
                    and "operation" not in entry, "unexpected patch target")
            diff = folder/native.relative(entry["patch"])
            require(diff.resolve() == diff and diff.suffix == ".patch", "invalid source patch path")
            checked_file(diff, entry["patch_sha256"])
            source = {rel: path.read_bytes()}
            source_adapt.apply_delta(source, diff.read_bytes())
            path.write_bytes(source[rel])
            checked_file(path, entry["after"])
        elif module is not None and "operation" in entry:
            require(path.resolve() == path, "unexpected module source link")
            path.write_bytes(module_edit(path.read_bytes(), rel, entry["operation"]))
            checked_file(path, entry["after"])
        else:
            copy(folder/"overlay"/name, tree, name, entry["after"])
    if record.get("peripheral"):
        data = stock.kernel_bytes(dev.stock_kernel)
        _, symbols = builtins.symbol_table(data)
        for rel, entry in record["peripheral"].items():
            path = tree/native.relative(rel)
            require(path.resolve() == path and path.is_relative_to(tree/"firmware")
                    and path.suffix == ".bin" and not path.exists(), "unexpected peripheral path")
            build.put(path, peripheral(data, symbols, entry))
    return record


def stock_certificate(data, symbols, pin):
    """The public signing certificate that the stock image trusts. It cannot sign anything."""
    points = [[o for o, _, name in symbols if name == key] for key in ("__cert_list_start", "__cert_list_end")]
    require(all(len(p) == 1 for p in points), "ambiguous built-in certificate")
    blob = data[points[0][0]:points[1][0]]
    require(blob[:2] == b"\x30\x82" and len(blob) == 4+int.from_bytes(blob[2:4], "big"), "expected one DER certificate")
    require(sha256(blob).hexdigest() == pin, "stock certificate changed")
    return blob


def export(dev, name):
    spec = dev.raw["source_bundle"][identifier(name)]
    run = identifier(spec["control"])
    root = linked.location(dev, run)
    checked_file(root/"linked.json", spec["linked_sha256"])
    _, manifest, out, linked_data = linked.artifacts(dev, run)
    sdk = manifest["external_compiler"]
    require(str(compiler_benchmark.isolated(sdk)) == manifest["compiler"], "wrong isolated compiler")
    base = dev.work/"source-bundles"/name
    require(base.resolve() == base and not base.exists(), "choose a new source bundle name")
    inputs = base/"inputs"
    tree = inputs/"tree"
    tree.mkdir(parents=True)
    repo = root/"tree"
    # Export only the pinned Git index and subsequently apply the explicitly hashed edits.
    subprocess.run(["git", "diff", "--cached", "--quiet", manifest["revision"], "--"], cwd=repo, check=True)
    subprocess.run(["git", "checkout-index", "--all", "--prefix="+str(tree)+"/"], cwd=repo, check=True)
    for rel, pin in manifest["edits"].items():
        copy(repo/rel, tree, rel, pin)
    if "regions" in spec:
        path = dev.reports/"control-evidence"/identifier(spec["regions"])/f"regions-{run}.json"
        checked_file(path, spec["regions_sha256"])
        region = json.loads(path.read_bytes())["build"]
        require(region["run"] == run and region["linked_sha256"] == spec["linked_sha256"]
                and region["stock_sha256"] == manifest["stock_sha256"], "wrong diagnostic overlay")
        for rel, item in region["units"].items():
            checked_file(tree/native.relative(rel), item["source_sha256"])
            copy(Path(region["archive"])/native.relative(item["generated"]), tree, rel, item["generated_sha256"])
    changes = overlay(dev, tree, spec, manifest["stock_sha256"]) if "overlay" in spec else {}
    for layer in spec.get("additional_layers", []):
        update = overlay(dev, tree, layer, manifest["stock_sha256"])
        require(not update.get("peripheral") and "config_sha256" in update, "expected a pinned source-only layer")
        changes["config_sha256"] = update["config_sha256"]
    bug_paths = restore_paths(dev, tree, run, linked_data, spec["bug_paths"]) if "bug_paths" in spec else {}
    seed = stock.config_bytes(dev)
    require(sha256(seed).hexdigest() == manifest["seed_sha256"] and b'CONFIG_INITRAMFS_SOURCE=""' in seed.splitlines(),
            "need pinned configuration and a default initramfs")
    build.put(inputs/"seed.config", seed)
    usr = tree/"usr/Makefile"
    usr.write_bytes(initramfs_clock(usr.read_bytes(), spec["initramfs_epoch"]))
    # Only the public certificate of the previous local build is an input. No private key or signing.
    if spec.get("stock_certificate"):
        from . import builtins
        data = stock.kernel_bytes(dev.stock_kernel)
        cert = stock_certificate(data, builtins.symbol_table(data)[1], spec["public_certificate"])
    else:
        cert = out/"certs/signing_key.x509"
        checked_file(cert, spec["public_certificate"])
        cert = cert.read_bytes()
    build.put(tree/"certs/reproduction.x509.pem", ssl.DER_cert_to_PEM_cert(cert))
    copy(root/"bin/kr-trial-cc", inputs, "bin/kr-trial-cc", manifest["wrapper_sha256"])
    (inputs/"bin/kr-trial-cc").chmod(0o755)
    module_files, modules = {}, {}
    layers = spec.get("module_overlays", {})
    require(spec.get("module_steps", {}).keys() <= spec["modules"].keys(), "unselected module steps")
    require(layers.keys() <= spec["modules"].keys(), "unselected module overlay")
    for label, pin in spec["modules"].items():
        path = dev.reports/"corpus"/identifier(spec["primary"])/("probe-"+identifier(label)+".json")
        checked_file(path, pin)
        probe = json.loads(path.read_bytes())
        info = probe["build"]
        require(probe["trial"] == label and info["repeated_builds"] == 2 and info["external_compiler"] == sdk
                and info["compiler_sha256"] == manifest["compiler_sha256"] and info["compiler"] == manifest["compiler"],
                "different module compiler")
        wrapper = linked.location(dev, spec["primary"])/"bin/kr-trial-cc"
        copy(wrapper, inputs, "bin/kr-module-cc", info["wrapper_sha256"])
        (inputs/"bin/kr-module-cc").chmod(0o755)
        require(info["args"] == ["ARCH="+dev.arch, *dev.raw["linked_trial"]["make"], "CC=kr-trial-cc"],
                "unexpected module build settings")
        for rel, digest in info["files"].items():
            require(Path(rel).suffix not in (".o", ".a", ".ko", ".pem", ".key"), "unexpected module input")
            copy(Path(info["archive"])/rel, inputs/"modules"/label, rel, digest)
        if label in layers:
            overlay(dev, inputs/"modules"/label, layers[label], manifest["stock_sha256"], module=label)
        for image, result in probe["comparisons"].items():
            require(image not in module_files, "duplicate module selection")
            checked_file(dev.stock/native.relative(image), result["stock_sha256"])
            module_files[image] = label+"/"+identifier(result["stem"])+".ko"
        modules[label] = dict(flags=info["flags"], files=sorted(info["artifacts"]), revision=info["revision"])
        steps = spec.get("module_steps", {}).get(label)
        if steps:
            modules[label]["steps"] = independent_build.module_steps(steps, modules[label]["files"])
        if info.get("unit_donor"):
            modules[label]["unit_donor"] = info["unit_donor"]
    require(set(module_files) == {r["file"] for r in stock.read(dev.reports/"modules.tsv")}
            and len(set(module_files.values())) == len(module_files), "incomplete module selection")
    cfg = dev.raw["linked_trial"]
    build_env = {**manifest["build_env"], **spec.get("build_env", {})}
    require(build_env.keys() == manifest["build_env"].keys(), "unexpected build environment")
    recipe = dict(sdk={k: sdk[k] for k in ("launcher_sha256", "manifest_sha256", "sandbox_sha256")},
                  environment=build_env, binutils=spec.get("binutils", {}), make=["ARCH="+dev.arch, *cfg["make"], "CC=kr-trial-cc"],
                  suffix=spec["suffix"], public_certificate=spec["public_certificate"],
                  config=changes.get("config_sha256", manifest["artifacts"][".config"]),
                  peripheral=changes.get("peripheral", {}), release=(out/"include/config/kernel.release").read_text().strip(),
                  modules=modules, module_files=module_files, flags=manifest["flags"], revision=manifest["revision"],
                  stock_sha256=manifest["stock_sha256"], selection=spec, bug_paths=bug_paths)
    write(base/"build.json", recipe)
    shutil.copyfile(independent_build.__file__, base/"rebuild.py")
    write(base/"sources.json", independent_build.sources(inputs))
    build.put(base/"README.md", "# Offline source trial\n\n"
              "Build on Linux with Python 3.10+, GNU make, an ARM cross assembler, kernel host dependencies "
              "and the matching isolated SDK. Choose a fresh output directory outside this bundle.\n\n"
              "    python3 rebuild.py --sdk /path/to/sdk --output /path/to/fresh/output -j6\n\n"
              "The file build.json records input selection. The source inventory includes the kernel, selected "
              "external modules and a public test certificate. No signing keys are included. "
              "This is for offline comparisons only. Hardware, signing and stock equality remain unverified.\n")
    return base


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("name")
    args = parser.parse_args()
    print(export(Device(args.device), args.name))

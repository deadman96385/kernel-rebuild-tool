"""Private, pinned A32 Kbuild trials and independent post-link checks."""
from collections import defaultdict
from copy import copy
from hashlib import sha1, sha256
import json
from pathlib import Path
import os
import re
import shutil
import struct
import subprocess

from . import build, builtins, kernel_trial, native, recover, stock
from .config import ConfigError, git
from .elfmod import Module
from .workspace import identifier


INDEX_FLAGS = ("-mllvm", "-lsr-keep-table-index")
LOAD_FLAGS = ("-mllvm", "-sched-load-results")
SIBLING_FLAGS = ("-mllvm", "-cse-sibling-phi")
GROUP_FLAGS = ("-mllvm", "-arm-group-init", "-mllvm", "-sched-late-addr")
SELECT_FLAGS = ("-mllvm", "-keep-power-select")
BYTE_FLAGS = ("-mllvm", "-arm-byte-sign-branch")
STORE_INPUT_FLAGS = ("-mllvm", "-sched-store-inputs")
READ_TEST_FLAGS = ("-mllvm", "-sched-keep-read-test")
FIELD_FLAGS = STORE_INPUT_FLAGS + ("-mllvm", "-arm-order-callback-addresses",
               "-mllvm", "-arm-order-frame-constants", "-mllvm", "-arm-group-constant-stores")
RELEASE_FLAGS = ("-mllvm", "-sched-store-release")
CALL_PHI_FLAGS = ("-mllvm", "-keep-gvn-call-phi", "-mllvm", "-keep-call-phi",
                  "-mllvm", "-local-factor=4", "-mllvm", "-global-load-bias=2",
                  "-mllvm", "-pre-RA-sched=source", "-mllvm", "-remat-cost-percent=80")


def location(dev, name):
    folder = dev.work/"linked"/identifier(name)
    if folder.is_symlink() or not folder.resolve().is_relative_to(dev.work.resolve()):
        raise ConfigError("keep linked trials under the work directory")
    return folder


def compiler_for_run(dev, cfg, run, compiler, flags):
    """Opt in by run name. Preserve the exact settings of earlier Kbuild trials."""
    from . import calibration
    profiles = cfg.get("compiler_stages", {})
    orders = cfg.get("register_order", {})
    if run in orders:
        if run not in profiles:
            raise ConfigError("a linked register order requires a calibrated compiler stage")
        if len(flags) != 2 or flags[0] != "-mllvm" or not flags[1].startswith("-arm-csr-order="):
            raise ConfigError("expected one base register preference")
        flags = kernel_trial.register_flags({"arm_csr_order": orders[run]})
    if run not in profiles:
        return compiler, flags
    target = profiles[run]
    if target in dev.raw.get("compiler_benchmark", {}):
        from . import compiler_benchmark
        if run in orders:
            raise ConfigError("external compiler requires an independent flag set")
        return compiler_benchmark.isolated(dev.raw["compiler_benchmark"][target]), []
    controls = dev.raw["recovery"].get("calibration", {})
    if cfg["alternate"] != controls.get("candidate"):
        raise ConfigError("linked compiler must extend the calibrated register profile")
    stages = calibration.stages(controls)
    # Independent optional controls on the same binary. Keep earlier calibration
    # results and the flags for all existing stages unchanged.
    variants = {"indexed_loads": INDEX_FLAGS + LOAD_FLAGS,
                "table_index": INDEX_FLAGS, "load_results": LOAD_FLAGS}
    variants["sibling_phi"] = variants["indexed_loads"] + SIBLING_FLAGS
    variants["group_init"] = GROUP_FLAGS
    variants["power_select"] = SELECT_FLAGS
    variants["byte_sign"] = variants["indexed_loads"] + BYTE_FLAGS
    variants["store_inputs"] = variants["byte_sign"] + STORE_INPUT_FLAGS
    variants["store_inputs_only"] = STORE_INPUT_FLAGS
    variants["read_test"] = variants["store_inputs"] + READ_TEST_FLAGS
    variants["field_init"] = FIELD_FLAGS
    variants["store_release"] = SELECT_FLAGS + RELEASE_FLAGS
    variants["call_phi"] = variants["store_release"] + CALL_PHI_FLAGS
    if target == "remat_cost":
        cost = cfg.get("remat_cost_percent", {}).get(run)
        if type(cost) is not int or not 1 <= cost <= 100:
            raise ConfigError("set remat_cost_percent for the linked run to an integer from 1 to 100")
        variants[target] = variants["byte_sign"] + ("-mllvm", f"-remat-cost-percent={cost}")
    if target in variants and stages and stages[-1][0] == "shared_adds":
        key = {"table_index": "indexed_loads", "load_results": "indexed_loads",
               "store_inputs": "field_init", "store_inputs_only": "field_init"}.get(target, target)
        path, _ = calibration.profile_compiler(controls, key)
        return Path(path), [*flags, *(arg for _, _, items in stages for arg in items), *variants[target]]
    for option, _, extras in stages:
        flags = [*flags, *extras]
        if option == target:
            path, _ = calibration.profile_compiler(controls, option)
            return Path(path), flags
    raise ConfigError(f"unknown linked compiler stage for {run}")


def settings(dev, run=None):
    cfg = dev.raw.get("linked_trial", {})
    if dev.arch != "arm" or not dev.stock_kernel or not cfg:
        raise ConfigError("set linked_trial for a pinned ARM device with stock.kernel")
    donor = dev.donor(cfg["donor"])
    if donor.role != "base" or donor.path.resolve() != dev.base.resolve() or donor.rev != dev.base_rev:
        raise ConfigError("linked_trial.donor must be the pinned base")
    donor.check()
    profiles = dev.raw["recovery"]["alternates"]
    index = cfg["alternate"]
    if type(index) is not int or not 0 <= index < len(profiles):
        raise ConfigError("invalid linked_trial.alternate")
    profile = profiles[index]
    compiler = Path(profile["compiler"]).resolve()
    launcher = cfg.get("run_wrappers", {}).get(run, cfg)
    wrapper = dev.expand_path(launcher["wrapper"])
    if build.digest(compiler) != profile["sha256"] or build.digest(wrapper) != launcher["wrapper_sha256"]:
        raise ConfigError("linked trial compiler or wrapper digest mismatch")
    if profile.get("cpu", "generic") != "generic":
        raise ConfigError("linked trials currently require a generic CPU profile")
    compiler, flags = compiler_for_run(dev, cfg, run, compiler, kernel_trial.register_flags(profile))
    return cfg, donor, compiler, wrapper, flags


def import_sources(dev, cfg, tree):
    """Materialize selected files from pinned donor commits in new build directories."""
    from .assembly import check_path
    imports, files = {}, {}
    for item in cfg.get("source_tree", []):
        donor = dev.donor(item["donor"])
        donor.check()
        prefix = native.relative(item["destination"])
        dest = check_path(tree, prefix)
        if dest.exists() or not item["files"] or len(set(item["files"])) != len(item["files"]):
            raise ConfigError(f"need a new destination and unique input paths for {prefix}")
        imports[prefix] = dict(donor=donor.name, revision=donor.rev, url=donor.url, files={})
        tracked = {}
        for line in git(donor.path, "ls-tree", "-r", donor.rev).splitlines():
            head, name = line.split("\t", 1)
            mode, kind, oid = head.split()
            if kind == "blob" and mode == "100644":
                tracked[name] = oid
        for path in item["files"]:
            if path != "LICENSE":
                builtins.source_file(path)
            if path not in tracked:
                raise ConfigError(f"expected a tracked regular file in {donor.name}: {path}")
            target = check_path(tree, prefix+"/"+path)
            data = subprocess.check_output(["git", "-C", donor.path, "cat-file", "blob", tracked[path]])
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as f:
                f.write(data)
            digest = sha256(data).hexdigest()
            imports[prefix]["files"][path] = digest
            files[prefix+"/"+path] = digest
    return imports, files


def stock_filenames(data, sources):
    """Recover a common build prefix from complete stock path literals only."""
    if (not isinstance(sources, list) or len(sources) < 2
            or any(native.relative(s) != s or not s.endswith(".c") for s in sources)
            or len(set(sources)) != len(sources)):
        raise ConfigError("need at least two distinct relative C paths")
    paths = {m[0].decode() for m in re.finditer(rb"(?<=\0)/[A-Za-z0-9_./+-]{1,512}\.c(?=\0)", data)}
    prefixes = set()
    for src in sources:
        matches = [p[:-len(src)] for p in paths if p.endswith("/"+src)]
        if len(matches) != 1 or any(x in ("", ".", "..") for x in matches[0][1:-1].split("/")):
            raise ConfigError(f"missing or ambiguous stock path for {src}")
        prefixes.add(matches[0])
    if len(prefixes) != 1:
        raise ConfigError("inconsistent stock source roots")
    prefix, = prefixes
    return {src: prefix+src for src in sorted(sources)}


def diagnostic_tree(data, anchors, blobs):
    """Match complete literals to regular files from a pinned tree, never to host paths."""
    sources = list(anchors)
    first = sources[0]
    prefix = anchors[first][:-len(first)]
    result = {}
    for match in re.finditer(rb"(?<=\0)/[A-Za-z0-9_./+-]{1,512}\.[ch](?=\0)", data):
        literal = match[0].decode("ascii")
        if not literal.startswith(prefix):
            continue
        rel = literal[len(prefix):]
        if rel not in blobs or rel in anchors or native.relative(rel) != rel:
            continue
        result[rel] = literal
    return dict(sorted(result.items()))


def diagnostic_marker(src, filename, mode):
    # genksyms distinguishes private C definitions from declarations in headers
    # by comparing line markers with the initial input filename.
    if mode == "preserve-genksyms" and src.endswith(".c"):
        return ('#ifdef __GENKSYMS__\n#define KR_DIAGNOSTIC_UNIT __BASE_FILE__\n'
                f'#else\n#define KR_DIAGNOSTIC_UNIT "{filename}"\n#endif\n'
                '#line 1 KR_DIAGNOSTIC_UNIT\n').encode("ascii")
    return f'#line 1 "{filename}"\n'.encode("ascii")


def diagnostic_paths(dev, cfg, run, tree, edits, *, check=False):
    """Name the private C translation unit without changing any source line number."""
    sources = cfg.get("diagnostic_paths", {}).get(run)
    discover = cfg.get("diagnostic_tree", {}).get(run, False)
    if not isinstance(discover, bool) and discover != "preserve-genksyms":
        raise ConfigError("unknown diagnostic tree mode")
    if sources is None:
        if discover:
            raise ConfigError("tree diagnostics need at least two stock filename anchors")
        return {}
    data = stock.kernel_bytes(dev.stock_kernel)
    paths = stock_filenames(data, sources)
    extra = {}
    if discover:
        blobs = {}
        for line in git(tree, "ls-tree", "-r", "HEAD").splitlines():
            spec, rel = line.split("\t", 1)
            mode, kind, oid = spec.split()
            if kind == "blob" and mode in ("100644", "100755"):
                blobs[rel] = oid
        extra = diagnostic_tree(data, paths, blobs)
        paths.update(extra)
    result = {}
    for src, filename in paths.items():
        if src not in edits and (check or src not in extra):
            raise ConfigError(f"diagnostic mapping requires a recorded source for {src}")
        marker = diagnostic_marker(src, filename, discover)
        path = tree/src
        if path.resolve() != tree.resolve()/src or not path.is_file():
            raise ConfigError(f"expected a regular diagnostic input in the checkout: {src}")
        raw = path.read_bytes()
        if check:
            if not raw.startswith(marker):
                raise ConfigError(f"missing diagnostic mapping in {src}")
            raw = raw[len(marker):]
        overlay = src in extra and sha1(b"blob %d\0" % len(raw)+raw).hexdigest() != blobs[src]
        if overlay and src not in edits:
            raise ConfigError(f"diagnostic input differs from the pinned blob: {src}")
        if not check:
            if src in edits and sha256(raw).hexdigest() != edits[src]:
                raise ConfigError(f"unexpected source change in {src}")
            build.put(path, marker+raw)
            edits[src] = build.digest(path)
        result[src] = dict(filename=filename, original_sha256=sha256(raw).hexdigest())
        if overlay:
            result[src]["overlay"] = True
        elif src in extra:
            result[src]["blob"] = blobs[src]
    return result


def source_delta(dev, cfg, run, tree, edits, *, check=False, paths=None):
    """Replay a pinned C/header change on original Git blobs before diagnostic naming."""
    from . import source_adapt
    spec = cfg.get("source_delta", {}).get(run)
    if spec is None:
        return
    patch = dev.root/"trials"/(identifier(spec["patch"])+".patch")
    if build.digest(patch) != spec["patch_sha256"] or not spec["files"]:
        raise ConfigError("changed or empty linked source patch")
    files = {}
    for rel, digest in spec["files"].items():
        dest = tree/native.relative(rel)
        if (dest.resolve() != tree.resolve()/rel or dest.suffix not in (".c", ".h")
                or not dest.is_file() or (rel in edits and not check)):
            raise ConfigError(f"unsafe or overlapping linked source edit {rel}")
        original = subprocess.check_output(["git", "show", "HEAD:"+rel], cwd=tree)
        if sha256(original).hexdigest() != digest or (not check and dest.read_bytes() != original):
            raise ConfigError(f"unexpected original source {rel}")
        files[rel] = original
    source_adapt.apply_delta(files, patch.read_bytes())
    generated = {rel: sha256(raw).hexdigest() for rel, raw in files.items()}
    for rel, digest in generated.items():
        if digest == spec["files"][rel]:
            raise ConfigError(f"unchanged linked patch input {rel}")
        if check and (rel not in edits or
                      (paths or {}).get(rel, {}).get("original_sha256", edits[rel]) != digest):
            raise ConfigError(f"linked edit differs from replay {rel}")
    if not check:
        for rel, blob in files.items():
            build.put(tree/rel, blob)
        edits.update(generated)
    return dict(recipe=spec, generated=generated)


def trial(dev, run, jobs):
    cfg, donor, compiler, wrapper, flags = settings(dev, run)
    root = location(dev, run)
    if root.exists() or root.resolve().is_relative_to(donor.path.resolve()):
        raise ConfigError(f"choose a new private trial directory outside the donor, got {root}")
    if any(s.partition("=")[0] in ("CC", "KCFLAGS") for s in cfg["make"]):
        raise ConfigError("compiler settings belong to the pinned profile")
    config = stock.config_bytes(dev)
    if b"CONFIG_ARM=y" not in config.splitlines() or b"CONFIG_THUMB2_KERNEL=y" in config.splitlines():
        raise ConfigError("expected ARM-state kernel")
    setup = dict(backend="kbuild", kernel="tree", goals=["zImage"], defconfig="olddefconfig",
                 make=[*cfg["make"], "CC=kr-trial-cc"])
    commands = [argv for _, argv in native.commands(root, setup, dev.arch, jobs)]
    root.mkdir(parents=True)
    tree, out = root/"tree", root/"out/kernel"
    git(root, "clone", "--no-hardlinks", "--no-checkout", "--", str(donor.path), str(tree))
    git(tree, "checkout", "--detach", donor.rev)
    imports, patches = import_sources(dev, cfg, tree)
    patches.update(builtins.overlay(dev, donor, tree))
    delta = source_delta(dev, cfg, run, tree, patches)
    array = None
    if spec := cfg.get("string_arrays", {}).get(run):
        from . import string_arrays
        if patches.keys() & {spec["source"], spec["header"]}:
            raise ConfigError("conflicting literal array edit")
        array = string_arrays.prepare(dev, tree, spec, apply=True)
        patches.update(array["generated"])
    required_objects = [str(Path(p).with_suffix(".o")) for p in patches if p.endswith(".c")]
    filenames = diagnostic_paths(dev, cfg, run, tree, patches)
    if not patches:
        raise ConfigError("no private built-in sources to link")
    (root/"bin").mkdir()
    (root/"tmp").mkdir()
    launcher = root/"bin/kr-trial-cc"
    shutil.copyfile(wrapper, launcher)
    launcher.chmod(0o755)
    env = dev.environment()
    env.update(PATH=str(root/"bin")+os.pathsep+"/usr/bin:/bin", KR_TRIAL_CC=str(compiler), KCFLAGS=" ".join(flags),
               LC_ALL="C", TMPDIR=str(root/"tmp"))
    build.put(out/".config", config)
    record = dict(donor=donor.name, revision=donor.rev, edits=patches, compiler=str(compiler),
                  compiler_sha256=build.digest(compiler), wrapper_sha256=build.digest(launcher),
                  flags=flags, commands=commands, build_env=dev.build.get("env", {}),
                  stock_sha256=build.digest(dev.stock_kernel), seed_sha256=sha256(config).hexdigest())
    if imports:
        record["imports"] = imports
    if delta:
        record["source_delta"] = delta
    stage = cfg.get("compiler_stages", {}).get(run)
    if stage in dev.raw.get("compiler_benchmark", {}):
        record["external_compiler"] = dev.raw["compiler_benchmark"][stage]
    if filenames:
        record["diagnostic_paths"] = filenames
    if array:
        record["string_array"] = array
    build.put(root/"inputs.json", json.dumps(record, sort_keys=True, indent=2)+"\n")
    print(root/"build.log", flush=True)
    native.run_build(root, setup, dev.arch, jobs, env, root/"build.log")
    artifacts = [".config", "Module.symvers", "arch/arm/boot/zImage", "arch/arm/boot/Image", "vmlinux"]
    artifacts += required_objects
    for src, item in filenames.items():
        if "blob" in item and src.endswith(".c"):
            obj = str(Path(src).with_suffix(".o"))
            if (out/obj).is_file():
                artifacts.append(obj)
    record["artifacts"] = {rel: build.digest(out/rel) for rel in artifacts}
    if array:
        data = stock.kernel_bytes(out/"arch/arm/boot/zImage")
        record["array_proof"] = string_arrays.verify(dev, array, out, data)
    build.put(root/"linked.json", json.dumps(record, sort_keys=True, indent=2)+"\n")
    print(root/"linked.json")


def lifecycle(obj, selected):
    """Require exactly the selected functions and both registration relocations."""
    entries = kernel_trial.layout(obj)
    module = Module(obj, named_arm_calls=True)
    functions = {name for sec, name in module.functions}
    if functions != set(selected) or len(module.functions) != len(selected):
        raise ConfigError("object function set differs from selection")
    found = {}
    for sec, (raw, refs) in module.sections.items():
        if not sec.startswith((".initcall", ".exitcall")):
            continue
        key = "init" if sec == ".initcall6.init" else "exit" if sec == ".exitcall.exit" else None
        if (not key or key in found or raw != bytes(4) or set(refs) != {(0, 2)} or len(refs[0, 2]) != 1):
            raise ConfigError(f"unsupported or ambiguous registration section {sec}")
        target = refs[0, 2][0]
        name, size = entries.get(target, (None, None))
        if (target[0] != "."+key+".text" or name not in selected or (target[0], name) not in module.functions
                or size != selected[name].get("size")):
            raise ConfigError(f"unresolved {key} function in {sec}")
        label = "__"+key+"call_"+name+("6" if key == "init" else "")
        if entries.get((sec, 0, 0)) != (label, 4):
            raise ConfigError(f"unexpected registration symbol for {name}")
        found[key] = dict(symbol=label, target=name, section=sec)
    if set(found) != {"init", "exit"}:
        raise ConfigError("missing initcall or exitcall")
    return found


def initcall(data, origin, table, registration):
    """Check the absolute pointer, level boundaries and adjacent initcall slots."""
    symbols, positions = defaultdict(list), defaultdict(list)
    for offset, kind, name in table:
        symbols[name].append(offset)
        # GNU ld and vendor linkers classify the init region differently.
        # Require the level bounds and the actual pointer independently below.
        if name.startswith("__initcall_") and kind in "TtDdRr":
            positions[offset].append(name)
    label, fn = registration["symbol"], registration["target"]
    keys = (label, fn, "__initcall6_start", "__initcall7_start")
    if any(len(symbols[key]) != 1 for key in keys):
        return dict(status="unresolved")
    pos, target, start, stop = (symbols[k][0] for k in keys)
    if (not 0 <= start <= pos <= stop-4 <= len(data)-4 or not 0 <= target < len(data)
            or any(off % 4 for off in (start, pos, target, stop)) or positions[pos] != [label]):
        return dict(status="unresolved")
    ptr, = struct.unpack_from("<I", data, pos)
    if ptr != origin+target:
        return dict(status="target-diff", pointer=ptr, expected=origin+target)
    if sum(p == ptr for p, in struct.iter_unpack("<I", data[start:stop])) != 1:
        return dict(status="ambiguous")
    return dict(status="agree", symbol=label, level=6, index=(pos-start)//4, pointer=ptr, offset=pos,
                previous=positions[pos-4] if pos > start else [], following=positions[pos+4] if pos+4 < stop else [])


def inspect(data, objs, patterns, trial, lifecycle_info):
    origin, table = builtins.symbol_table(data)
    locations = defaultdict(set)
    for pos, _, name in table:
        locations[name].add(origin+pos)
    spans = builtins.text_spans(data, patterns, table)
    if spans.keys() != trial["functions"].keys() or any("reason" in s for s in spans.values()):
        raise ConfigError("missing, extra or ambiguous linked functions")
    names = spans.keys() | trial["tables"].keys()
    items = {}
    # Preserve full linked extents, even if a neighboring symbol introduces alignment.
    for i, (off, _, name) in enumerate(table[:-1]):
        if name not in names:
            continue
        if name in items or len(locations[name]) != 1:
            raise ConfigError(f"ambiguous linked symbol {name}")
        stop = table[i+1][0]
        if not 0 <= off < stop <= len(data):
            raise ConfigError(f"unbounded linked symbol {name}")
        items[name] = dict(size=stop-off, offset=off, sha256=sha256(data[off:stop]).hexdigest())
    if items.keys() != names:
        raise ConfigError("missing linked table or function")
    results = {key: kernel_trial.compare(obj, trial["bindings"], data, origin, locations, spans)
               for key, obj in objs.items()}
    return dict(image_sha256=sha256(data).hexdigest(), origin=origin, symbols=items,
                initcall=initcall(data, origin, table, lifecycle_info["init"]), comparisons=results)


def differences(images, trial):
    """Every object must account for each symbol in both kernels independently."""
    issues = []
    for side, image in images.items():
        for obj, result in image["comparisons"].items():
            for kind in ("functions", "tables"):
                if result[kind].keys() != trial[kind].keys():
                    raise ConfigError("comparison coverage drift")
                for name, verdict in result[kind].items():
                    if verdict["status"] != "agree" or image["symbols"][name]["size"] != verdict.get("size"):
                        issues.append(f"{side} {obj} {name}: "+(
                            verdict["status"] if verdict["status"] != "agree" else "extent-diff"))
        if image["initcall"]["status"] != "agree":
            issues.append(f"{side} initcall: "+image["initcall"]["status"])
    a, b = images["stock"]["initcall"], images["linked"]["initcall"]
    for key in ("level", "index", "previous", "following"):
        if a.get(key) != b.get(key):
            issues.append("initcall "+key+" differs")
    return issues


def import_delta(previous, current):
    """Compare revalidated linked audits without letting unrelated gains mask losses."""
    if previous["inputs"]["stock_sha256"] != current["inputs"]["stock_sha256"]:
        raise ConfigError("linked audits need the same stock kernel")
    if not previous["stock"]["imported"]:
        raise ConfigError("previous linked audit has no imported objects")

    def entries(report, category):
        coverage = {(source, name) for source, unit in report["stock"]["imported"].items()
                    for name in unit[category]}
        matches = {(row["source"], row["symbol"], row["size"])
                   for row in report["import_comparison"][category]["matches"]}
        return coverage, matches

    changes = {}
    for category in ("functions", "tables"):
        old, before = entries(previous, category)
        new, after = entries(current, category)
        changes[category] = dict(retained=len(before & after), gained=sorted(after - before),
                                 lost=sorted(before - after), dropped=sorted(old - new),
                                 added=sorted(new - old))
    return changes


def artifacts(dev, run):
    root = location(dev, run)
    cfg, donor, compiler, wrapper, flags = settings(dev, run)
    build_info = json.loads((root/"linked.json").read_text())
    expected = dict(donor=donor.name, revision=donor.rev, compiler_sha256=build.digest(compiler),
                    wrapper_sha256=build.digest(wrapper), flags=flags, stock_sha256=build.digest(dev.stock_kernel),
                    seed_sha256=sha256(stock.config_bytes(dev)).hexdigest())
    stage = cfg.get("compiler_stages", {}).get(run)
    if build_info.get("external_compiler") != dev.raw.get("compiler_benchmark", {}).get(stage):
        raise ConfigError("changed external compiler profile")
    if any(build_info[k] != v for k, v in expected.items()):
        raise ConfigError("linked trial inputs differ")
    out = root/"out/kernel"
    if build.digest(root/"bin/kr-trial-cc") != expected["wrapper_sha256"] or git(root/"tree", "rev-parse", "HEAD") != donor.rev:
        raise ConfigError("linked checkout or compiler wrapper changed")
    for base, group in ((out, "artifacts"), (root/"tree", "edits")):
        for rel, digest in build_info[group].items():
            if build.digest(base/native.relative(rel)) != digest:
                raise ConfigError(f"changed trial file {rel}")
    paths = diagnostic_paths(dev, cfg, run, root/"tree", build_info["edits"], check=True)
    if paths != build_info.get("diagnostic_paths", {}):
        raise ConfigError("linked diagnostic source paths changed")
    delta = source_delta(dev, cfg, run, root/"tree", build_info["edits"], check=True, paths=paths)
    if delta != build_info.get("source_delta"):
        raise ConfigError("linked source patch changed")
    zimage = out/"arch/arm/boot/zImage"
    data = stock.kernel_bytes(zimage)
    if data != (zimage.parent/"Image").read_bytes() or stock.kernel_facts(zimage)[1] != (out/".config").read_bytes():
        raise ConfigError("zImage, Image or embedded configuration differ")
    spec = cfg.get("string_arrays", {}).get(run)
    if spec or "string_array" in build_info:
        from . import string_arrays
        if not spec or build_info.get("string_array", {}).get("recipe") != spec:
            raise ConfigError("changed literal array recipe")
        array = string_arrays.prepare(dev, root/"tree", spec)
        for rel, digest in array["generated"].items():
            if paths.get(rel, {}).get("original_sha256", build_info["edits"].get(rel)) != digest:
                raise ConfigError("literal array source does not reproduce")
        if array != build_info["string_array"] or string_arrays.verify(dev, array, out, data) != build_info["array_proof"]:
            raise ConfigError("changed literal array proof")
    return cfg, build_info, out, data


def group_source(cfg, group, run, name, manifest):
    """A historical run may have used the same generated source in another directory."""
    paths = cfg.get("source_locations", {}).get(run, {})
    source = native.relative(paths.get(name, group["link_source"]))
    if not source.endswith(".c") or group.get("kernel_alternate") != cfg["alternate"]:
        raise ConfigError("link_source must use the linked compiler profile")
    if source not in manifest["edits"] or str(Path(source).with_suffix(".o")) not in manifest["artifacts"]:
        raise ConfigError(f"missing source or object in linked run {run}: {source}")
    return source


def verify(dev, run, name, check=False):
    cfg, build_info, out, data = artifacts(dev, run)
    group = dev.raw["drivers"][identifier(name)]
    source = group_source(cfg, group, run, name, build_info)
    recovery = recover.recover(dev, name, check=True)
    trial = recovery["kernel_trial"]
    prepared = None
    if trial["base_config_sha256"] != build_info["artifacts"][".config"]:
        # A new in-tree donor may introduce Kconfig options. Rebuild with the actual
        # private checkout and headers and preserve the independent baseline trial.
        if trial["open"] or recovery["replay_open"]:
            raise ConfigError("baseline recovery still has open comparisons")
        private = copy(dev)
        private.out = out
        private.base = location(dev, run)/"tree"
        private.reports = dev.reports/"linked"/run
        prepared = recover.recover(private, name, check=check)
        test = prepared["kernel_trial"]
        if test["source_sha256"] != trial["source_sha256"] or test["functions"].keys() != trial["functions"].keys():
            raise ConfigError("driver source or function selection changed in linked build")
        trial = test
        recovery = prepared
    if (trial["open"] or recovery["replay_open"] or trial["source_sha256"] != build_info["edits"].get(source)
            or trial["base_config_sha256"] != build_info["artifacts"][".config"]):
        raise ConfigError("need an agreeing kernel trial with the same source and prepared configuration")
    obj = str(Path(source).with_suffix(".o"))
    objs = dict(kbuild=out/obj, recovery=Path(trial["directory"])/"candidate.o")
    spans = {n: r["stock"] for n, r in recovery["functions"].items()}
    life = lifecycle(objs["kbuild"], spans)
    if life != lifecycle(objs["recovery"], spans):
        raise ConfigError("registration records differ")
    images = {key: inspect(buf, objs, group["symbols"], trial, life)
              for key, buf in (("stock", stock.kernel_bytes(dev.stock_kernel)), ("linked", data))}
    issues = differences(images, trial)
    raw = {n: item["sha256"] == images["linked"]["symbols"][n]["sha256"]
           for n, item in images["stock"]["symbols"].items()}
    result = dict(group=name, run=run, inputs=build_info, images=images, raw_equal=raw, lifecycle=life, issues=issues,
                  recovery_object_sha256=trial["object_sha256"], hardware="never booted",
                  scope="Selected code, data, relocation targets and local initcall placement. Exit pointer checked in objects only.")
    if prepared:
        result["prepared_recovery_sha256"] = build.digest(private.reports/"recovery"/(name+".json"))
    dest = dev.reports/"linked"/run/(name+".json")
    serialized = json.dumps(result, sort_keys=True, indent=2)+"\n"
    if check:
        if not dest.is_file() or dest.read_text() != serialized:
            raise ConfigError(f"linked replay differs from {dest}")
    else:
        if issues and dest.is_file() and not json.loads(dest.read_text())["issues"]:
            raise ConfigError(f"refusing to lose prior linked agreement: {issues[:4]}")
        build.put(dest, serialized)
    print(dest, len(spans), "functions,", len(trial["tables"]), "tables,", len(issues), "issues")
    if issues:
        raise ConfigError(", ".join(issues[:6]))
    return result

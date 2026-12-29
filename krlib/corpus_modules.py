"""Independent external-module Kbuild trials against a pinned legacy linked kernel."""
from collections import Counter, defaultdict
import csv
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import shlex
import subprocess

from elftools.elf.elffile import ELFFile

from . import build, corpus_inline, donor_functions, elfmod, linked, module_bodies, module_locals, native
from .config import ConfigError, git, tomllib
from .workspace import identifier
from . import module_anchors, module_aliases, scan_cache


def kbuild(cfg, sources):
    flags = []
    if cfg.get("header"):
        flags.extend(["-include", "$(src)/"+native.relative(cfg["header"])])
    flags.extend("-I$(src)/"+native.relative(p) for p in cfg.get("includes", []))
    flags.extend("-I$(srctree)/"+native.relative(p) for p in cfg.get("kernel_includes", []))
    for define in cfg.get("defines", []):
        if not re.fullmatch(r"[A-Za-z_]\w*(?:=\w+)?", define):
            raise ConfigError(f"invalid module definition {define}")
        flags.append("-D"+define)
    seen = set()
    lines = ["ccflags-y += "+" ".join(flags)]
    for stem, paths in sorted(sources.items()):
        identifier(stem)
        if not paths or not isinstance(paths, list):
            raise ConfigError(f"expected ordered source paths for {stem}")
        objects = []
        for path in paths:
            if native.relative(path) != path or not path.endswith(".c") or path in seen:
                raise ConfigError(f"invalid or repeated module C input {path}")
            seen.add(path)
            objects.append(str(Path(path).with_suffix(".o")))
        lines.append(f"obj-m += {stem}.o")
        if objects != [stem+".o"]:
            if stem+".o" in objects:
                raise ConfigError(f"conflicting module and translation unit name {stem}")
            lines.append(f"{stem}-y := "+" ".join(objects))
    return ("\n".join(lines)+"\n").encode()


def capture(root, stem):
    """Read a legacy Kbuild object list without ever executing its command strings."""
    root, stem = root.resolve(), identifier(stem)
    lines = (root/".tmp_versions"/(stem+".mod")).read_text().splitlines()
    if len(lines) < 2 or Path(lines[0]) != root/(stem+".ko"):
        raise ConfigError("expected one absolute legacy module output")
    sources, common = [], None
    for token in lines[1].split():
        obj = Path(token)
        if (not obj.is_absolute() or obj.resolve() != obj or not obj.is_relative_to(root)
                or obj.suffix != ".o" or not obj.with_suffix(".c").is_file()):
            raise ConfigError(f"expected a donor-local C object {obj}")
        src = obj.with_suffix(".c")
        sources.append(str(src.relative_to(root)))
        command = obj.with_name("."+obj.name+".cmd").read_text().splitlines()[0]
        args = shlex.split(command)
        outputs = {str(obj), str(obj.with_name(".tmp_"+obj.name))}
        if len(args) < 4 or args[-1] != str(src) or args[-3] != "-o" or args[-2] not in outputs or "-c" not in args:
            raise ConfigError(f"unrecognized Kbuild compilation {obj}")
        includes = [native.relative(str(Path(s[2:]).relative_to(root))) for s in args
                    if s.startswith("-I"+str(root)+"/")]
        defines = [s[2:] for s in args if s.startswith("-D") and s not in ("-D__KERNEL__", "-DMODULE")
                   and not s.startswith(("-D__LINUX_ARM_ARCH__=", "-DKBUILD_BASENAME=", "-DKBUILD_MODNAME="))]
        flags = dict(includes=includes, defines=defines)
        if common is not None and common != flags:
            raise ConfigError("per-source include paths or definitions need an explicit recipe")
        common = flags
    if not common:
        raise ConfigError("empty legacy module object list")
    kbuild(common, {stem: sources})
    result = ["# Ordered C inputs, donor include paths and definitions from legacy Kbuild.", "[kbuild]"]
    for i, (key, values) in enumerate([*common.items(), (stem, sources)]):
        if i == len(common):
            result.extend(["", "[sources]"])
        result.append(json.dumps(key)+" = [" if i == len(common) and "." in key else key+" = [")
        result.extend("    "+json.dumps(item)+"," for item in values)
        result.append("]")
    return ("\n".join(result)+"\n").encode()


def capture_manifest(dev, name, root, stem, check):
    cfg = dev.raw["module_trial"][identifier(name)]
    dest = (dev.root/native.relative(cfg["manifest"])).resolve()
    if not dest.is_relative_to(dev.root) or dest.suffix != ".toml":
        raise ConfigError("expected a device-local module manifest")
    data = capture(root, stem)
    if check or dest.exists():
        if not dest.is_file() or dest.read_bytes() != data:
            raise ConfigError(f"missing or differing module recipe {dest}")
    else:
        build.put(dest, data)
    return dest


def materialize(dev, cfg, tree):
    donor = dev.donor(cfg["donor"])
    donor.check()
    manifest = (dev.root/native.relative(cfg["manifest"])).resolve()
    if not manifest.is_relative_to(dev.root):
        raise ConfigError("expected a device-local module source list")
    recipe = tomllib.loads(manifest.read_text(encoding="utf-8"))
    providers = recipe.get("providers", {})
    if set(providers) & set(recipe["sources"]):
        raise ConfigError("provider overlaps a module under test")
    sources = {**recipe["sources"], **providers}
    flags = recipe.get("kbuild", {})
    if flags.keys()-{"includes", "defines"} or flags.keys() & cfg.keys():
        raise ConfigError("unknown or conflicting Kbuild recipe options")
    files = {"Kbuild": kbuild({**cfg, **flags}, sources)}
    headers = cfg.get("kernel_headers", {})
    used = set()
    wanted = {p for unit in sources.values() for p in unit}
    for line in git(donor.path, "ls-tree", "-r", donor.rev).splitlines():
        info, path = line.split("\t", 1)
        if not path.endswith(".h") and path not in wanted:
            continue
        mode, kind, obj = info.split()
        if kind != "blob" or native.relative(path) != path:
            raise ConfigError(f"expected pinned C source or header {path}")
        if mode == "120000" and path in headers and path.endswith(".h"):
            target = native.relative(headers[path])
            relative = git(donor.path, "cat-file", "blob", obj)
            if not target.endswith(".h") or not relative.endswith("/"+target):
                raise ConfigError(f"wrong kernel header for {path}")
            files[path] = subprocess.check_output(["git", "-C", tree, "show", "HEAD:"+target])
            if files[path] != (tree/target).read_bytes():
                raise ConfigError(f"linked header differs from revision {target}")
            used.add(path)
        elif mode in ("100644", "100755"):
            files[path] = subprocess.check_output(["git", "-C", donor.path, "cat-file", "blob", obj])
        else:
            raise ConfigError(f"unsupported module input {path}")
    if used != set(headers) or not wanted or wanted-files.keys() or (cfg.get("header") and cfg["header"] not in files):
        raise ConfigError("incomplete pinned module inputs")
    return files, sources, dict(donor=donor.name, revision=donor.rev, url=donor.url,
                                providers=sorted(providers), manifest_sha256=build.digest(manifest))


def diagnostic_paths(sources, literals):
    """Recover filename strings for #line only. Never resolve a firmware path on disk."""
    roots, paths = set(), {}
    for stem, names in sources.items():
        for src in names:
            if native.relative(src) != src or not src.endswith(".c"):
                raise ConfigError(f"invalid module diagnostic source {src}")
            matches = {f for f in literals.get(stem, ()) if f.endswith("/"+src)
                       and re.fullmatch(r"/[A-Za-z0-9_./+-]{1,512}\.c", f)}
            if len(matches) > 1:
                raise ConfigError(f"ambiguous diagnostic paths for {src}")
            if matches:
                filename, = matches
                roots.add(filename[:-len(src)])
                paths[src] = filename
    if len(roots) != 1 or len(paths) < 2:
        raise ConfigError("expected at least two C filenames with one stock build root")
    return paths


def diagnostic_literals(dev, info, suffix):
    literals = {}
    with (dev.reports/"modules.tsv").open() as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            stem = row["stem"]
            if stem not in info["sources"] or stem in info["providers"]:
                continue
            path = dev.stock/native.relative(row["file"])
            if stem in literals or build.digest(path) != row["sha256"]:
                raise ConfigError(f"unbound module diagnostic inputs {stem}")
            with path.open("rb") as f:
                literals[stem] = {p.decode("ascii", "replace") for section in ELFFile(f).iter_sections()
                                  if section.name.startswith(".rodata.str") and section["sh_flags"] & 2
                                  for p in section.data().split(b"\0") if p.startswith(b"/") and p.endswith(suffix)}
    return literals


def map_diagnostics(dev, files, info):
    literals = diagnostic_literals(dev, info, b".c")
    info["diagnostics"] = {}
    for src, filename in diagnostic_paths(info["sources"], literals).items():
        info["diagnostics"][src] = dict(filename=filename, original_sha256=info["files"][src])
        files[src] = f'#line 1 "{filename}"\n'.encode("ascii")+files[src]
        info["files"][src] = sha256(files[src]).hexdigest()


def module_declaration(data, symbol):
    """Accept a split return type without shifting byte offsets in the source."""
    if not re.fullmatch(r"[a-zA-Z_]\w*", symbol, re.ASCII):
        return
    clean = donor_functions.mask(data)
    pattern = rb"^([A-Za-z_][\w \t*]*)\n(?=[ \t]*"+re.escape(symbol.encode())+rb"\s*\()"
    # Use the joined line for parsing only. Emit the original source.
    joined = bytearray(data)
    for match in re.finditer(pattern, clean, re.M):
        joined[match.end()-1] = 32
    return corpus_inline.declaration(bytes(joined), symbol)


def emit_missing(files, info, control):
    """Force an ordinary unique donor definition only after a missing control body."""
    if any(info[k] != control[k] for k in ("revision", "sources", "files", "flags", "compiler_sha256")):
        raise ConfigError("module probe inputs differ from the control")
    annotation = b"__attribute__((__noinline__, __used__)) "
    edits = defaultdict(list)
    records = []
    for result in control["comparisons"].values():
        for row in result["functions"]:
            if row["status"] != "missing-source":
                continue
            name = row["symbol"]
            candidates = []
            for src in info["sources"][result["stem"]]:
                if name.encode() in files[src]:
                    off = module_declaration(files[src], name)
                    if off is not None:
                        candidates.append((src, off))
            record = dict(symbol=name, stem=result["stem"], candidates=candidates)
            records.append(record)
            if len(candidates) == 1:
                src, off = candidates[0]
                edits[src].append(off)
                record.update(original_sha256=info["files"][src], annotation=annotation.decode())
    if not edits:
        raise ConfigError("no unique absent module definitions to probe")
    for src, offsets in edits.items():
        for off in sorted(set(offsets), reverse=True):
            files[src] = files[src][:off]+annotation+files[src][off:]
        info["files"][src] = sha256(files[src]).hexdigest()
    info["emission_probes"] = records


def header_paths(pins):
    if not isinstance(pins, dict) or not pins:
        raise ConfigError("pin each diagnostic header")
    for name, digest in pins.items():
        if (native.relative(name) != name or not re.fullmatch(r"include/[A-Za-z0-9_./+-]+\.h", name)
                or not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest)):
            raise ConfigError("expected a kernel include path and SHA256")


def kernel_header_witness(literals, pins, data):
    """Corroborate each unique header path with the same path in the stock kernel."""
    names = {s.decode("ascii", "replace") for s in data.split(b"\0") if s.startswith(b"/") and s.endswith(b".h")}
    for name in pins:
        observed = {s for values in literals.values() for s in values if s.endswith("/"+name)}
        kernel = {s for s in names if s.endswith("/"+name)}
        if len(observed) != 1 or observed != kernel or "@kernel" in literals:
            raise ConfigError(f"inconsistent kernel and module filename for {name}")
    return {**literals, "@kernel": names}


def map_headers(tree, files, info, pins, literals):
    """Annotate copies of original headers in a private include directory. Never open a stock path."""
    header_paths(pins)
    mapped, evidence, roots = {}, {}, set()
    for name, expected in sorted(pins.items()):
        witnesses = [(stem, path) for stem, values in literals.items() for path in values
                     if path.endswith("/"+name)]
        if len({stem for stem, _ in witnesses}) < 2 or len({p for _, p in witnesses}) != 1:
            raise ConfigError(f"missing or ambiguous stock header filename for {name}")
        filename = witnesses[0][1]
        if (not re.fullmatch(r"/[A-Za-z0-9_./+-]{1,512}", filename)
                or native.relative(filename[1:]) != filename[1:]):
            raise ConfigError("invalid diagnostic header filename")
        roots.add(filename[:-len(name)])
        original = tree/name
        if (not original.is_file() or original.resolve() != tree.resolve()/name
                or git(tree, "ls-tree", "HEAD", "--", name).split()[:2] != ["100644", "blob"]):
            raise ConfigError(f"expected an ordinary kernel header {name}")
        data = subprocess.check_output(["git", "-C", tree, "show", "HEAD:"+name])
        if (data != original.read_bytes() or sha256(data).hexdigest() != expected
                or re.search(rb'(?m)^[ \t]*#[ \t]*(?:line\b|\d|include[ \t]*")', data)):
            raise ConfigError(f"changed or unsupported diagnostic header {name}")
        mapped["diagnostic-headers/"+name] = f'#line 1 "{filename}"\n'.encode("ascii")+data
        evidence[name] = dict(filename=filename, original_sha256=expected, modules=sorted(stem for stem, _ in witnesses))
    if len(roots) != 1 or any(p.startswith("diagnostic-headers/") for p in files):
        raise ConfigError("expected one stock kernel root and an unused diagnostic directory")
    mapped["Kbuild"] = b"NOSTDINC_FLAGS += -I$(src)/diagnostic-headers/include\n"+files["Kbuild"]
    info["diagnostic_headers"] = evidence
    info["files"].update({p: sha256(data).hexdigest() for p, data in mapped.items()})
    files.update(mapped)


def config_names(names):
    if (not isinstance(names, list) or not names
            or not all(isinstance(n, str) and re.fullmatch("CONFIG_[A-Z0-9_]+", n)
                       and not n.endswith("_MODULE") for n in names)
            or len(names) != len(set(names))):
        raise ConfigError("expected distinct built-in feature names in the module config header")


def disable_config(files, info, names, kernel_config):
    """Omit opt-in features only from an external module's pinned forced-include header."""
    config_names(names)
    header = native.relative(info["recipe"].get("header", ""))
    if (not header.endswith(".h") or header not in files
            or sha256(files[header]).hexdigest() != info["files"].get(header)):
        raise ConfigError("missing or changed forced module configuration")
    data = files[header]
    clean = donor_functions.mask(data)
    if (re.search(rb"(?m)^[ \t]*#[ \t]*(?!define\b)\w", clean)
            or re.search(rb"\\\r?\n|\r(?!\n)", data)):
        raise ConfigError("expected a flat module configuration header")
    lines = data.splitlines(keepends=True)
    omitted = {}
    for name in names:
        option = name.encode("ascii")
        pattern = rb"(?m)^[ \t]*#[ \t]*(?:define|undef)[ \t]+"+option+rb"(?:_MODULE)?\b"
        matches = list(re.finditer(pattern, clean))
        if len(matches) != 1 or re.search(pattern, kernel_config):
            raise ConfigError(f"expected one module-local definition of {name}")
        i = data.count(b"\n", 0, matches[0].start())
        if not re.fullmatch(rb"#define[ \t]+"+option+rb"[ \t]+1[ \t]*\r?\n?", lines[i]):
            raise ConfigError(f"expected an enabled boolean definition of {name}")
        lines[i] = b"\n" if lines[i].endswith(b"\n") else b""
        omitted[name] = i+1
    info["disabled_config"] = dict(header=header, original_sha256=info["files"][header], lines=omitted,
                                   kernel_config_sha256=sha256(kernel_config).hexdigest())
    files[header] = b"".join(lines)
    info["files"][header] = sha256(files[header]).hexdigest()


def probe_parent(cfg):
    if "isolated_from" in cfg:
        if (cfg.keys()-{"isolated_from", "units", "kernel_overflow", "donor", "changed_units", "unit_donor",
                        "diagnostic_headers", "disabled_config", "private_jumps", "private_lock_keys",
                        "private_constants", "kernel_header_witness", "paired_numbering"}
                or cfg.get("paired_numbering", True) is not True
                or ("paired_numbering" in cfg and not cfg.get("private_constants"))
                or cfg.get("kernel_header_witness", True) is not True
                or ("kernel_header_witness" in cfg and "diagnostic_headers" not in cfg)
                or cfg.get("private_constants", True) is not True
                or cfg.get("private_jumps", True) is not True or cfg.get("private_lock_keys", True) is not True
                or cfg.get("units") != "all" or cfg.get("kernel_overflow", True) is not True
                or ("donor" in cfg) != ("changed_units" in cfg)
                or not ({"kernel_overflow", "donor", "unit_donor", "diagnostic_headers", "disabled_config", "private_jumps",
                         "private_lock_keys", "private_constants"} & cfg.keys())):
            raise ConfigError("expected an all-unit isolated trial with an explicit change")
        if "disabled_config" in cfg:
            config_names(cfg["disabled_config"])
        if "diagnostic_headers" in cfg:
            header_paths(cfg["diagnostic_headers"])
        if "unit_donor" in cfg:
            donor = cfg["unit_donor"]
            if (cfg.keys()-{"isolated_from", "units", "kernel_overflow", "unit_donor"}
                    or not isinstance(donor, dict) or donor.keys() != {"name", "files"}
                    or not isinstance(donor["files"], dict) or not donor["files"]
                    or not all(isinstance(k, str) and k.endswith(".c") and native.relative(k) == k
                               and isinstance(v, str) and re.fullmatch("[0-9a-f]{64}", v)
                               for k, v in donor["files"].items())):
                raise ConfigError("expected individually pinned C units only")
            identifier(donor["name"])
        if "donor" in cfg:
            identifier(cfg["donor"])
            names = cfg["changed_units"]
            if (not isinstance(names, list) or not names or not all(isinstance(n, str) for n in names)
                    or len(names) != len(set(names))):
                raise ConfigError("expected distinct changed C units")
        return identifier(cfg["isolated_from"])
    if "revision_from" in cfg:
        if (cfg.keys()-{"source_order"} != {"revision_from", "patch_sha256", "units"}
                or ("source_order" in cfg and cfg["source_order"] is not True)):
            raise ConfigError("source revision needs a parent, patch pin and unit list")
        return identifier(cfg["revision_from"])
    if "compiler_from" in cfg:
        if cfg.keys() not in ({"compiler_from", "stage"}, {"compiler_from", "stage", "units"}):
            raise ConfigError("compiler probe may change only the compiler stage")
        return identifier(cfg["compiler_from"])
    keys = {"emit_missing_from", "line_offsets_from", "line_regions_from"} & cfg.keys()
    if keys:
        if len(cfg) != 1:
            raise ConfigError("module probe requires exactly one ordinary control")
        return identifier(cfg[keys.pop()])


def scope_flags(sources, selected, flags, original):
    """Kbuild CFLAGS_<basename>.o applies to every matching basename in the module tree."""
    from .linked import GROUP_FLAGS, SELECT_FLAGS, RELEASE_FLAGS, CALL_PHI_FLAGS, STORE_INPUT_FLAGS
    paths = [p for group in sources.values() for p in group]
    stems = [Path(p).stem for p in paths]
    if (not isinstance(selected, list) or not selected or len(set(selected)) != len(selected)
            or any(p not in paths or stems.count(Path(p).stem) != 1
                   or not re.fullmatch(r"[A-Za-z0-9_-]+", Path(p).stem) for p in selected)
            or flags not in (original + ["-mllvm", "-pre-RA-sched=source"],
                             original + list(GROUP_FLAGS), original + list(SELECT_FLAGS), original + list(STORE_INPUT_FLAGS),
                             original + list(SELECT_FLAGS + RELEASE_FLAGS),
                             original + list(SELECT_FLAGS + RELEASE_FLAGS + CALL_PHI_FLAGS))):
        raise ConfigError("unbound module object or unsupported compiler options")
    return ["CFLAGS_"+Path(src).stem+".o="+" ".join(flags[len(original):]) for src in sorted(selected)]


def revise(files, info, control, recipe, patch):
    """Change only the selected parent C units. Bind every other input to the control."""
    from .source_adapt import apply_delta
    if any(info[k] != control[k] for k in ("revision", "sources", "files", "manifest_sha256", "args",
                                           "flags", "compiler_sha256", "wrapper_sha256")):
        raise ConfigError("changed module control")
    if sha256(patch).hexdigest() != recipe["patch_sha256"]:
        raise ConfigError("unreviewed module patch")
    names = recipe["units"]
    sources = [n for paths in info["sources"].values() for n in paths]
    if (not isinstance(names, list) or not names or len(names) != len(set(names))
            or any(sources.count(n) != 1 or not n.endswith(".c") for n in names)):
        raise ConfigError("expected distinct module C sources")
    edited = {n: files[n] for n in names}
    apply_delta(edited, patch)
    if any(data == files[n] for n, data in edited.items()):
        raise ConfigError("missing module source change")
    info["revision_from"] = recipe["revision_from"]
    info["source_revision"] = recipe
    info["files"] = {**info["files"], **{n: sha256(data).hexdigest() for n, data in edited.items()}}
    if recipe.get("source_order"):
        flags = info["flags"]
        info["args"] = info["args"] + scope_flags(info["sources"], names,
                                                 flags + ["-mllvm", "-pre-RA-sched=source"], flags)
    files.update(edited)


def line_control(recipes, parent, profiles):
    """Resolve one complete external compiler build back to its ordinary source control."""
    variant = recipes[parent]
    base = probe_parent(variant)
    if (not base or "compiler_from" not in variant or variant.get("units") != "all"
            or variant["stage"] not in profiles or probe_parent(recipes[base]) is not None):
        raise ConfigError("line experiment needs an independent all-unit compiler control")
    return dict(recipes[base], stage=variant["stage"])


def isolated_variant(info, control, trial, base, compiler_parent):
    """Keep the isolated SDK pinned and permit only declared C units and kernel overflow semantics."""
    if (control.get("compiler_from") != compiler_parent or control.get("recipe") != base
            or info["flags"] or control["flags"] or control.get("repeated_builds") != 2
            or any(info[k] != control.get(k) for k in (
                "external_compiler", "compiler_units", "sources", "providers", "manifest_sha256",
                "args", "wrapper_sha256", "compiler", "compiler_sha256", "url"))
            or info["files"].keys() != control["files"].keys()):
        raise ConfigError("changed isolated SDK control")
    changes = {name for name, digest in info["files"].items() if digest != control["files"][name]}
    if (changes != set(trial.get("changed_units", []))
            or not changes.issubset(info["compiler_units"])
            or bool(changes) != (info["revision"] != control["revision"])
            or info["donor"] != trial.get("donor", control["donor"])):
        raise ConfigError("unexpected isolated module source changes")
    info["isolated_from"] = trial["isolated_from"]
    info["isolated_variant"] = trial
    if trial.get("kernel_overflow"):
        info["flags"] = ["-fno-strict-overflow"]


def select_donor_units(dev, files, info, selection):
    """Replace named whole C inputs from one earlier revision of the same repository."""
    donor = dev.donor(selection["name"])
    donor.check()
    if donor.url != info["url"] or donor.rev == info["revision"]:
        raise ConfigError("need a separate revision of this module donor")
    changes = {}
    for path, pin in sorted(selection["files"].items()):
        if path not in info["compiler_units"] or not path.endswith(".c") or native.relative(path) != path:
            raise ConfigError("uncompiled donor input")
        entry = git(donor.path, "ls-tree", donor.rev, "--", path)
        if not re.fullmatch(r"100(?:644|755) blob [0-9a-f]+\t"+re.escape(path), entry):
            raise ConfigError("expected regular donor source")
        source = subprocess.check_output(["git", "-C", donor.path, "show", donor.rev+":"+path])
        if sha256(source).hexdigest() != pin or sha256(files[path]).hexdigest() != info["files"][path]:
            raise ConfigError("changed module source")
        if mapping := info.get("diagnostics", {}).get(path):
            prefix = f'#line 1 "{mapping["filename"]}"\n'.encode("ascii")
            if not files[path].startswith(prefix) or sha256(files[path][len(prefix):]).hexdigest() != mapping["original_sha256"]:
                raise ConfigError("changed diagnostic mapping")
            source = prefix+source
        if files[path] == source:
            raise ConfigError("unchanged donor source")
        changes[path] = source
    info["unit_donor"] = dict(name=donor.name, revision=donor.rev, url=donor.url,
                              previous={k: info["files"][k] for k in changes}, files=selection["files"])
    for path, source in changes.items():
        files[path] = source
        info["files"][path] = sha256(source).hexdigest()
        if path in info.get("diagnostics", {}):
            info["diagnostics"][path]["original_sha256"] = selection["files"][path]


def setup(dev, run, name, control=None):
    root = linked.location(dev, run)
    recipes = dev.raw["module_trial"]
    cfg = recipes[identifier(name)]
    parent = probe_parent(cfg)
    variant = cfg.get("stage") if "compiler_from" in cfg else None
    lines = bool({"line_offsets_from", "line_regions_from"} & cfg.keys())
    external_lines = False
    isolated = "isolated_from" in cfg
    if parent is not None:
        if control is None:
            raise ConfigError("probe requires a prior ordinary module trial")
        cfg = recipes[parent]
        if probe_parent(cfg) is not None:
            if not (lines or isolated):
                raise ConfigError("unsupported chained module experiment")
            cfg = line_control(recipes, parent, dev.raw.get("compiler_benchmark", {}))
            external_lines = True
        if isolated:
            if not external_lines:
                raise ConfigError("isolated trial requires an all-unit external compiler parent")
            base = cfg
            if "donor" in recipes[name]:
                cfg = dict(cfg, donor=recipes[name]["donor"])
        if variant is not None:
            cfg = dict(cfg, stage=identifier(variant))
    settings, _, compiler, wrapper, flags = linked.settings(dev)
    if "stage" in cfg:
        compiler, flags = linked.compiler_for_run(dev, dict(settings, compiler_stages={run: cfg["stage"]}),
                                                 run, compiler, flags)
    files, sources, info = materialize(dev, cfg, root/"tree")
    args = ["ARCH=arm", *settings["make"], "CC=kr-trial-cc"]
    if not all(re.fullmatch(r"(?:ARCH|CROSS_COMPILE|HOSTCFLAGS|CC)=[\w./+-]+", a) for a in args):
        raise ConfigError("unsupported external Kbuild settings")
    if build.digest(root/"bin/kr-trial-cc") != build.digest(wrapper):
        raise ConfigError("changed compiler launcher")
    info.update(flags=flags, compiler=str(compiler), compiler_sha256=build.digest(compiler),
                wrapper_sha256=build.digest(wrapper), args=args, sources=sources, recipe=cfg,
                files={p: sha256(data).hexdigest() for p, data in files.items()})
    if cfg.get("diagnostic_paths"):
        map_diagnostics(dev, files, info)
    if variant is not None:
        if any(info[k] != control[k] for k in ("revision", "sources", "files", "manifest_sha256", "args")):
            raise ConfigError("compiler experiment changed the source control")
        info["compiler_from"] = parent
        if variant in dev.raw.get("compiler_benchmark", {}):
            if recipes[name].get("units") != "all" or flags:
                raise ConfigError("an independent toolchain must rebuild all units without inherited flags")
            info["external_compiler"] = dev.raw["compiler_benchmark"][variant]
            info["compiler_units"] = sorted(src for group in sources.values() for src in group)
        elif "units" in recipes[name]:
            selected = recipes[name]["units"]
            if selected == "all":
                selected = sorted(src for group in sources.values() for src in group)
            info["args"] = args + scope_flags(sources, selected, flags, control["flags"])
            info["flags"] = control["flags"]
            info["compiler_units"] = sorted(selected)
    elif isolated:
        info["external_compiler"] = dev.raw["compiler_benchmark"][cfg["stage"]]
        info["compiler_units"] = sorted(src for group in sources.values() for src in group)
        isolated_variant(info, control, recipes[name], base, recipes[parent]["compiler_from"])
        if "unit_donor" in recipes[name]:
            select_donor_units(dev, files, info, recipes[name]["unit_donor"])
        if "disabled_config" in recipes[name]:
            disable_config(files, info, recipes[name]["disabled_config"],
                           (root/"out/kernel/include/generated/autoconf.h").read_bytes())
        if "diagnostic_headers" in recipes[name]:
            headers = recipes[name]["diagnostic_headers"]
            literals = diagnostic_literals(dev, info, b".h")
            if recipes[name].get("kernel_header_witness"):
                from . import stock
                digest = build.digest(dev.stock_kernel)
                if digest != json.loads((root/"linked.json").read_bytes())["stock_sha256"]:
                    raise ConfigError("changed stock kernel for module paths")
                literals = kernel_header_witness(literals, headers, stock.kernel_bytes(dev.stock_kernel))
                info["kernel_header_sha256"] = digest
            map_headers(root/"tree", files, info, headers, literals)
    elif "revision_from" in recipes[name]:
        revise(files, info, control, recipes[name], (dev.root/"trials"/(name+".patch")).read_bytes())
    elif lines:
        from . import module_lines
        if external_lines:
            info["external_compiler"] = dev.raw["compiler_benchmark"][cfg["stage"]]
            info["compiler_units"] = sorted(src for group in sources.values() for src in group)
            if (flags or control.get("compiler_from") != recipes[parent]["compiler_from"]
                    or any(info[k] != control.get(k) for k in ("recipe", "external_compiler", "compiler_units",
                           "manifest_sha256", "args", "wrapper_sha256", "compiler"))):
                raise ConfigError("changed isolated compiler control")
        if "line_regions_from" in recipes[name]:
            from . import module_regions
            info["line_regions_from"] = parent
            module_regions.probe(dev, files, info, control)
        else:
            info["line_offsets_from"] = parent
            module_lines.probe(dev, files, info, control)
    elif parent is not None:
        info["emit_missing_from"] = parent
        emit_missing(files, info, control)
    return root, files, info


def compile_set(dev, root, files, info, folder, jobs=12):
    for path, data in files.items():
        build.put(folder/path, data)
    env = dev.environment()
    env.update(PATH=str(root/"bin")+":/usr/bin:/bin", KR_TRIAL_CC=info["compiler"],
               LC_ALL="C", TMPDIR=str(folder), KCFLAGS=" ".join(info["flags"]+info.get("debug_maps", [])+[
                   "-fdebug-prefix-map="+str(folder)+"=/external"]))
    # Keep diagnostics from concurrent compilers intact for replay.
    argv = ["make", "--output-sync=target", "-C", str(root/"tree"), "O="+str(root/"out/kernel"), *info["args"],
            "-j"+str(jobs), "M="+str(folder), "modules"]
    proc = subprocess.run(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    log = proc.stdout.replace(str(folder), "<trial>")
    if proc.returncode:
        raise ConfigError("external Kbuild failed\n"+log[-2400:])
    warnings = sorted(line for line in log.splitlines() if "warning" in line.lower() or "error:" in line.lower())
    modules = {stem: folder/(stem+".ko") for stem in info["sources"]}
    if set(modules.values()) != set(folder.rglob("*.ko")):
        raise ConfigError("external Kbuild produced unexpected modules")
    return modules, warnings


def reproduce(dev, run, name, check, control=None):
    """Build twice from empty directories at the same path for __FILE__ literals."""
    root, files, info = setup(dev, run, name, control)
    parent = dev.work/"module-trials"/identifier(run)/identifier(name)
    inputs = dict(name=name, info=info, control=control, recipe=dev.raw["module_trial"][name],
                  folder=str(parent), env=dev.build.get("env", {}), host=host_tools(info["args"]),
                  tree=scan_cache.tree(root/"tree"), out=scan_cache.tree(root/"out/kernel"),
                  code=scan_cache.code("corpus_modules", "build_twice", "compile_set")) if not check else {}
    updates, warnings, artifacts, owners = scan_cache.reuse(
        dev, "module-builds", inputs, lambda: build_twice(dev, root, files, dict(info), parent, name, control),
        enabled=not check)
    info.update(updates)
    info.update(repeated_builds=2, warnings=warnings,
                artifacts={n: sha256(blob).hexdigest() for n, blob in artifacts.items()})
    archive = parent/sha256(json.dumps(info, sort_keys=True).encode()).hexdigest()
    for path, blob in {**artifacts, **files}.items():
        dest = archive/path
        if dest.exists() or check:
            if not dest.is_file() or dest.read_bytes() != blob:
                raise ConfigError(f"changed or missing module artifact {dest}")
        else:
            build.put(dest, blob)
    info["archive"] = str(archive)
    return info, owners


def host_tools(args):
    """Identify the assembler, linker and make used around the pinned compiler."""
    prefix = next((a.partition("=")[2] for a in args if a.startswith("CROSS_COMPILE=")), "")
    tools = [shutil.which(t, path="/usr/bin:/bin") for t in (prefix+"as", prefix+"ld", prefix+"objcopy", "make")]
    return {t: build.digest(Path(t)) for t in tools if t}


def build_twice(dev, root, files, info, parent, name, control):
    """Two clean builds. Return fields for the record, warnings, artifacts and source owners."""
    before = dict(info)
    if not parent.resolve().is_relative_to(dev.work.resolve()):
        raise ConfigError("module build outside private workspace")
    parent.mkdir(parents=True, exist_ok=True)
    folder = parent/"build"
    if dev.raw["module_trial"][name].get("stage") == "store_inputs_only":
        # Module __FILE__ literals can include the trial directory. Require the two
        # toolchains to produce identical modules at one path before enabling the flag.
        if not control or not info.get("compiler_units") or info["flags"] != control["flags"]:
            raise ConfigError("expected scoped store-input trial")
        # Clang records its absolute builtin-header directory in DWARF even when
        # all header contents match. Apply one common logical root to both tools.
        paths = [Path(r["compiler"]).resolve().parents[1]/"lib/clang" for r in (control, info)]
        if any(not p.is_dir() or " " in str(p) for p in paths):
            raise ConfigError("missing compiler resource directory")
        info["debug_maps"] = [f"-fdebug-prefix-map={p}=/clang-resources" for p in paths]
        baseline = dict(info, args=control["args"])
        if (build.digest(Path(control["compiler"])) != control["compiler_sha256"]
                or any(info[k] != control[k] for k in ("files", "wrapper_sha256", "sources"))):
            raise ConfigError("parent compiler or sources changed")
        parent_build = dict(control, debug_maps=info["debug_maps"])
        for key, tool in (("parent_artifacts", parent_build), ("disabled_artifacts", baseline)):
            folder.mkdir()
            try:
                outputs, _ = compile_set(dev, root, files, tool, folder)
                info[key] = {p.name: build.digest(p) for p in outputs.values()}
            finally:
                shutil.rmtree(folder)
        if info["disabled_artifacts"] != info["parent_artifacts"]:
            raise ConfigError("disabled store-input compiler changed the same-path parent module")
    previous = None
    for _ in range(2):
        folder.mkdir()
        try:
            outputs, warnings = compile_set(dev, root, files, info, folder)
            artifacts = {p.name: p.read_bytes() for p in outputs.values()}
            owners = {}
            for stem, sources in info["sources"].items():
                units = defaultdict(list)
                for src in sources:
                    obj = elfmod.Module((folder/src).with_suffix(".o"))
                    for section, symbol in obj.functions:
                        units[section, symbol].append(src)
                owners[stem] = units
            if previous is not None and previous != (artifacts, warnings, owners):
                raise ConfigError(f"non-reproducible external modules for {name}")
            previous = artifacts, warnings, owners
        finally:
            shutil.rmtree(folder)
    return {k: v for k, v in info.items() if before.get(k) != v}, warnings, artifacts, owners


def compare_rows(rows, old, new, stem, owners, trial, credit, *, private_jumps=False,
                 private_lock_keys=False, private_constants=False, paired_numbering=False):
    """Credit only distinct locations in the original stock inventory."""
    a, b = module_bodies.Index(old, stem), module_bodies.Index(new, stem)
    report = elfmod.compare(old, new)
    report.pop("function_rows", None)
    private = module_locals.bind(a, b)
    private = module_anchors.apply(a, b, old, new, owners, private)
    aliases, extra = module_aliases.prepare_tables(a, b, old, new, private)
    private.update(extra)
    registrations = module_aliases.prepare_registration(a, b, old, new, owners)
    for index in (a, b):
        children = module_aliases.extra_literals(index)
        if children.keys() & index.children.keys():
            raise ConfigError("conflicting module literal identities")
        index.children.update(children)
    if private_constants:
        from . import module_constants
        private.update(module_constants.apply(a, b, old, new, owners, private))
        if paired_numbering:
            from . import module_numbering
            private.update(module_numbering.apply(a, b, old, new, owners, private))
    tables = module_bodies.Tables(a, b)
    owned = module_locals.owned_functions(private, owners)
    if private_lock_keys:
        from . import module_lock_keys
        private.update(module_lock_keys.apply(a, b, old, new, private, owned))
    comparisons = []
    for row in rows:
        key = row["section"], row["symbol"]
        sources = owners.get(key, [])
        binding = {}
        location = (*key, row["offset"], row["size"])
        if row["status"] == "ambiguous" and not row["aliases"] and location in owned:
            label, sources = owned[location]
            binding = dict(private=label)
            key = key[0], label
        elif (row["status"] == "ambiguous" and key in registrations and len(sources) == 1
              and module_aliases.matches_entry(row, sources[0], registrations[key])):
            binding = dict(registration=registrations[key])
        elif row["status"] != "open":
            row["donor"] = "ambiguous"
            continue
        candidate = b.bodies.get(key)
        if a.module.functions.get(key) != [(row["offset"], row["size"])]:
            raise ConfigError(f"module location changed for {stem} {key}")
        if len(sources) == 1:
            row["source"] = sources[0]
        row["donor"] = ("absent" if key not in b.bodies else "ambiguous" if not candidate else
                        "same-size" if len(candidate[0]) == row["size"] else "size-diff")
        verdict = module_bodies.verify(a, b, key, tables,
                                       private_jumps=private_jumps and "private" in binding)
        if verdict["status"] == "agree" and len(sources) != 1:
            verdict = dict(status="ambiguous-source")
        row["object_status"] = verdict["status"]
        if verdict["status"] == "agree":
            credit(row, "object-verified", sources[0], f"module-trials/{trial}/{stem}",
                   **(binding if "registration" in binding else {}))
        comparisons.append(dict(section=key[0], symbol=row["symbol"], section_offset=row["offset"],
                                sources=sources, **binding, **verdict))
    roots = {name for r in comparisons for name in r.get("tables", [])}
    return dict(stem=stem, stock_sha256=build.digest(old), trial_sha256=build.digest(new), module=report,
                tables=tables.used(roots), private_symbols=private, device_tables=aliases,
                counts=Counter(r["status"] for r in comparisons), functions=comparisons)


def merge_trials(rows, trials, credit):
    """Keep independent builds separate. Count a verified stock address only once."""
    ranked = sorted(trials, key=lambda trial: (trial[1]["module"]["status"] != "match",
                                                -trial[1]["counts"].get("agree", 0), trial[0]))
    for rank, (name, result, candidates) in enumerate(ranked):
        result.update(primary=rank == 0, trial=name, added=0)
        for row, candidate in zip(rows, candidates, strict=True):
            if any(row[k] != candidate[k] for k in ("image", "section", "offset", "size", "symbol")):
                raise ConfigError("misaligned stock module locations")
            verified = candidate["status"] == "object-verified"
            fresh = verified and row["status"] in ("open", "ambiguous")
            if fresh:
                result["added"] += 1
            if not rank or fresh:
                row.update(candidate)
            elif verified:
                kwargs = {}
                if row.get("aliases"):
                    proof, = [f["registration"] for f in result["functions"]
                              if f["section"] == row["section"] and f["symbol"] == row["symbol"]
                              and f["status"] == "agree" and "registration" in f]
                    kwargs["registration"] = proof
                credit(row, "object-verified", candidate["source"], candidate["evidence"], **kwargs)


def run(dev, run, rows, check, credit):
    groups = defaultdict(list)
    for row in rows:
        groups[row["image"]].append(row)
    results, by_file = {}, defaultdict(list)
    for name in dev.raw.get("corpus", {}).get("module_trials", []):
        if name in results:
            raise ConfigError(f"duplicate module trial {name}")
        control = probe_parent(dev.raw["module_trial"][identifier(name)])
        info, owners = reproduce(dev, run, name, check, results.get(control))
        info["comparisons"] = {}
        with (dev.reports/"modules.tsv").open() as stream:
            inventory = list(csv.DictReader(stream, delimiter="\t"))
        for stem in sorted(info["sources"].keys()-set(info["providers"])):
            matches = [e for e in inventory if e["stem"] == stem]
            if len(matches) != 1 or matches[0]["file"] not in groups:
                raise ConfigError(f"expected exactly one stock module for {stem}")
            entry = matches[0]
            filename = entry["file"]
            old, new = dev.stock/filename, Path(info["archive"])/(stem+".ko")
            candidates = [dict(r) for r in groups[filename]]
            result = compare_rows(candidates, old, new, stem, owners[stem], name, credit,
                                  private_jumps=info.get("isolated_variant", {}).get("private_jumps", False),
                                  private_lock_keys=info.get("isolated_variant", {}).get("private_lock_keys", False),
                                  private_constants=info.get("isolated_variant", {}).get("private_constants", False),
                                  paired_numbering=info.get("isolated_variant", {}).get("paired_numbering", False))
            if result["stock_sha256"] != entry["sha256"] or result["trial_sha256"] != info["artifacts"][new.name]:
                raise ConfigError(f"module input changed during comparison for {stem}")
            info["comparisons"][filename] = result
            by_file[filename].append((name, result, candidates))
        results[name] = info
    for filename, trials in by_file.items():
        merge_trials(groups[filename], trials, credit)
    return results

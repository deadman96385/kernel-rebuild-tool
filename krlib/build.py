"""Isolated module builds against the finished base kernel."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess

from .config import ConfigError, git, norm
from .recipes import Recipe

VERSION = "6"          # bump when generated inputs change meaning


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def put(path, data):
    """Leave unchanged inputs untouched so Kbuild can reuse their objects."""
    data = data.encode() if isinstance(data, str) else data
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.is_file() or path.read_bytes() != data:
        path.write_bytes(data)


def base_key(dev):
    """Everything outside the module that can change its bytes."""
    if dev.base_rev and git(dev.base, "rev-parse", "HEAD") != dev.base_rev:
        raise ConfigError(f"base kernel is not at the pinned {dev.base_rev}")
    key = sha256(VERSION.encode())
    for name in (".config", "Module.symvers", "include/generated/autoconf.h", "include/generated/utsrelease.h"):
        key.update((dev.out/name).read_bytes())
    key.update(repr(sorted(dev.build.items(), key=lambda x: x[0])).encode())
    return key.hexdigest()


def symvers_line(layout, symbol, row):
    owner, crc, kind, ns = row
    values = dict(crc=f"0x{crc:08x}", symbol=symbol, module=owner, export=kind, namespace=ns)
    return "\t".join(values[k] for k in layout.split())+"\n"


def write_providers(dev, vendor, layout, stems):
    """Link against stock providers, always omitting the module's own exports."""
    folder = dev.work/"providers"
    # Clang LTO in older Kbuild releases exports the intermediate object name.
    suffix = dev.build.get("provider_suffix", "")
    if suffix not in ("", ".lto"):
        raise ConfigError("unsupported module provider suffix")
    lines = [(norm(row[0]), symvers_line(layout, sym, (row[0] + suffix, *row[1:])))
             for sym, row in sorted(vendor.items())]
    for stem in stems:
        put(folder/f"{stem}.symvers", "".join(t for owner, t in lines if owner != norm(stem)))
    return folder


def header_overlay(dev, donor):
    """include/<donor>/ in the device folder, copied where Kbuild can read it."""
    source, out = dev.root/"include"/donor.name, dev.work/"overlay"/donor.name
    files = {p.relative_to(source).as_posix(): p.read_bytes() for p in sorted(source.rglob("*.h"))}
    for rel, data in files.items():
        put(out/rel, data)
    for p in out.rglob("*.h"):
        if p.relative_to(out).as_posix() not in files:
            p.unlink()
    return (out, sha256(repr(sorted(files.items())).encode()).hexdigest()[:16]) if files else None


def mapped_source(data, filename):
    """Set the C preprocessor's original source path without changing line numbers."""
    if not filename.startswith("/") or any(c in filename for c in ('"', chr(92), chr(10), chr(13), chr(0))):
        raise ConfigError("expected an absolute source filename without escapes")
    # genksyms identifies source-local types by the original input filename.
    # The directive names line zero because the following #endif consumes it.
    return ('#ifndef __GENKSYMS__' + chr(10) + '#line 0 "' + filename + '"' + chr(10) + "#endif" + chr(10)).encode() + data


def generate(dev, recipe, donor, header, dest):
    """Copy the sources and write a Kbuild file. The donor tree stays read-only."""
    root, base = donor.path, donor.path/recipe.directory
    # srcversion hashes the sources plus headers in the object's own directory.
    # Keep our header out of there, and keep the donor's own headers in.
    versioned = any(b"MODULE_VERSION(" in (base/s).read_bytes() for s in recipe.sources)
    wanted = {}
    for s in recipe.sources:
        wanted[s] = base/s
        if versioned:
            for h in (base/s).parent.glob("*.h"):
                wanted[(Path(s).parent/h.name).as_posix()] = h
    put(dest/"kr-generated/donor.h", header)
    for rel, src in wanted.items():
        data = src.read_bytes()
        if donor.prefix and dev.build.get("source_line_paths") and src.suffix == ".c":
            if dev.build.get("macro_prefix_map", True):
                raise ConfigError("choose one source path mapping method")
            data = mapped_source(data, str(Path(donor.prefix)/src.relative_to(root)))
        put(dest/rel, data)
    objects = list(recipe.objects) or [str(Path(s).with_suffix(".o")) for s in recipe.sources]
    lines = []
    if len(objects) != len(recipe.sources):
        raise ConfigError(f"{recipe.stem}: object/source count differs")
    for obj, src in zip(objects, recipe.sources):
        if str(Path(src).with_suffix(".o")) != obj or src.endswith(".o_shipped"):
            action = "if_changed,copy" if src.endswith(".o_shipped") else "if_changed_rule,cc_o_c"
            lines.append(f"$(obj)/{obj}: $(src)/{src} FORCE\n\t$(call {action})")
    if len(objects) > 1 and recipe.stem+".o" in objects:
        # Kbuild cannot link an object into a composite of the same name.
        source = recipe.sources[objects.index(recipe.stem+".o")]
        ext = Path(source).suffix
        if source != recipe.stem+ext or ext not in (".c", ".S"):
            raise ConfigError(f"{recipe.stem}: overlapping object name needs native Kbuild")
        put(dest/f"kr_primary{ext}", (base/(recipe.stem+ext)).read_bytes())
        (dest/(recipe.stem+ext)).unlink(missing_ok=True)
        objects[objects.index(recipe.stem+".o")] = "kr_primary.o"
    flags, configs = dev.rules_for(recipe.stem)
    flags = recipe.flags+flags
    shadows = [f[7:] for f in flags if f.startswith("shadow:")]
    for name in shadows:
        # Searched before the base kernel's include/, at the natural include point.
        put(dest/"kr-shadow"/name, f'#include "{root}/include/{name}"\n')
    # First kr-shadow in the module, then corrected shared headers, then everything else.
    lines.append("NOSTDINC_FLAGS += -I$(src)/kr-shadow")
    if overlay := header_overlay(dev, donor):
        lines[-1] += f" -I{overlay[0]}\n# overlay {overlay[1]}"
    text = lambda f: dev.expand_flag(f).replace("{donor}", str(root)).replace("{base}", str(base)).replace("{srctree}", str(dev.base))
    all_flags = ["-include $(src)/kr-generated/donor.h", "-I$(src)", "-I{base}"]
    all_flags += [f"-I{p}" for p in dev.build.get("includes", [])]
    prefix = donor.prefix
    if prefix is not None and dev.build.get("macro_prefix_map", True):
        # __FILE__ strings are data. Reproduce the path the vendor build used.
        all_flags += [f"-fmacro-prefix-map=$(src)={prefix}/{recipe.directory}", f"-fmacro-prefix-map={{donor}}={prefix}"]
    all_flags += [f for f in flags if not f.startswith("shadow:")] + [f"-D{c}_MODULE=1" for c in configs]
    lines += ["ccflags-y += " + " ".join(dict.fromkeys(map(text, all_flags))), f"obj-m := {recipe.stem}.o"]
    if objects != [recipe.stem+".o"]:
        lines.append(f"{recipe.stem}-y := " + " ".join(objects))
    put(dest/"Kbuild", "\n".join(lines)+"\n")


def input_key(common, dest, providers):
    key = sha256(common.encode())
    for path in sorted(dest.rglob("*")):
        if path.is_file() and (path.suffix in (".c", ".h", ".S", ".inc", ".lds", ".o_shipped") or path.name == "Kbuild") \
                and not path.name.endswith(".mod.c"):
            key.update(path.relative_to(dest).as_posix().encode()+path.read_bytes())
    key.update(providers.read_bytes())
    return key.hexdigest()


def compile_module(dev, env, dest, stem, providers, key, jobs=1, retry=False):
    stamp, ko, log = dest/"result.json", dest/f"{stem}.ko", dest/"build.log"
    if stamp.is_file():
        old = json.loads(stamp.read_text())
        if old["key"] == key and (old["status"] == "built" and ko.is_file() and digest(ko) == old["digest"]
                                  or old["status"] == "build-failed" and not retry):
            return dict(old, cached=True)
    stamp.unlink(missing_ok=True)
    ko.unlink(missing_ok=True)
    with log.open("wb") as f:
        rc = subprocess.run(dev.make("-s", f"M={dest}", f"-j{jobs}", f"KBUILD_EXTRA_SYMBOLS={providers}", "modules"),
                            env=env, stdout=f, stderr=subprocess.STDOUT).returncode
    if rc == 0 and ko.is_file():
        result = dict(key=key, status="built", digest=digest(ko), detail="")
    else:
        lines = log.read_text(errors="replace").splitlines()
        first = next((s for s in lines if re.search(r"error:|ERROR:|No rule to make|undefined!", s)),
                     lines[0] if lines else "no output")
        result = dict(key=key, status="build-failed", digest="", detail=first.replace(str(dev.work)+"/", "")[:300])
    put(stamp, json.dumps(result)+"\n")
    return dict(result, cached=False)


def run_all(dev, plans, jobs, retry=False, settle=None):
    """plans: dicts with dest, stem, sources. Largest first keeps slots busy."""
    common, env = base_key(dev), dev.environment()
    done = []

    def compile_(plan, retry=retry):
        providers = dev.work/"providers"/f"{plan['stem']}.symvers"
        key = input_key(common, plan["dest"], providers)
        return dict(plan, **compile_module(dev, env, plan["dest"], plan["stem"], providers, key, retry=retry))

    one = (lambda plan: settle(plan, compile_)) if settle else compile_
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        todo = [pool.submit(one, p) for p in sorted(plans, key=lambda p: -len(p["sources"]))]
        for f in as_completed(todo):
            done.append(f.result())
            if len(done) % 50 == 0 or len(done) == len(todo):
                print(f"  {len(done)}/{len(todo)} builds, {sum(r['cached'] for r in done)} cached,"
                      f" {sum(r['status'] == 'built' for r in done)} linked", flush=True)
    return done


# Edits and adopted modules ---------------------------------------------------

def recipe_text(recipe, patched, digest_, accepted="", reason="", dev=None):
    metadata = ""
    if dev is not None:
        from .workspace import place
        donor = dev.donor(recipe.donor)
        origin = dict(workspace=donor.workspace, project=donor.name, revision=donor.rev,
                      mount=donor.mount, directory=recipe.directory, method=recipe.method)
        for section, values in (("origin", origin), ("destination", place(dev, recipe))):
            if values:
                metadata += f"\n[{section}]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in values.items())
        for src in recipe.sources:
            if src.endswith(".o_shipped"):
                path = donor.path/recipe.directory/src
                metadata += f'\n[[binary]]\npath = {json.dumps(src)}\nsha256 = "{digest(path)}"\n'

    q = json.dumps
    return (f"# Generated by kr.py adopt. The build applies the patch with no fuzz.\n"
            f"stem = {q(recipe.stem)}\ndonor = {q(recipe.donor)}\ndirectory = {q(recipe.directory)}\n"
            f"method = {q(recipe.method)}\nsources = {q(recipe.sources)}\nflags = {q(recipe.flags)}\n"
            f"objects = {q(recipe.objects)}\nrule = {q(recipe.rule)}\ndependencies = {q(recipe.dependencies)}\n"
            f"patch = {q(patched)}\nmatched_sha256 = {q(digest_)}\n"
            + (f"accepted = {q(accepted)}\naccepted_because = {q(reason)}\n" if accepted else "") + metadata)


def load_recipe(raw):
    return Recipe(**{k: raw[k] for k in ("stem", "donor", "directory", "sources", "method", "flags",
                                        "objects", "rule", "dependencies") if k in raw})


def seed_edit(dev, plan):
    dest = dev.work/"edits"/plan["stem"]
    if dest.exists():
        return dest, False
    skip = shutil.ignore_patterns("*.o", "*.o.symversions", "*.ko", "*.mod", "*.mod.c", ".*", "*.log", "result.json", "compare.json", "repairs.json", "stubs-tried",
                                  "modules.order", "Module.symvers")
    shutil.copytree(plan["dest"], dest/"tree", ignore=skip)
    shutil.copytree(plan["dest"], dest/"orig", ignore=skip)
    put(dest/"recipe.json", json.dumps(asdict(plan["recipe"]), indent=1)+"\n")
    return dest, True


def edit_patch(dest):
    run = subprocess.run(["diff", "-urN", "-x", "*.o", "-x", "*.o.symversions", "-x", "*.ko", "-x", "*.mod*", "-x", ".*", "-x", "*.log",
                          "-x", "result.json", "-x", "compare.json", "-x", "modules.order", "-x", "Module.symvers", "orig", "tree"],
                         cwd=dest, capture_output=True, text=True)
    if run.returncode > 1:
        raise RuntimeError(run.stderr)
    # File times would make every regenerated patch look changed.
    text = re.sub(r"^((?:---|\+\+\+) \S+)\t.*$", r"\1", run.stdout, flags=re.M)
    return re.sub(r"^diff -urN .*\n", "", text, flags=re.M)

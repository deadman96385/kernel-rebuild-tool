"""Build opt-in, bounded diagnostic line mappings. No function credit is assigned here."""
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess

from elftools.elf.elffile import ELFFile

from . import build, builtins, corpus_diagnostics, donor_functions, linked, module_regions
from . import native, paired_recovery, stock, unit_recovery
from .corpus_profile import checked_file, require
from .workspace import identifier


def generate(raw, source, filename, regions, *, plain=False):
    """Map half-open logical line intervals, preserving both ordinary and genksyms filenames."""
    require(source.endswith(".c") and (filename is None if plain else
                                      re.fullmatch(r"[/A-Za-z0-9._+-]+", filename)),
            "invalid diagnostic path")
    marker = b"" if plain else linked.diagnostic_marker(source, filename, "preserve-genksyms")
    require(raw.startswith(marker) and raw.endswith(b"\n"), "unexpected diagnostic preamble or EOF")
    body = raw[len(marker):]
    clean = donor_functions.mask(body)
    # A splice can hide a directive or turn the next line into part of a comment.
    splice = rb"\\[ \t]*\r?\n"
    require(donor_functions.mask(re.sub(splice, b"", body)) == re.sub(splice, b"", clean)
            and not re.search(rb"(?m)^[ \t]*#[ \t]*\w*\\[ \t]*\r?$", clean), "ambiguous C continuation")
    require(not re.search(rb"/\*|KR_DIAGNOSTIC_UNIT|%:|[\v\f]", clean) and b"??/" not in body,
            "unsupported preprocessor spelling or diagnostic override")
    # A one-argument forwarding macro reports the invocation line. Permit this
    # narrow form only before the first region, never a conditional on __LINE__.
    forward = rb"(?m)^#define \w+\((\w+)\)[ \t]+\w+\(\1, __LINE__\)$"
    last = max((clean.count(b"\n", 0, m.start())+1 for m in re.finditer(forward, clean)), default=0)
    screened = re.sub(forward, b"", clean)
    joined = re.sub(splice, b"", screened)
    require(not re.search(rb"(?m)^[ \t]*#[ \t]*(?:line\b|\d|[^\n]*\b__LINE__\b)", joined),
            "unsafe line directive")
    points = set(module_regions.boundaries(body, screened))
    require(regions and isinstance(regions, list), "no diagnostic regions")
    lines = body.split(b"\n")
    output, previous = [marker], 1
    for region in regions:
        require(isinstance(region, list) and len(region) == 3 and all(type(v) is int for v in region),
                "expected [start, end, delta]")
        start, end, delta = region
        require(previous <= start < end <= len(lines) and start > last and {start, end} <= points
                and delta and 1 <= start+delta <= end-1+delta <= 2147483647,
                f"invalid or unbounded diagnostic region {region}")
        for number, stop in ((start+delta, start), (end, end)):
            if stop > previous:
                output.append(b"\n".join(lines[previous-1:stop-1])+b"\n")
            suffix = "" if plain else " KR_DIAGNOSTIC_UNIT"
            output.append(f"#line {number}{suffix}\n".encode())
            previous = stop
    return b"".join(output)+b"\n".join(lines[previous-1:])


def export_versions(path):
    """Reject a missing versioning pass even if the recipe wrongly declares no exports."""
    with path.open("rb") as stream:
        symbols = ELFFile(stream).get_section_by_name(".symtab")
        values, exports = {}, set()
        for sym in symbols.iter_symbols():
            if sym.name.startswith("__ksymtab_"):
                name = sym.name[10:]
                require(name not in exports and type(sym["st_shndx"]) is int, "invalid or repeated export")
                exports.add(name)
            if sym.name.startswith("__crc_"):
                name = sym.name[6:]
                require(name not in values and sym["st_shndx"] == "SHN_ABS", "bad export version")
                values[name] = sym["st_value"]
        require(exports == values.keys(), "incomplete export versions")
        return values


def compile_unit(root, out, work, manifest, unit, index, data, table):
    rel = native.relative(unit["source"])
    src = root/"tree"/rel
    obj = Path(rel).with_suffix(".o")
    original = out/obj
    cmd = original.with_name("."+obj.name+".cmd")
    plain = unit.get("plain_lines", False)
    require(src.resolve() == src and rel == unit["source"] and
            plain is (rel not in manifest["diagnostic_paths"]), "wrong source path mapping")
    checked_file(src, unit["source_sha256"])
    checked_file(original, unit["object_sha256"])
    flags = corpus_diagnostics.arguments(cmd.read_bytes(), unit["command_sha256"], src, obj)
    filename = None if plain else manifest["diagnostic_paths"][rel]["filename"]
    raw = src.read_bytes()
    mapped = generate(raw, rel, filename, unit["regions"], plain=plain)
    generated = "source/"+rel
    build.put(work/generated, mapped)
    overlay = work/"overlay.json"
    overlay.write_text(json.dumps({"version": 0, "use-external-names": False, "roots": [
        {"type": "file", "name": str(src), "external-contents": str(work/generated)}]}))
    cc = manifest["compiler"]
    versions = export_versions(original)
    require(unit["versioned"] is bool(versions), "incorrect export setting")
    result = dict(unit, filename=filename, generated=generated, generated_sha256=build.digest(work/generated))
    paths = [generated]
    script_hash = None
    for variant in ("control", "candidate", "control-split", "candidate-split"):
        args = list(flags)
        if variant.startswith("candidate"):
            args.extend(["-ivfsoverlay", overlay])
        if variant.endswith("-split"):
            args.append("-ffunction-sections")
        path = work/f"{index}-{variant}.o"
        result[variant] = path.name
        files = [path]
        if versions:
            files.append(path.with_suffix(".ver"))
        paths.extend(p.name for p in files)
        for repeat in range(2):
            if versions:
                (work/"raw.o").unlink(missing_ok=True)
                actual = paired_recovery.compile_versioned(root, out, work, args, cc, src, path)
                require(actual == versions, "changed export versions")
                digest = build.digest(path.with_suffix(".ver"))
                require(script_hash is None or digest == script_hash, "changed version script")
                script_hash = digest
                if variant == "candidate" and not repeat:
                    result["exports"] = paired_recovery.exports(data, table, versions, actual)
                    require(not result["exports"]["differences"], "export versions differ from stock")
            else:
                proc = subprocess.run([root/"bin/kr-trial-cc", *args, "-c", "-o", path, src],
                                      cwd=out, capture_output=True, env=dict(KR_TRIAL_CC=cc,
                                      PATH="/usr/bin:/bin", LC_ALL="C", TMPDIR=str(work)))
                require(proc.returncode == 0, f"failed to compile {rel}: {proc.stderr[-600:]!r}")
            if variant == "control":
                checked_file(path, unit["object_sha256"])
            current = [build.digest(p) for p in files]
            if repeat:
                require(current == previous, f"{rel} {variant} did not reproduce")
            else:
                previous = current
                for p in files:
                    p.unlink()
        require(export_versions(path) == versions, f"changed exports in {variant}")
    checked_file(work/generated, result["generated_sha256"])
    result.setdefault("exports", {})
    return result, paths


def run(dev, cfg, *, check=False):
    """Use only the archived, isolated SDK launcher and pinned Kbuild commands."""
    trial = identifier(cfg["run"])
    root = linked.location(dev, trial)
    checked_file(root/"linked.json", cfg["linked_sha256"])
    _, manifest, out, _ = linked.artifacts(dev, trial)
    sdk = manifest.get("external_compiler")
    require(sdk and Path(manifest["compiler"]) == Path(sdk["root"]).resolve()/"isolated-clang"
            and manifest["compiler_sha256"] == sdk["launcher_sha256"], "expected isolated SDK")
    data = stock.kernel_bytes(dev.stock_kernel)
    _, table = builtins.symbol_table(data)
    units, paths = {}, []
    require(cfg["units"] and len({u["source"] for u in cfg["units"]}) == len(cfg["units"]),
            "missing or duplicate diagnostic source")
    with unit_recovery.scratch(dev.work/"tmp", trial, "regions") as work:
        for i, unit in enumerate(cfg["units"]):
            record, files = compile_unit(root, out, work, manifest, unit, i, data, table)
            units[unit["source"]] = record
            paths.extend(files)
        pins = {p: build.digest(work/p) for p in paths}
        key = sha256(json.dumps(pins, sort_keys=True).encode()).hexdigest()
        dest = dev.work/"diagnostic-regions"/trial/key
        require(dest.resolve() == dest, "unsafe diagnostic archive")
        for p, digest in pins.items():
            target = dest/p
            require(target.resolve() == target, "unsafe diagnostic archive entry")
            if not check and not target.exists():
                build.put(target, (work/p).read_bytes())
            checked_file(target, digest)
    return dict(run=trial, units=units, archive=str(dest), artifacts=pins, repeated_builds=2,
                linked_sha256=cfg["linked_sha256"], stock_sha256=manifest["stock_sha256"],
                wrapper_sha256=manifest["wrapper_sha256"], compiler_sha256=manifest["compiler_sha256"])

"""Replay a reviewed single-file C reconstruction with its own pinned Kbuild flags."""
from collections import defaultdict
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
import json
import shutil
import subprocess

from . import arm_differences, build, builtins, corpus_branches, corpus_diagnostics, corpus_sections
from . import driver, link_audit, linked, native, recover, stock
from .corpus_profile import Image, checked_file, require, save
from .elfmod import Module
from .workspace import identifier


@contextmanager
def scratch(parent, name, prefix="unit"):
    # DWARF contains the absolute source path. Only remove a directory we created.
    work = parent/(identifier(prefix)+"-"+identifier(name))
    work.mkdir()
    try:
        yield work
    finally:
        shutil.rmtree(work)


def archive_files(dev, name, work, paths, check):
    artifacts = {rel: build.digest(work/rel) for rel in paths}
    key = sha256(json.dumps(artifacts, sort_keys=True).encode()).hexdigest()
    archive = dev.work/"recovery"/name/key
    for rel, digest in artifacts.items():
        target = archive/rel
        if not check and not target.exists():
            build.put(target, (work/rel).read_bytes())
        checked_file(target, digest)
    return dict(archive=str(archive), artifacts=artifacts, repeated_builds=2,
                source_sha256=artifacts["candidate.c"], object_sha256=artifacts["candidate.o"])


def patched(src, rel, diff, work):
    header = f"--- a/{rel}\n+++ b/{rel}\n".encode()
    require(diff.startswith(header) and diff.count(b"\n+++ ") == 1 and b"\n--- " not in diff,
            "expected a single patch for the configured donor")
    candidate = work/"candidate.c"
    shutil.copyfile(src, candidate)
    proc = subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", "candidate.c"],
                          input=diff, cwd=work, capture_output=True, env=dict(PATH="/usr/bin:/bin", LC_ALL="C"))
    require(proc.returncode == 0 and b"offset" not in proc.stdout and candidate.read_bytes() != src.read_bytes(),
            f"patch did not apply exactly: {proc.stdout[-200:]!r}")
    return candidate


def agreements(rows):
    return {n for n, r in rows.items() if r["status"] == "agree"}


def split_agreements(image, normal, sections, *, switches=()):
    """Check each change against the original branch, stock entry and split relocation."""
    mono = Module(normal, named_arm_calls=True)
    split = Module(sections, named_arm_calls=True)
    if ".text#1" in mono.sections:
        return {}
    entries = corpus_sections.entry_map(mono)
    original, parts = mono.bodies(), split.bodies()
    mapping = arm_differences.arm_ranges(normal)
    result = {}
    for name, (pos, size) in entries.items():
        before = original.get((".text", name))
        if (not before or image.bases.get(name) != ("t", size) or len(before[0]) != size
                or sum(n == name for _, n in mono.functions) != 1):
            continue
        span = image.spans[name]
        addresses = image.addresses
        extra = {}
        after = None
        if name in switches:
            from collections import ChainMap
            from .inline_variants import bind_constants
            after = corpus_branches.split_body(name, split, parts, before)
            if not after:
                continue
            a = bind_constants(image, normal, mono, name, before, switch=True)
            b = bind_constants(image, sections, split, name, after, switch=True)
            if not a or not b or a[1:] != b[1:]:
                continue
            before, after = a[0], b[0]
            addresses = ChainMap(a[1], addresses)
            extra["literals"] = a[2]
        verdict = driver.compare_body(image.data, image.origin, span, before, addresses)
        if verdict["status"] != "code-diff":
            continue
        if after is None:
            after = corpus_branches.split_body(name, split, parts, before)
        proof = corpus_sections.branches(name, before, after, entries, image.spans, image.data, verdict)
        if not proof or len(proof) != len({p["offset"] for p in proof}):
            continue
        marks = arm_differences.arm_ranges(sections, ".text."+name)
        for p in proof:
            target, at = p["target"], p["offset"]
            if (target == name or image.bases.get(target, ("",))[0] != "t"
                    or not corpus_branches.mapped(mapping, pos+at)
                    or not corpus_branches.mapped(mapping, p["object_target"])
                    or not corpus_branches.mapped(marks, at)
                    or not corpus_branches.mapped(arm_differences.arm_ranges(sections, ".text."+target), 0)
                    or not original.get((".text", target))
                    or not corpus_branches.split_body(target, split, parts, original[".text", target])):
                break
            opcode = before[0][at+3]
            p.update(condition=opcode >> 4, link=bool(opcode & 1))
        else:
            if image.compare(name, after, addresses) == "agree":
                result[name] = dict(status="agree", size=size, calls=proof, stock=span, **extra)
    return result


def section_report(image, work, direct):
    baseline = split_agreements(image, work/"control.o", work/"control-split.o")
    current = split_agreements(image, work/"candidate.o", work/"candidate-split.o")
    lost = baseline.keys()-current.keys()-direct
    require(not lost, f"lost split agreements: {sorted(lost)}")
    return dict(control=baseline, agreements=current, added=sorted(current.keys()-baseline.keys()),
                repeated_builds=2, flag="-ffunction-sections")


def run(dev, name, check=False, *, preview=False):
    name = identifier(name)
    cfg = dev.raw["unit_trial"][name]
    run_name = identifier(cfg["run"])
    _, manifest, out, linked_data = linked.artifacts(dev, run_name)
    root = linked.location(dev, run_name)
    rel = native.relative(cfg["source"])
    src = root/"tree"/rel
    obj = src.relative_to(root/"tree").with_suffix(".o")
    original = out/obj
    diff = dev.root/"trials"/(name+".patch")
    checked_file(src, cfg["source_sha256"])
    checked_file(original, cfg["object_sha256"])
    checked_file(diff, cfg["patch_sha256"])
    command = original.with_name("."+obj.name+".cmd")
    args = corpus_diagnostics.arguments(command.read_bytes(), cfg["command_sha256"], src, obj)
    compiler, extra = manifest["compiler"], []
    if "stage" in cfg:
        require(cfg["stage"] == "field_init", "unsupported unit compiler stage")
        from . import calibration
        compiler, _ = calibration.profile_compiler(dev.raw["recovery"]["calibration"], cfg["stage"])
        extra = list(linked.FIELD_FLAGS)
        require(not set(extra[1::2]).intersection(args), "field options already active")
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, table = builtins.symbol_table(data)
    addresses = defaultdict(set)
    for pos, _, label in table:
        addresses[label].add(origin+pos)
    spans = builtins.text_spans(data, None, table)
    folder = dev.reports/("unit-probes" if preview else "recovery")
    with scratch(dev.work/"tmp", name) as work:
        source = patched(src, rel, diff.read_bytes(), work)
        def compile_one(unit, dest, flags=()):
            switches = extra if unit == source else []
            proc = subprocess.run([root/"bin/kr-trial-cc", *args, *switches, *flags, "-c", "-o", dest, unit],
                                  cwd=out, capture_output=True, env=dict(KR_TRIAL_CC=compiler,
                                  PATH="/usr/bin:/bin", LC_ALL="C", TMPDIR=str(work)))
            require(proc.returncode == 0, f"unit compilation failed: {proc.stderr[-500:]!r}")
        control, candidate = work/"control.o", work/"candidate.o"
        compile_one(src, control)
        checked_file(control, cfg["object_sha256"])
        compile_one(source, candidate)
        first = build.digest(candidate)
        candidate.unlink()
        compile_one(source, candidate)
        checked_file(candidate, first)
        results = link_audit.imported_functions(data, origin, addresses, table,
                                                dict(control=control, candidate=candidate), check_bss=True)
        if "terminal_bss" in cfg:
            from . import unit_bss
            unit_bss.retry(out, obj, candidate, cfg["terminal_bss"], data, origin, table,
                           linked_data, results["candidate"])
        if cfg.get("adjacent_strings"):
            from . import unit_rodata
            for key, path in (("control", control), ("candidate", candidate)):
                unit_rodata.retry(path, results[key], data, origin, table, addresses, spans)
        before, after = results["control"], results["candidate"]
        for group in ("functions", "tables"):
            lost = agreements(before[group])-agreements(after[group])
            require(not lost, f"lost stock agreements in {group}: {sorted(lost)}")
        prior = agreements(before["functions"])
        gained = agreements(after["functions"])-prior
        require(gained and set(cfg.get("required_tables", [])) <= agreements(after["tables"]),
                "missing new agreements or required registrations")
        artifacts = ["candidate.c", "control.o", "candidate.o"]
        if "terminal_bss" in cfg:
            artifacts.append("rebuilt-group.o")
        if cfg.get("function_sections"):
            require("-ffunction-sections" not in args, "expected an unsplit donor")
            for base, path in (("control", src), ("candidate", source)):
                dest = work/(base+"-split.o")
                for i in range(2):
                    compile_one(path, dest, ["-ffunction-sections"])
                    if i:
                        checked_file(dest, digest)
                    else:
                        digest = build.digest(dest)
                        dest.unlink()
                artifacts.append(dest.name)
            after["sections"] = section_report(Image(data, (origin, table)), work, agreements(after["functions"]))
        trial = archive_files(dev, name, work, artifacts, check)
        trial.update(after, bindings=dict(family="unit-patch", gained=sorted(gained)))
        content = source.read_text()
    functions = {n: dict(stock=spans[n], status=r["status"], rule="unit-patch")
                 for n, r in after["functions"].items() if n in spans and "offset" in spans[n]}
    result = dict(stock_sha256=manifest["stock_sha256"], selection=cfg, comparison=dict(run=run_name),
                  functions=functions, kernel_trial=trial, preserved_direct=sorted(prior),
                  compiler_sha256=build.digest(Path(compiler)), source=cfg["source"])
    if extra:
        result["extra_flags"] = extra
    if not check:
        dest = folder/(name+".json")
        recover.prevent_regression(dest, result)
        if dest.is_file():
            old = json.loads(dest.read_bytes())
            if old["stock_sha256"] == result["stock_sha256"] and old["source"] == rel:
                previous = old["kernel_trial"]
                for key in ("tables", "functions"):
                    lost = agreements(previous[key])-agreements(trial[key])
                    if key == "functions":
                        lost |= previous.get("sections", {}).get("agreements", {}).keys()-agreements(trial[key])
                        lost -= trial.get("sections", {}).get("agreements", {}).keys()
                    require(not lost, f"lost previously verified {key}: {sorted(lost)}")
    save(folder, {name+".kernel.c": content, name+".json": json.dumps(result, sort_keys=True, indent=2)+"\n"}, check)
    return result

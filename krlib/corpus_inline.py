"""Probe C definitions which disappear from the linked donor's symbol table."""
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import re
import tempfile

from . import build, donor_functions, driver, inline_variants, source_trial
from .config import ConfigError
from .elfmod import Module


def declaration(data, name):
    """Find the actual declarator, excluding comments, prototypes and conditional bodies."""
    if not re.fullmatch(r"[a-zA-Z_]\w*", name, re.ASCII):
        return
    try:
        _, start, _ = donor_functions.definition(data, name)
    except ConfigError:
        return
    clean = donor_functions.mask(data[:start])
    matches = list(re.finditer(rb"\b"+name.encode()+rb"\s*\([\w\s,*]*\)\s*$", clean))
    if len(matches) != 1:
        return
    return matches[0].start()


def discover(tree, units, names):
    hits = defaultdict(list)
    for unit in units:
        path = tree/unit["source"]
        data = path.read_bytes()
        if sha256(data).hexdigest() != unit["source_sha256"]:
            raise ConfigError(f"source changed after Kbuild inventory: {path}")
        for name in sorted(names):
            if name.encode() not in data:
                continue
            offset = declaration(data, name)
            if offset is not None:
                hits[name].append((unit, offset))
    return hits


def includes(tree, out, unit):
    """Reuse only literal project include paths, never execute a Kbuild command."""
    obj = out/unit["object"]
    command = obj.with_name("."+obj.name+".cmd")
    if build.digest(command) != unit["command_sha256"]:
        raise ConfigError(f"changed Kbuild command {command}")
    flags = ["-iquote", str((tree/unit["source"]).parent)]
    for value in re.findall(r"(?:^|\s)-I(/[\w./+-]+)(?=\s|$)", command.read_text().splitlines()[0]):
        path = Path(value).resolve()
        if path.is_relative_to(tree.resolve()) and path.is_dir():
            flags.append("-I"+str(path))
    return flags


def probe(dev, toolchain, image, tree, out, job, check=False, *, adapt=True):
    name, (unit, offset) = job
    src = unit["source"]
    data = (tree/src).read_bytes()
    if sha256(data).hexdigest() != unit["source_sha256"]:
        raise ConfigError(f"changed inline candidate {src}")
    annotation = b"__attribute__((__noinline__, __used__)) "
    patched = data[:offset]+annotation+data[offset:]
    opts = includes(tree, out, unit)
    tc = dict(toolchain, flags=toolchain["flags"]+opts)
    result = dict(symbol=name, source=src, source_sha256=unit["source_sha256"], offset=offset,
                  annotation=annotation.decode(), includes=opts, stock=image.spans[name])
    with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as tmp:
        base = Path(tmp)
        trace = dict(tc, flags=tc["flags"]+["-Rpass=inline"])
        try:
            raw, deps, remarks = source_trial.compile_sources(base/"base", {src: data}, trace)
            first, headers, warnings = source_trial.compile_sources(base/"a", {src: patched}, tc)
        except ConfigError as exc:
            errors = [line for line in str(exc).replace(tmp, ".").splitlines() if "error:" in line]
            if not errors:
                raise
            return dict(result, status="compile-error", diagnostics=errors)
        repeat, other, logs = source_trial.compile_sources(base/"b", {src: patched}, tc)
        if (headers != deps or headers != other or warnings != logs or
                build.digest(first[src]) != build.digest(repeat[src])):
            raise ConfigError(f"inline probe did not reproduce for {name}")
        sites = [s for s in source_trial.inline_sites(remarks, {}) if s["callee"] == name]
        result.update(inline_sites=sites, base_object=build.digest(raw[src]),
                      original_emitted=any(n == name for sec, n in Module(raw[src]).functions),
                      repeated_builds=2, object_sha256=build.digest(first[src]),
                      trial_sha256=sha256(patched).hexdigest(),
                      header_digest=sha256(json.dumps(headers, sort_keys=True).encode()).hexdigest(),
                      warnings=warnings)
        bodies = [b for (sec, n), b in Module(first[src], named_arm_calls=True).bodies().items() if n == name]
        if len(bodies) != 1 or not bodies[0]:
            return dict(result, status="no-unique-body")
        comparison = driver.compare_body(image.data, image.origin, image.spans[name], bodies[0], image.addresses)
        result.update(status=comparison["status"], comparison=comparison, size=len(bodies[0][0]))
        if not adapt:
            return result
        return inline_variants.retry(dev.raw["corpus"]["inline"], image, data, result, tc,
                                     headers, base, dev.work, check)


def run(dev, image, tree, out, units, check=False):
    cfg = dev.raw.get("corpus", {}).get("inline")
    if not cfg:
        return {}
    tc = source_trial.toolchain(dev, cfg)
    names = {r["symbol"] for r in image.rows.values() if r["status"] == "open" and r["donor"] == "absent"
             and r["section"] == "kallsyms" and not r["source"]}
    hits = discover(tree, units, names)
    jobs = [(name, options[0]) for name, options in sorted(hits.items()) if len(options) == 1]
    (dev.work/"tmp").mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(max_workers=4) as pool:
        rows = list(pool.map(lambda job: probe(dev, tc, image, tree, out, job, check), jobs))
    return dict(toolchain=tc, searched=sorted(names), results={r["symbol"]: r for r in rows},
                ambiguous={name: sorted(u["source"] for u, _ in options)
                           for name, options in hits.items() if len(options) > 1})

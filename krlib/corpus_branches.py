"""Rebuild Kbuild callers whose only differences are local branch distances."""
from bisect import bisect_right
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import csv
from hashlib import sha256
import io
from pathlib import Path
import struct
import subprocess
import tempfile

from . import arm_differences, build, corpus_diagnostics, corpus_sections, driver, linked, native
from .corpus_profile import Image, checked_file, require
from .elfmod import Module
from .workspace import identifier


def inventory_changes(old, new):
    """Review count-only changes without ever accepting a different compiler command."""
    def read(text):
        reader = csv.DictReader(io.StringIO(text), delimiter="\t")
        require(reader.fieldnames and len(set(reader.fieldnames)) == len(reader.fieldnames)
                and {"source", "object", "command_sha256", "object_sha256", "source_sha256",
                     "functions", "verified", "remaining", "review"} <= set(reader.fieldnames),
                "invalid Kbuild inventory")
        return reader.fieldnames, list(reader)
    columns, before = read(old)
    fields, after = read(new)
    require(fields == columns and before and len(before) == len(after), "changed Kbuild unit list")
    changed = []
    for a, b in zip(before, after):
        require(None not in a and None not in b and
                {k for k in a if a[k] != b[k]} <= {"verified", "remaining", "review"},
                f"changed Kbuild inputs for {a['source']}")
        require(all(int(row["verified"])+int(row["remaining"]) == int(row["functions"])
                    and int(row["remaining"]) >= 0 for row in (a, b))
                and int(b["verified"]) >= int(a["verified"]) >= 0, f"regressed unit {a['source']}")
        if a != b:
            changed.append(b["source"])
    return changed


def review(dev, primary, trial):
    from . import corpus_profile, stock
    primary, trial = identifier(primary), identifier(trial)
    pin = dev.raw["corpus"]["branch_trials"][primary][trial]
    report = dev.reports/"corpus"/primary/("objects"+("" if primary == trial else "-"+trial)+".tsv")
    checked_file(report, pin)
    _, manifest, out, data = linked.artifacts(dev, trial)
    units = corpus_profile.direct(Image(stock.kernel_bytes(dev.stock_kernel)), Image(data),
                                  linked.location(dev, trial)/"tree", out, manifest)[0]
    current = corpus_profile.tsv(units)
    changed = inventory_changes(report.read_text(), current)
    return changed, sha256(current.encode()).hexdigest()


def mapped(mapping, offset):
    starts, regions = mapping
    i = bisect_right(starts, offset)-1
    return i >= 0 and offset % 4 == 0 and regions[starts[i]] == {"$a"}


def local_calls(name, body, result, entries, mapping, stock, control):
    """Check original caller, object entry, and destinations in both complete images."""
    offsets = result.get("word_offsets")
    if (not offsets or result["status"] != "code-diff" or result["different_words"] != len(offsets)
            or name not in entries or offsets != sorted(set(offsets))):
        return
    code, refs = body
    base, size = entries[name]
    if size != len(code) or offsets[0] < 0 or offsets[-1]+4 > size:
        return
    labels = {pos: label for label, (pos, _) in entries.items()}
    calls = []
    for off in offsets:
        if not mapped(mapping, base+off) or any(abs(p-off) < 4 for p, _ in refs):
            return
        op, = struct.unpack_from("<I", code, off)
        # B/BL accept conditions 0..14. Condition 15 includes BLX (state change).
        # The whole high byte, including the predicate and link bit, must survive.
        if op >> 28 == 15 or (op >> 25) & 7 != 5:
            return
        pos = arm_differences.destination(op, base+off)
        target = labels.get(pos)
        if not target or target == name or not mapped(mapping, pos):
            return
        for image in (stock, control):
            if (image.bases.get(target, ("",))[0] != "t" or image.bases.get(name) != ("t", size)
                    or target not in image.spans or name not in image.spans):
                return
            at = image.spans[name]["offset"]+off
            actual, = struct.unpack_from("<I", image.data, at)
            if (actual >> 24 != op >> 24 or image.spans[target].get("offset")
                    != arm_differences.destination(actual, at)):
                return
        calls.append((off, target))
    return calls


def split_body(name, module, bodies, original):
    """Accept an ABS32 jump slot only at the original aligned internal offset."""
    section = ".text."+name
    key = (section, name)
    body = bodies.get(key)
    if (not body or module.functions.get(key) != [(0, len(body[0]))]
            or len(module.sections[section][0]) != len(body[0]) or section+"#1" in module.sections
            or sum(s == section or n == name for s, n in module.functions) != 1):
        return
    code, refs = body
    result = refs.copy()
    for (pos, kind), targets in refs.items():
        if kind != 2:
            continue
        if len(targets) != 1 or targets[0][:2] != (section, 0):
            return
        dest = targets[0][2]
        expected = (("in-function", dest),)
        if (not isinstance(dest, int) or not 0 <= dest < len(code) or dest % 4
                or original[1].get((pos, 2)) != expected):
            return
        result[pos, 2] = expected
    return code, result


def attempt(dev, root, manifest, images, unit, rows):
    stock, control = images
    out = root/"out/kernel"
    source = root/"tree"/native.relative(unit["source"])
    obj = Path(native.relative(unit["object"]))
    path = out/obj
    checked_file(source, unit["source_sha256"])
    checked_file(path, unit["object_sha256"])
    mono = Module(path, named_arm_calls=True)
    entries, bodies = corpus_sections.entry_map(mono), mono.bodies()
    mapping, planned = None, {}
    for row in rows:
        name = row["symbol"]
        body = bodies.get((".text", name))
        if not body or control.compare(name, body) != "agree":
            continue
        span = stock.spans[name]
        verdict = driver.compare_body(stock.data, stock.origin, span, body, stock.addresses)
        if verdict["status"] != "code-diff":
            continue
        if mapping is None:
            mapping = arm_differences.arm_ranges(path)
        calls = local_calls(name, body, verdict, entries, mapping, stock, control)
        if calls:
            planned[name] = (body, verdict, calls)
    if not planned:
        return
    command = path.with_name("."+path.name+".cmd")
    args = corpus_diagnostics.arguments(command.read_bytes(), unit["command_sha256"], source, obj)
    require("-ffunction-sections" not in args, "expected a contiguous Kbuild control")
    with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as work:
        env = dict(KR_TRIAL_CC=manifest["compiler"], TMPDIR=work, PATH="/usr/bin:/bin", LC_ALL="C")
        dest = Path(work)/obj.name
        for i in range(2):
            proc = subprocess.run([root/"bin/kr-trial-cc", *args, "-ffunction-sections",
                                   "-c", "-o", dest, source], env=env, cwd=out, capture_output=True)
            require(proc.returncode == 0, f"split build failed for {source}: {proc.stderr[-500:]!r}")
            digest = build.digest(dest)
            if i:
                require(first == digest, f"split build changed for {source}")
            else:
                first = digest
                dest.unlink()
        split = Module(dest, named_arm_calls=True)
        parts = split.bodies()
        passed = {}
        for name, (body, verdict, calls) in planned.items():
            after = split_body(name, split, parts, body)
            proof = corpus_sections.branches(name, body, after, entries, stock.spans, stock.data, verdict)
            if not proof or [(p["offset"], p["target"]) for p in proof] != calls:
                continue
            if any(image.compare(name, after) != "agree" for image in images):
                continue
            for item in proof:
                item["linked_target"] = control.spans[item["target"]]["offset"]
                opcode = body[0][item["offset"]+3]
                item.update(condition=opcode >> 4, link=bool(opcode & 1))
            passed[name] = dict(source=unit["source"], calls=proof, stock=stock.spans[name],
                                linked=control.spans[name], status="agree")
    return unit["source"], dict(split_sha256=first, object_sha256=unit["object_sha256"],
                                command_sha256=unit["command_sha256"], open=sorted(planned.keys()-passed.keys())), passed


def probe(dev, trial, pin, image, inventory, candidates):
    require(sha256(inventory.encode()).hexdigest() == pin, f"changed command inventory for {trial}")
    _, manifest, _, data = linked.artifacts(dev, trial)
    root = linked.location(dev, trial)
    images = image, Image(data)
    groups = defaultdict(list)
    for row in candidates:
        if row["object_status"] != "code-diff/agree" or row["scope"] != "builtin":
            continue
        current = image.rows.get(int(row["offset"]))
        if (current and current["status"] == "open" and current["symbol"] == row["symbol"]
                and current["size"] == int(row["size"])):
            groups[row["source"]].append(row)
    units = list(csv.DictReader(io.StringIO(inventory), delimiter="\t"))
    counts = Counter(u["source"] for u in units)
    selected = [u for u in units if counts[u["source"]] == 1 and u["source"] in groups]
    def worker(unit):
        return attempt(dev, root, manifest, images, unit, groups[unit["source"]])
    proofs, builds = {}, {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        for result in pool.map(worker, selected):
            if result:
                src, record, passed = result
                require(not proofs.keys() & passed.keys(), "duplicate branch proof")
                builds[src] = record
                proofs.update(passed)
    return dict(run=trial, inventory_sha256=pin, flag="-ffunction-sections", repeated_builds=2,
                units=builds, agreements=proofs)

"""Scout A32 callers needing both local address proofs and a split Kbuild replay."""
import argparse
from collections import ChainMap, Counter, defaultdict
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

from . import arm_differences as arm, build, corpus_branches as branches, corpus_data
from . import corpus_delta, corpus_diagnostics, corpus_extents, corpus_locals
from . import corpus_profile as cp, corpus_sections, driver, kernel_trial, linked, native, stock
from .config import Device
from .elfmod import Module
from .workspace import identifier


def local_ref(refs):
    return (len(refs) == 1 and len(refs[0]) == 3 and
            (refs[0][0].startswith(".") or refs[0][0] in corpus_data.REGIONS))


def bind(obj, bodies, images, regions, layout):
    """Resolve each object independently, with a separate private address map per image."""
    entries = kernel_trial.layout(obj)
    targets = {refs[0] for _, relocs in bodies.values() for (_, kind), refs in relocs.items()
               if kind in (43, 44) and local_ref(refs)}
    bases, private, details = corpus_locals.resolve(
        obj, entries, targets, *images, [image.bases for image in images], regions, layout)
    addresses = [ChainMap(private[key], image.addresses)
                 for key, image in zip(("stock", "linked"), images)]
    answer = {}
    for name, original in bodies.items():
        resolved, used = corpus_locals.rewrite(original, bases)
        evidence = []
        for (pos, kind), refs in sorted(original[1].items()):
            if kind not in (43, 44) or not local_ref(refs):
                continue
            target = refs[0]
            if target not in used or target not in entries:
                break
            sites = [m.get(bases[target][0], ()) for m in addresses]
            if any(len(values) != 1 for values in sites):
                break
            evidence.append(dict(site=pos, section=target[0], index=target[1], offset=target[2],
                                 kind=kind, name=entries[target][0], size=entries[target][1],
                                 stock=next(iter(sites[0])), linked=next(iter(sites[1])),
                                 evidence=details.get(target, {})))
        else:
            if evidence:
                answer[name] = resolved, evidence
    return answer, addresses


def mappings(path):
    """As in arm_ranges, but read mapping symbols for every split section in one pass."""
    maps = defaultdict(lambda: defaultdict(set))
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        names = [section.name for section in elf.iter_sections()]
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            section = sym["st_shndx"]
            tag = sym.name.split(".")[0]
            if isinstance(section, int) and tag in ("$a", "$t", "$d"):
                maps[names[section]][sym["st_value"]].add(tag)
    return {section: (sorted(tags), tags) for section, tags in maps.items()}


def extent(image, name, size):
    """An unaliased, aligned entry of exactly the expected size, inside the image."""
    span = image.spans.get(name, {})
    at = span.get("offset", -1)
    return (size >= 4 and size % 4 == 0 and at >= 0 and at % 4 == 0 and at+size <= len(image.data)
            and span.get("size") == size and image.bases.get(name) == ("t", size)
            and image.addresses.get(name) == {image.origin+at})


def possible(images, name, size):
    """Cheap rejection only. An unexplained difference cannot survive both full comparisons."""
    if not all(extent(image, name, size) for image in images):
        return False
    left, right = images
    a, b = (image.spans[name]["offset"] for image in images)
    branch = False
    for off in range(0, size, 4):
        x, = struct.unpack_from("<I", left.data, a+off)
        y, = struct.unpack_from("<I", right.data, b+off)
        if x == y:
            continue
        if x >> 24 == y >> 24 and (x >> 25) & 7 == 5 and x >> 28 != 15:
            target = left.rows.get(arm.destination(x, a+off), {}).get("symbol")
            if (target and target != name and target in left.bases
                    and left.bases[target] == right.bases.get(target)
                    and right.spans.get(target, {}).get("offset") == arm.destination(y, b+off)):
                branch = True
        elif (x ^ y) & 0xfff0f000 == 0 and x & 0x0ff00000 in (0x03000000, 0x03400000):
            continue  # MOVW/MOVT immediate
        elif 0 <= x-left.origin-a < size and x-left.origin-a == y-right.origin-b:
            continue  # ABS32 internal slot
        else:
            return False
    return branch


def split_callbacks(name, body, fresh, entries, images, split, mapping, maps):
    """Identify section-relative callback entries in both layouts without changing any code."""
    left, right = {}, {}
    locations = {pos: (label, size) for label, (pos, size) in entries.items()}
    if len(locations) != len(entries):
        raise cp.ConfigError("ambiguous local functions")
    sites = []
    for key, refs in sorted(body[1].items()):
        pos, kind = key
        if kind not in (43, 44) or not local_ref(refs) or refs[0][:2] != (".text", 0):
            continue
        ref = refs[0]
        target, size = locations.get(ref[2], (None, 0))
        if not target or target == name:
            raise cp.ConfigError("missing callback entry")
        section, caller = ".text."+target, ".text."+name
        replacement = (section, 0, 0)
        cp.require(fresh[1].get(key) == (replacement,) and caller in maps and section in maps
                   and branches.mapped(mapping, entries[name][0]+pos) and branches.mapped(maps[caller], pos)
                   and branches.mapped(mapping, ref[2]) and branches.mapped(maps[section], 0)
                   and section+"#1" not in split.sections and split.functions.get((section, target)) == [(0, size)]
                   and len(split.sections[section][0]) == size
                   and sum(s == section or n == target for s, n in split.functions) == 1
                   and all(extent(im, target, size) for im in images), "changed split callback identity")
        left[ref] = right[replacement] = target, size
        sites.append(dict(offset=pos, kind=kind, regular=ref, split=replacement, target=target, size=size))
    for target, size in left.values():
        kinds = [site["kind"] for site in sites if site["target"] == target]
        cp.require(kinds.count(43) == kinds.count(44), "incomplete callback references")
    return corpus_locals.rewrite(body, left)[0], corpus_locals.rewrite(fresh, right)[0], sites


def complete(name, body, fresh, changed, entries, images, split, mapping, maps):
    """Prove every newly exposed branch, including those with unchanged distance."""
    code, refs = body
    after, relocs = fresh
    sec = ".text."+name
    if (not changed or len(code) != len(after) or len({p for p, _ in relocs}) != len(relocs)
            or not all(relocs.get(site) == targets for site, targets in refs.items())
            or sec not in maps or not branches.mapped(maps[sec], 0)):
        return
    calls, differences = [], []
    start = entries[name][0]
    for p, kind in sorted(relocs.keys()-refs.keys()):
        targets = relocs[p, kind]
        if (p < 0 or p+4 > len(code) or p % 4 or len(targets) != 1 or len(targets[0]) != 3
                or targets[0][0] != "function" or targets[0][2] != -8 or kind not in (28, 29)
                or not branches.mapped(mapping, start+p) or not branches.mapped(maps[sec], p)):
            return
        target = targets[0][1]
        section = ".text."+target
        if target == name or target not in entries or section not in maps:
            return
        pos, size = entries[target]
        if (not branches.mapped(maps[section], 0) or not branches.mapped(mapping, pos)
                or section+"#1" in split.sections or split.functions.get((section, target)) != [(0, size)]
                or len(split.sections.get(section, (b"",))[0]) != size
                or not all(extent(image, target, size) for image in images)):
            return
        word, = struct.unpack_from("<I", code, p)
        high = word >> 24
        # Only unconditional BL uses R_ARM_CALL. Conditional BL can use JUMP24.
        if (high >> 4 == 15 or high & 14 != 10 or after[p+3] != high
                or kind != (28 if high == 0xeb else 29) or arm.destination(word, start+p) != pos):
            return
        positions = []
        for image in images:
            caller = image.spans[name]["offset"]
            actual, = struct.unpack_from("<I", image.data, caller+p)
            dest = image.spans[target]["offset"]
            if actual >> 24 != high or arm.destination(actual, caller+p) != dest:
                return
            positions.append(dest)
        if positions[0]-images[0].spans[name]["offset"] != pos-start:
            differences.append((p, target))
        calls.append(dict(offset=p, target=target, object_target=pos, target_size=size,
                          stock_target=positions[0], linked_target=positions[1],
                          condition=high >> 4, link=bool(high & 1), relocation=kind))
    if differences == changed:
        return calls


def plan(path, names, images, regions, layout):
    """Require an exact linked control and only genuine A32 branch differences in stock."""
    mono = Module(path, named_arm_calls=True)
    entries, raw = corpus_sections.entry_map(mono), mono.bodies()
    bodies = {n: raw[".text", n] for n in names if n in entries and raw.get((".text", n))}
    if not any(kind in (43, 44) and local_ref(refs)
               for _, relocs in bodies.values() for (_, kind), refs in relocs.items()):
        return
    resolved, addresses = bind(path, bodies, images, regions, layout)
    left, right = images
    mapping, planned = None, {}
    for name, (body, evidence) in resolved.items():
        if right.compare(name, body, addresses[1]) != "agree":
            continue
        verdict = driver.compare_body(left.data, left.origin, left.spans[name], body, addresses[0])
        if verdict["status"] != "code-diff":
            continue
        if mapping is None:
            mapping = arm.arm_ranges(path)
        calls = branches.local_calls(name, body, verdict, entries, mapping, left, right)
        if calls and all(extent(im, t, entries[t][1]) for _, t in calls for im in images):
            planned[name] = body, evidence, verdict, calls
    if planned:
        return entries, mapping, planned


def verify(dest, prepared, images, regions, layout):
    entries, mapping, planned = prepared
    split = Module(dest, named_arm_calls=True)
    maps, parts = mappings(dest), split.bodies()
    pieces = {name: piece for name, (body, *_) in planned.items()
              if (piece := branches.split_body(name, split, parts, body))}
    resolved, addresses = bind(dest, pieces, images, regions, layout)
    left, right = images
    passed = {}
    for name, (fresh, targets) in resolved.items():
        body, bindings, verdict, changed = planned[name]
        if bindings != targets:
            continue
        proof = corpus_sections.branches(name, body, fresh, entries, left.spans, left.data, verdict)
        if not proof or [(p["offset"], p["target"]) for p in proof] != changed:
            continue
        calls = complete(name, body, fresh, changed, entries, images, split, mapping, maps)
        if not calls or any(im.compare(name, fresh, addr) != "agree" for im, addr in zip(images, addresses)):
            continue
        passed[name] = dict(status="agree", calls=calls, changed=verdict["word_offsets"],
                            locals=bindings, stock=left.spans[name], linked=right.spans[name])
    return passed


def attempt(dev, root, manifest, images, unit, names, regions, layout):
    out = root/"out/kernel"
    source = root/"tree"/native.relative(unit["source"])
    obj = Path(native.relative(unit["object"]))
    path = out/obj
    cp.checked_file(source, unit["source_sha256"])
    cp.checked_file(path, unit["object_sha256"])
    prepared = plan(path, names, images, regions, layout)
    if not prepared:
        return
    command = path.with_name("."+path.name+".cmd")
    args = corpus_diagnostics.arguments(command.read_bytes(), unit["command_sha256"], source, obj)
    cp.require("-ffunction-sections" not in args, "expected contiguous control")
    with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as work:
        env = dict(KR_TRIAL_CC=manifest["compiler"], TMPDIR=work, PATH="/usr/bin:/bin", LC_ALL="C")
        dest = Path(work)/obj.name
        for i in range(2):
            proc = subprocess.run([root/"bin/kr-trial-cc", *args, "-ffunction-sections",
                                   "-c", "-o", dest, source], env=env, cwd=out, capture_output=True)
            cp.require(proc.returncode == 0, f"split build failed for {source}: {proc.stderr[-500:]!r}")
            digest = build.digest(dest)
            if i:
                cp.require(first == digest, f"split build changed for {source}")
            else:
                first = digest
                dest.unlink()
        passed = verify(dest, prepared, images, regions, layout)
    record = dict(split_sha256=first, object_sha256=unit["object_sha256"],
                  command_sha256=unit["command_sha256"], source_sha256=unit["source_sha256"],
                  open=sorted(prepared[2].keys()-passed.keys()))
    return record, passed


def probe(dev, trial, pin, image, inventory, candidates, *, linked_pin):
    """Consume the same Kbuild inventory and candidate rows as the branch-only pass."""
    trial = identifier(trial)
    cp.require(sha256(inventory.encode()).hexdigest() == pin, "changed Kbuild inventory")
    root = linked.location(dev, trial)
    cp.checked_file(root/"linked.json", linked_pin)
    _, manifest, out, blob = linked.artifacts(dev, trial)
    images = image, cp.Image(blob)
    regions = corpus_data.regions(*images, corpus_data.projections(out/"vmlinux", images[1]))
    layout = corpus_extents.symbols(out/"vmlinux")
    window = corpus_extents.bss_window(images, layout)
    if window:
        regions[".bss"] = window
    groups = defaultdict(set)
    for row in candidates:
        if row["scope"] != "builtin" or row["object_status"] != "code-diff/agree" or row["status"] != "open":
            continue
        current = image.rows.get(int(row["offset"]))
        name, size = row["symbol"], int(row["size"])
        if (current and current["status"] == "open" and current["symbol"] == name
                and current["size"] == size and possible(images, name, size)):
            groups[row["source"]].add(name)
    units = list(csv.DictReader(io.StringIO(inventory), delimiter="\t"))
    counts = Counter(u["source"] for u in units)
    proofs, builds = {}, {}
    for unit in units:
        source = unit["source"]
        if counts[source] != 1 or source not in groups:
            continue
        result = attempt(dev, root, manifest, images, unit, sorted(groups[source]), regions, layout)
        if result:
            builds[source], passed = result
            cp.require(not proofs.keys() & passed.keys(), "duplicate local branch caller")
            proofs.update({n: dict(v, source=source) for n, v in passed.items()})
    return dict(run=trial, inventory_sha256=pin, linked_sha256=linked_pin, flag="-ffunction-sections",
                repeated_builds=2, units=builds, agreements=proofs)


def run(dev, primary, checkpoint, trial, check=False):
    primary, checkpoint, trial = map(identifier, (primary, checkpoint, trial))
    folder, dest = corpus_delta.basis(dev, primary, checkpoint)
    raw, summary, rows = corpus_delta.read(folder)
    cp.require(summary["run"] == primary and summary["device"] == dev.name and
               trial in {primary, *(c["run"] for c in summary["linked_controls"])}, "wrong checkpoint")
    cp.checked_file(dev.stock_kernel, summary["stock_sha256"])
    suffix = "" if trial == primary else "-"+trial
    pin = dev.raw["corpus"]["branch_trials"][primary][trial]
    cp.require(summary["reports"][f"objects{suffix}.tsv"] == pin, "wrong inventory pin")

    def read(name):
        path = dev.reports/"corpus"/primary/name
        cp.checked_file(path, summary["reports"][name])
        return path.read_bytes().decode()

    inventory = read(f"objects{suffix}.tsv")
    candidates = rows.values() if trial == primary else csv.DictReader(
        io.StringIO(read(f"functions{suffix}.tsv")), delimiter="\t")
    pending = {tuple(r[k] for k in corpus_delta.IDENTITY) for r in rows.values()
               if r["scope"] == "builtin" and r["status"] == "open"}
    selected = [r for r in candidates if r["object_status"] == "code-diff/agree"
                and tuple(r[k] for k in corpus_delta.IDENTITY) in pending]
    key = "linked.json" if trial == primary else trial+"/linked.json"
    report = probe(dev, trial, pin, cp.Image(stock.kernel_bytes(dev.stock_kernel)), inventory, selected,
                   linked_pin=summary["inputs"][key])
    report.update(primary=primary, checkpoint=checkpoint, checkpoint_sha256=sha256(raw["summary.json"]).hexdigest(),
                  stock_sha256=summary["stock_sha256"], candidates=len(selected))
    cp.save(dest, {f"local-branches-{trial}.json": json.dumps(report, sort_keys=True, indent=2)+"\n"}, check)
    return dict(candidates=len(selected), units=len(report["units"]), agreements=len(report["agreements"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("device", "primary", "checkpoint", "trial"):
        parser.add_argument(arg)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    print(run(Device(args.device), args.primary, args.checkpoint, args.trial, args.check))

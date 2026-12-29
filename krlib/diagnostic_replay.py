"""Replay bounded source line corrections against stock and two independent linked controls."""
from collections import ChainMap, defaultdict
import csv
from hashlib import sha256
import json
from pathlib import Path

from . import (corpus_branches, corpus_data, corpus_delta, corpus_extents, corpus_locals,
               corpus_profile as cp, diagnostic_regions, diagnostic_sites, driver, kernel_trial,
               linked, native, stock, unit_recovery)
from .elfmod import Module
from .corpus_profile import checked_file, require


def prepare(dev, spec, trial, meta):
    """Take all source, command and object pins from this control's checkpoint inventory."""
    prefix = trial+"/"
    base = dev.reports/"corpus"/spec["primary"]
    pins = dict(manifest=meta["inputs"][prefix+"linked.json"], vmlinux=meta["inputs"][prefix+"vmlinux"])
    checked_file(linked.location(dev, trial)/"linked.json", pins["manifest"])

    def rows(kind):
        filename = f"{kind}-{trial}.tsv"
        pins[kind] = meta["reports"][filename]
        checked_file(base/filename, pins[kind])
        with (base/filename).open(encoding="utf-8") as stream:
            yield from csv.DictReader(stream, delimiter="\t")

    sources = {native.relative(unit["source"]) for unit in spec["units"]}
    objects = defaultdict(list)
    for row in rows("objects"):
        if row["source"] in sources:
            objects[row["source"]].append(row)
    units = []
    for unit in spec["units"]:
        src = unit["source"]
        require(len(objects[src]) == 1 and objects[src][0]["object"] == str(Path(src).with_suffix(".o")),
                f"ambiguous object for {src}")
        record = objects[src][0]
        units.append(dict(source=src, regions=unit["regions"], versioned=unit["versioned"],
                          **{k: record[k] for k in ("source_sha256", "command_sha256", "object_sha256")}))
        if "plain_lines" in unit:
            units[-1]["plain_lines"] = unit["plain_lines"]
    selected = defaultdict(dict)
    for row in rows("functions"):
        if row["source"] in sources and row["scope"] == "builtin" and not row["aliases"]:
            group = selected[row["source"]]
            require(row["symbol"] not in group, "ambiguous caller")
            group[row["symbol"]] = row
    return dict(run=trial, linked_sha256=pins["manifest"], units=units), selected, pins


def compare(obj, bodies, names, images, regions, layout):
    """Recompute local data bindings separately for every new ET_REL, including the candidate."""
    targets = {v[0] for name in names for (_, k), v in bodies[".text", name][1].items()
               if k in (43, 44) and len(v) == 1
               and (v[0][0].startswith(".") or v[0][0] in corpus_data.REGIONS)}
    bases, private, details = corpus_locals.resolve(
        obj, kernel_trial.layout(obj), targets, *images, [im.bases for im in images],
        regions, layout, function_literals=True)
    records = {}
    for name in names:
        body, used = corpus_locals.rewrite(bodies[".text", name], bases)
        labels = {bases[t][0] for t in used}
        checks = {}
        for image, side in zip(images, ("stock", "linked")):
            span = image.spans[name]
            image.validate(name, span)
            verdict = driver.compare_body(image.data, image.origin, span, body,
                                          ChainMap(private[side], image.addresses))
            if verdict["status"] in ("agree", "code-diff"):
                require(labels <= set(verdict["checked_targets"]), "unchecked private target")
            checks[side] = dict(span=span, **verdict)
        records[name] = dict(**checks, bindings=[
            dict(reference=t, label=bases[t][0], size=bases[t][1], proof=details.get(t)) for t in sorted(used)])
    return records


def validate_change(original, candidate, sites, before, after):
    """No changes in either layout outside the demonstrated, non-relocated immediate words."""
    offsets = [s["offset"] for s in sites]
    require(offsets and sorted(set(offsets)) == offsets and
            [before[k]["status"] for k in ("stock", "linked")] == ["code-diff", "agree"] and
            [after[k]["status"] for k in ("stock", "linked")] == ["agree", "code-diff"],
            "expected control to agree with linked image and candidate to agree with stock")
    for row in (before["stock"], after["linked"]):
        require(row["word_offsets"] == offsets and row["different_words"] == len(offsets),
                "unexpected diagnosis or extra differences")
    for side in ("stock", "linked"):
        for key in ("checked_targets", "span"):
            require(before[side][key] == after[side][key], "changed target or extent")
    require(before["bindings"] == after["bindings"], "changed local bindings")
    for old, new in ((original[0], candidate[0]), (original[1], candidate[1])):
        require(old and new and len(old[0]) == len(new[0]) and old[1] == new[1]
                and not {pos for pos, _ in old[1]}.intersection(offsets)
                and [i for i in range(0, len(old[0]), 4) if old[0][i:i+4] != new[0][i:i+4]] == offsets,
                "changed extent, relocation, or unrelated instruction")
    for i in offsets:
        for pair in (original, candidate):
            require(pair[0][0][i:i+4] == pair[1][0][i:i+4], "different split immediate")


def assess(rows, recipe):
    held = recipe["holdouts"]
    require(len(held) == len(set(held)) and set(held) ==
            {r["symbol"] for r in rows if r["holdout"] and r["status"] == "candidate"},
            "unconfirmed holdout")
    evidence = []
    for a, b, delta in recipe["regions"]:
        result = diagnostic_sites.assess(rows, a, b, delta)
        require(result["status"] == "supported" and result["holdouts"],
                f"unsupported or conflicting diagnostic region {a}-{b}: {result['status']}")
        evidence.append(result)
    return evidence


def branch_partition(before, after, lines):
    """The candidate must resolve precisely the diagnostic words, leaving only local calls."""
    changed = after.get("word_offsets", [])
    require(before["status"] == after["status"] == "code-diff" and changed and lines and
            len(changed) == after["different_words"] and not set(changed).intersection(lines) and
            before["word_offsets"] == sorted(changed+lines) and
            len(changed)+len(lines) == before["different_words"], "unexplained mixed differences")


def poll_delays(row, tables, stock_agreement):
    """Distinguish the two fixed read_poll_timeout delay arguments from line numbers."""
    name = row["symbol"]
    if (not stock_agreement or row["status"] != "unchanged" or row["changed"] or not row["unchanged"]):
        return []
    proof = []
    for mode in ("control", "candidate", "control-split", "candidate-split"):
        section = ".text."+name if mode.endswith("-split") else ".text"
        body = tables[mode].get((section, name))
        if not body or mode.startswith("candidate") and body != tables[mode.replace("candidate", "control")].get(
                (section, name)):
            return []
        code, refs = body
        observed = []
        for site in row["unchanged"]:
            p, low = site["offset"], site["donor"]
            if (p < 0 or p+12 > len(code) or p % 4 or site["predicate"] != 14 or site["register"] != 0
                    or refs.get((p+8, 28)) != (("external", "usleep_range", -8),)
                    or any(p <= off < p+8 for off, _ in refs)):
                continue
            args = [diagnostic_sites._move(int.from_bytes(code[i:i+4], "little")) for i in (p, p+4)]
            if (all(arg and arg[:2] == (14, j) for j, arg in enumerate(args))
                    and args[0][3] == low == (args[1][3] >> 2)+1):
                observed.append(dict(offset=p, minimum=low, maximum=args[1][3]))
        proof.append(observed)
    return proof[0] if all(v == proof[0] for v in proof) else []


def check_branches(name, paths, modules, tables, images, regions, layout, original, sites, held):
    from . import corpus_sections, local_branches
    stock_image, control = images
    after = compare(paths["candidate"], tables["candidate"], [name], images, regions, layout)[name]
    entry = corpus_sections.entry_map(modules["candidate"])
    raw, split, checks, maps, callbacks = {}, {}, {}, {}, {}
    for mode in ("control", "candidate"):
        key = mode+"-split"
        raw[mode] = tables[mode][".text", name]
        split[mode] = corpus_branches.split_body(name, modules[key], tables[key], raw[mode])
        require(split[mode] and corpus_sections.entry_map(modules[mode]) == entry, "changed local entries")
        maps[mode] = local_branches.mappings(paths[key])
        raw[mode], split[mode], callbacks[mode] = local_branches.split_callbacks(
            name, raw[mode], split[mode], entry, images, modules[key], diagnostic_sites.arm_marks(paths[mode]),
            maps[mode])
        checks[mode] = compare(paths[key], {(".text", name): split[mode]}, [name], images, regions, layout)[name]
    left, right = checks["control"], checks["candidate"]
    span = left["stock"]["span"]
    pos = span["offset"]
    result = diagnostic_sites.inspect(modules["control-split"], name,
                                      stock_image.data[pos:pos+span["size"]], left["stock"].get("word_offsets", []),
                                      sites, marks=maps["control"][".text."+name], holdout=held, split=True)
    require(result["status"] == "candidate", f"no split diagnostic evidence for {name}: "
            f"{left['stock']['status']} {left['stock'].get('offset')} {result.get('reason')}")
    words = result["changed"]
    validate_change((raw["control"], split["control"]), (raw["candidate"], split["candidate"]),
                    words, left, right)
    lines = [s["offset"] for s in words]
    branch_partition(original["stock"], after["stock"], lines)
    require(callbacks["control"] == callbacks["candidate"], "changed callbacks")
    sites = callbacks["control"]
    ordinary = original["bindings"]
    if sites:
        for site in sites:
            require(sum(r["reference"] == site["regular"] and r["label"] == site["target"]
                        and r["size"] == site["size"] for r in ordinary) == 1 and
                    all(site["target"] in result[side]["checked_targets"]
                        for result in (original, after, left, right) for side in ("stock", "linked")),
                    "unchecked diagnostic callback")
        ordinary = [r for r in ordinary if r["reference"] not in {s["regular"] for s in sites}]
    require(original["linked"]["status"] == "agree" and after["linked"]["status"] == "code-diff" and
            after["linked"]["word_offsets"] == lines and after["linked"]["different_words"] == len(lines)
            and original["bindings"] == after["bindings"] and ordinary == left["bindings"] == right["bindings"],
            "changed ordinary control or local bindings")
    calls = []
    for mode in ("control", "candidate"):
        mapping = diagnostic_sites.arm_marks(paths[mode])
        changed = corpus_branches.local_calls(name, raw[mode], after["stock"], entry, mapping, stock_image, control)
        require(changed, "non-branch differences after diagnostic change")
        proof = local_branches.complete(name, raw[mode], split[mode], changed, entry, images,
                                        modules[mode+"-split"], mapping, maps[mode])
        require(proof, f"unproved split branches in {name}")
        calls.append(proof)
    require(calls[0] == calls[1], "changed branch destinations")
    proof = dict(sites=words, before=left, after=right, branches=calls[0],
                 ordinary_before=original, ordinary_after=after)
    if sites:
        proof["callbacks"] = sites
    return result, proof


def inspect_unit(tree, recipe, built, selected, active, images, regions, layout):
    src = recipe["source"]
    unit = built["units"][src]
    headers = []
    for filename, pin in recipe.get("headers", {}).items():
        require(Path(filename).name == filename and filename.endswith(".h"), "invalid diagnostic header")
        path = (tree/src).parent/filename
        checked_file(path, pin)
        headers.append(path.read_bytes())
    sites = diagnostic_sites.source_sites((tree/src).read_bytes(), headers)
    paths = {k: Path(built["archive"])/unit[k] for k in ("control", "candidate", "control-split", "candidate-split")}
    for path in paths.values():
        checked_file(path, built["artifacts"][path.name])
    modules = {k: Module(path, named_arm_calls=True) for k, path in paths.items()}
    tables = {k: mod.bodies() for k, mod in modules.items()}
    protected = {r["symbol"] for r in active.values() if r["scope"] == "builtin" and r["status"] in cp.LEVELS}
    changes = set()
    for suffix in ("", "-split"):
        a, b = (tables[k+suffix] for k in ("control", "candidate"))
        require(a.keys() == b.keys(), "emitted function set changed")
        changes.update(k[1] for k in a if a[k] != b[k])
    reconfirm = set(recipe.get("reconfirm", []))
    require(changes.intersection(protected) == reconfirm and reconfirm <= set(recipe["holdouts"]),
            f"unlisted change to prior agreement in {src}")
    split = [unit_recovery.split_agreements(images[0], paths[k], paths[k+"-split"])
             for k in ("control", "candidate")]
    require(split[0].keys() <= split[1].keys(), "split control regression")
    names, pending = [], set()
    for name, row in selected.items():
        key = ".text", name
        size = int(row["size"] or 0)
        if (not size or key not in tables["control"] or len(tables["control"][key][0]) != size
                or any(im.bases.get(name) != ("t", size) for im in images)):
            continue
        current = active[tuple(row[k] for k in corpus_delta.IDENTITY[:4])]
        require(all(row[k] == current[k] for k in corpus_delta.IDENTITY)
                and images[0].spans[name]["offset"] == int(row["offset"]), "changed location")
        names.append(name)
        if name in reconfirm:
            require(current["status"] in cp.LEVELS and not current["aliases"], "wrong control identity")
        if (current["status"] == "open" or name in reconfirm) and row["object_status"] in (
                "code-diff/agree", "unresolved/unresolved"):
            pending.add(name)
    old = compare(paths["control"], tables["control"], names, images, regions, layout)
    marks = diagnostic_sites.arm_marks(paths["control"])
    branched = set(recipe.get("branch_callers", []))
    require(branched <= pending, "unavailable mixed diagnostic caller")
    mixed = {}
    delays = {}
    rows = []
    for name in sorted(names):
        if name in branched:
            result, record = check_branches(name, paths, modules, tables, images, regions, layout,
                                            old[name], sites, name in recipe["holdouts"])
            rows.append(result)
            mixed[name] = record
            continue
        orig = old[name]["stock"]
        if orig["status"] == "agree":
            require(name not in changes, "changed stock agreement")
        elif not (orig["status"] == "code-diff" and name in pending and old[name]["linked"]["status"] == "agree"):
            continue
        span = orig["span"]
        pos = span["offset"]
        result = diagnostic_sites.inspect(modules["control"], name, images[0].data[pos:pos+span["size"]],
                                          orig.get("word_offsets", []), sites, marks=marks,
                                          holdout=name in recipe["holdouts"])
        if result["status"] != "rejected":
            if (recipe.get("check_poll_delays") and result["unchanged"] and orig["status"] == "agree"
                    and "usleep_range" in orig["checked_targets"] and old[name]["linked"]["status"] == "agree"):
                part = corpus_branches.split_body(name, modules["control-split"], tables["control-split"],
                                                  tables["control"][".text", name])
                seen = poll_delays(result, tables, part and all(im.compare(name, part) == "agree" for im in images))
                if seen:
                    delays[name] = seen
                    proven = {rec["offset"] for rec in seen}
                    result["unchanged"] = [rec for rec in result["unchanged"] if rec["offset"] not in proven]
            rows.append(result)
    assessments = assess(rows, recipe)
    leads = {r["symbol"]: r["changed"] for r in rows if r["status"] == "candidate" and
             all(any(a <= s["donor"] < b and s["delta"] == d for a, b, d in recipe["regions"])
                 for s in r["changed"])}
    require(set(recipe["holdouts"]) <= leads.keys(), "holdout outside diagnostic regions")
    require(branched <= leads.keys(), "mixed caller outside diagnostic regions")
    for name in branched:
        del leads[name]
    new = compare(paths["candidate"], tables["candidate"], leads, images, regions, layout)
    matches = dict(mixed)
    for name, words in leads.items():
        pairs = []
        for kind in ("control", "candidate"):
            body = tables[kind][".text", name]
            section = kind+"-split"
            part = corpus_branches.split_body(name, modules[section], tables[section], body)
            pairs.append((body, part))
        validate_change(*pairs, words, old[name], new[name])
        matches[name] = dict(sites=words, before=old[name], after=new[name])
    result = dict(assessments=assessments, comparisons=len(names), matches=matches,
                  other_changes=sorted(changes-matches.keys()), split_controls=sorted(split[0]))
    if reconfirm:
        require(reconfirm <= matches.keys(), "missing prior caller replay")
        result["reconfirmed"] = {name: matches.pop(name) for name in sorted(reconfirm)}
    if recipe.get("check_poll_delays"):
        require(delays, "no verified delay constants")
        result["poll_delays"] = delays
    return result


def inspect_build(dev, spec, selected, pins, built, active):
    trial = built["run"]
    _, manifest, out, data = linked.artifacts(dev, trial)
    require(built["repeated_builds"] == 2 and built["linked_sha256"] == pins["manifest"] and
            sha256(data).hexdigest() == manifest["artifacts"]["arch/arm/boot/Image"], "wrong control")
    checked_file(out/"vmlinux", pins["vmlinux"])
    images = cp.Image(stock.kernel_bytes(dev.stock_kernel)), cp.Image(data)
    regions = corpus_data.regions(*images, corpus_data.projections(out/"vmlinux", images[1]))
    layout = corpus_extents.symbols(out/"vmlinux")
    if window := corpus_extents.bss_window(images, layout):
        regions[".bss"] = window
    tree = linked.location(dev, trial)/"tree"
    results = {r["source"]: inspect_unit(tree, r, built, selected[r["source"]], active, images, regions, layout)
               for r in spec["units"]}
    return dict(build=built, pins=pins, units=results)


def paired(a, b):
    require(a["build"]["run"] != b["build"]["run"] and a["units"].keys() == b["units"].keys()
            and a["pins"]["vmlinux"] != b["pins"]["vmlinux"], "need independent paired controls")
    matches = {}
    for src, result in a["units"].items():
        left, right = (r["build"]["units"][src] for r in (a, b))
        require(all(left[k] == right[k] for k in ("source_sha256", "generated_sha256", "regions"))
                and all(left[k] != right[k] for k in ("command_sha256", "object_sha256")), "unpaired builds")
        other = b["units"][src]["matches"]
        require(result.get("poll_delays") == b["units"][src].get("poll_delays"),
                "inconsistent delay arguments")
        retained = result.get("reconfirmed", {})
        peers = b["units"][src].get("reconfirmed", {})
        require(retained.keys() == peers.keys() and all(
            row["sites"] == peers[n]["sites"] and row["after"]["stock"] == peers[n]["after"]["stock"]
            for n, row in retained.items()), "inconsistent control replays")
        require(result["matches"] and result["matches"].keys() == other.keys(), "unpaired callers")
        for name, m in result["matches"].items():
            span = m["after"]["stock"]["span"]
            require(name not in matches and span == other[name]["after"]["stock"]["span"]
                    and m["sites"] == other[name]["sites"], "conflicting caller or diagnostic sites")
            matches[name] = dict(stock=span, source=src)
    return matches


def replay(dev, spec, inputs, attachments, meta, active, check):
    reports = []
    for trial in spec["controls"]:
        cfg, selected, pins = prepare(dev, spec, trial, meta)
        built = diagnostic_regions.run(dev, cfg, check=check)
        require(built["stock_sha256"] == meta["stock_sha256"], "different stock build")
        evidence = inspect_build(dev, spec, selected, pins, built, active)
        name = f"regions-{trial}.json"
        attachments[name] = json.dumps(evidence, sort_keys=True, indent=2)+"\n"
        inputs[name] = sha256(attachments[name].encode()).hexdigest()
        reports.append(evidence)
    return paired(*reports)

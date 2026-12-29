"""Profile all visible ARM text locations against one archived linked trial.

A text location is counted once even when several names, objects, recovery
recipes or tests cover it. Only complete body comparisons can promote it.
"""
import argparse
from collections import Counter, defaultdict
import csv
from hashlib import sha1, sha256
import io
import json
from pathlib import Path
import re

from elftools.elf.elffile import ELFFile

from . import build, builtins, corpus_inline, corpus_locals, corpus_sections, driver, linked, native, stock
from .config import ConfigError, Device, git
from . import corpus_data, corpus_extents, corpus_modules, corpus_nested, corpus_repeated, module_aliases, scan_cache
from .elfmod import Module
from .workspace import identifier

FIELDS = "scope image section offset size symbol aliases status donor object_status source evidence area".split()
LOCAL_FIELDS = ("symbol source target section object_offset size proof region "
                "self_pointers next_object next_offset next_distance next_size neighbor_pair owner_interval "
                "callback_entry constant").split()
LEVELS = ("isolated-verified", "object-verified", "linked-verified")
CALLBACK_FIELDS = "run source caller caller_offset target target_offset target_size target_status proof".split()


def require(condition, message):
    if not condition:
        raise ConfigError(message)


def checked_file(path, digest):
    require(path.is_file() and build.digest(path) == digest, f"missing or changed input {path}")


def location(scope, image, section, offset, size, names, duplicates):
    names = sorted(set(names))
    name = names[0]
    status = ("unbounded" if not size else
              "ambiguous" if len(names) > 1 or name in duplicates else "open")
    return dict(scope=scope, image=image, section=section, offset=offset, size=size,
                symbol=name, aliases="|".join(names[1:]), status=status, donor="no-candidate",
                object_status="no-candidate", source="", evidence="", area="")


class Image:
    def __init__(self, data, table=None):
        self.data = data
        self.origin, table = table or builtins.symbol_table(data)
        self.spans = builtins.text_spans(data, None, table)
        self.addresses = defaultdict(set)
        names = defaultdict(list)
        self.ends = {}
        end = previous = None
        for offset, kind, name in reversed(table):
            if previous != offset:
                end, previous = previous, offset
            self.addresses[name].add(self.origin + offset)
            if kind in "TtWw":
                names[offset].append(name)
                if end is not None and 0 <= offset < end <= len(data):
                    self.ends[offset] = end
        self.bases = corpus_locals.index(self, table)
        self.repeated_sites = corpus_locals.repeated_sites(self, table)
        self.bss_labels = corpus_extents.bss_labels(table, len(data))
        self.text_before = {addr+size: name for name, (kind, size) in self.bases.items()
                            if kind == "t" for addr in self.addresses[name]}
        duplicates = {n for n, span in self.spans.items() if span.get("reason") == "ambiguous"}
        self.rows = {pos: location("builtin", "kernel", "kallsyms", pos,
                                   self.ends.get(pos, pos)-pos, names[pos], duplicates)
                     for pos in sorted(names)}

    def compare(self, name, body, addresses=None):
        span = self.spans.get(name)
        if not span:
            return "absent"
        if "reason" in span:
            return span["reason"]
        if self.rows[span["offset"]]["status"] in ("ambiguous", "unbounded"):
            return "ambiguous"
        return driver.compare_body(self.data, self.origin, span, body,
                                   self.addresses if addresses is None else addresses)["status"]

    def validate(self, name, span):
        pos = span.get("offset")
        if pos is None:
            return None
        row = self.rows.get(pos)
        require(row and name in [row["symbol"], *row["aliases"].split("|")] and row["size"]
                and row["size"] == span["size"] and span["sha256"] ==
                sha256(self.data[pos:pos+row["size"]]).hexdigest(), f"stock span changed for {name}")
        return row


def similarities(image, donor):
    for row in image.rows.values():
        name = row["symbol"]
        span = donor.spans.get(name)
        if row["status"] != "open":
            label = "ambiguous"
        elif not span:
            label = "absent"
        elif "reason" in span or donor.rows[span["offset"]]["status"] != "open":
            label = "ambiguous"
        elif span["size"] != row["size"]:
            label = "size-diff"
        elif span["sha256"] == image.spans[name]["sha256"]:
            label = "identical"
        else:
            label = "same-size"
        row["donor"] = label


def credit(row, level, source, evidence, *, registration=None):
    entry = (registration and level == "object-verified" and row["object_status"] == "agree"
             and module_aliases.matches_entry(row, source, registration))
    require(row and row["size"] and (not row["aliases"] or entry) and level in LEVELS,
            f"invalid body evidence {evidence}")
    # A range-selected trial may disambiguate the same local name at different offsets.
    if row["status"] not in LEVELS or LEVELS.index(level) > LEVELS.index(row["status"]):
        row.update(status=level, source=source)
    row["evidence"] = "|".join(sorted(set(filter(None, [*row["evidence"].split("|"), evidence]))))


def objects(tree, out, manifest, *, source_index=None):
    blobs = {}
    if source_index is None:
        for entry in git(tree, "ls-tree", "-r", manifest["revision"]).splitlines():
            info, path = entry.split("\t", 1)
            blobs[path] = info.split()[-1]
    skipped = Counter()
    units = []
    candidates = defaultdict(list)
    for cmd in sorted(out.rglob(".*.o.cmd")):
        with cmd.open() as f:
            line = f.readline().strip()
        source = Path(line.rsplit(" ", 1)[-1])
        if "kr-trial-cc " not in line or source.suffix != ".c" or not source.is_relative_to(tree):
            skipped["other Kbuild commands"] += 1
            continue
        obj = cmd.with_name(cmd.name[1:-4])
        name = str(source.relative_to(tree))
        data = source.read_bytes()
        if source_index is not None:
            require(source.resolve() == source and source_index.get(name) == sha256(data).hexdigest(),
                    f"untracked or modified bundle C input {source}")
        elif name not in manifest["edits"]:
            blob = sha1(b"blob %d\0" % len(data) + data).hexdigest()
            require(blobs.get(name) == blob, f"untracked or modified C input {source}")
        units.append(dict(source=name, source_sha256=sha256(data).hexdigest(),
                          object=str(obj.relative_to(out)), object_sha256=build.digest(obj),
                          command_sha256=build.digest(cmd)))
        m = Module(obj, named_arm_calls=True)
        require(m.machine == "EM_ARM", f"unsupported C object {obj}")
        units[-1]["emitted_sha256"] = sha256(json.dumps(sorted(m.functions)).encode()).hexdigest()
        units[-1]["original_sha256"] = manifest.get("diagnostic_paths", {}).get(name, {}).get(
            "original_sha256", units[-1]["source_sha256"])
        for (_, symbol), body in m.bodies().items():
            candidates[symbol].append((name, body))
    require(units, "no archived Kbuild C objects")
    return candidates, units, skipped


def compare_objects(image, donor, candidates):
    for row in image.rows.values():
        name = row["symbol"]
        options = candidates.get(name)
        if not options:
            continue
        if len(options) != 1 or not options[0][1] or row["status"] != "open":
            row["object_status"] = "ambiguous"
            continue
        source, body = options[0]
        row["source"] = source
        stock_result = image.compare(name, body)
        link_result = donor.compare(name, body)
        row["object_status"] = stock_result + "/" + link_result
        if stock_result == link_result == "agree":
            credit(row, "linked-verified", source, "kbuild")


def summarize_units(image, candidates, units):
    """Account for every emitted function, including those without a stock assignment."""
    totals, verified = Counter(), Counter()
    for name, options in candidates.items():
        totals.update(source for source, _ in options)
        span = image.spans.get(name, {})
        row = image.rows.get(span.get("offset"))
        if len(options) != 1 or not row or row["object_status"] != "agree/agree":
            continue
        source, body = options[0]
        if body and row["symbol"] == name and row["source"] == source and row["status"] == "linked-verified":
            verified[source] += 1
    # Repeated names have no globally indexed span. Count only qualified
    # (source, symbol) pairs with a single accepted body for this run.
    for match in getattr(image, "repeated_bodies", ()):
        verified[match["source"]] += 1
    instances = Counter(unit["source"] for unit in units)
    for unit in units:
        name = unit["source"]
        ok, count = verified[name], totals[name]
        state = ("repeated source" if instances[name] > 1 else "no functions" if not count else
                 "all bodies verified" if count == ok else "inspect")
        unit.update(functions=count, verified=ok, remaining=count-ok, review=state)
    return sorted((unit for unit in units if unit["review"] == "all bodies verified"),
                  key=lambda u: (-u["verified"], u["source"]))


def module_locations(path, image):
    entries = defaultdict(list)
    names = defaultdict(set)
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        symbols = elf.get_section_by_name(".symtab")
        require(symbols is not None, f"no symbol table in {path}")
        sections = list(elf.iter_sections())
        counts = Counter(s.name for s in sections)
        for sym in symbols.iter_symbols():
            i = sym["st_shndx"]
            if sym["st_info"]["type"] != "STT_FUNC" or not isinstance(i, int) or not i:
                continue
            sec = sections[i]
            name = sec.name if counts[sec.name] == 1 else f"{sec.name}#{i}"
            offset = sym["st_value"] & ~1
            size = sym["st_size"]
            key = name, offset
            entries[key].append((sym.name, size if offset+size <= sec["sh_size"] else 0))
            names[sym.name].add(key)
    duplicates = {name for name in names if len(names[name]) > 1}
    for (section, offset), items in sorted(entries.items()):
        sizes = {size for _, size in items}
        yield location("module", image, section, offset, sizes.pop() if len(sizes) == 1 else 0,
                       [name for name, _ in items], duplicates)


def module_rows(dev, inputs):
    manifest = dev.reports/"modules.tsv"
    inputs["modules.tsv"] = build.digest(manifest)
    with manifest.open() as stream:
        expected = {r["file"]: r["sha256"] for r in csv.DictReader(stream, delimiter="\t")}
    actual = {str(p.relative_to(dev.stock)) for p in dev.stock.rglob("*.ko")}
    require(actual == set(expected), "stock module inventory differs from modules.tsv")
    for name, digest in sorted(expected.items()):
        path = dev.stock/name
        checked_file(path, digest)
        yield from module_locations(path, name)


def validate_trial(dev, trial):
    base = Path(trial.get("directory") or trial["archive"])
    require(base.resolve().is_relative_to(dev.work.resolve()) and trial["repeated_builds"] >= 2,
            f"invalid archive or unrepeated trial {base}")
    artifacts = trial.get("artifacts")
    if artifacts is None:
        artifacts = {"candidate.c": trial["source_sha256"], "candidate.o": trial["object_sha256"]}
    for name, digest in artifacts.items():
        checked_file(base/native.relative(name), digest)


def revised_sources(dev, image, inputs):
    """Replay optional complete builds before crediting any additional source matches."""
    from . import overlay_trial, source_control, source_revision
    cfg = dev.raw.get("corpus", {})
    for item in cfg.get("overlays", []):
        name = identifier(item)
        label = f"overlays/{name}"
        path = label+"/proof.json"
        require(path not in inputs, "duplicate overlay")
        report = overlay_trial.run(dev, name, check=True)
        inputs[path] = build.digest(dev.reports/path)
        for source, unit in report["units"].items():
            for symbol, span in unit["changes"]["stock"].items():
                row = image.validate(symbol, span)
                credit(row, "object-verified", source, label)
    for item in cfg.get("source_controls", []):
        name, parent, control = (identifier(item[k]) for k in ("trial", "parent", "control"))
        label = f"source-controls/{name}/{parent}/{control}"
        require(label+".json" not in inputs, "duplicate source control")
        report = source_control.run(dev, name, parent, control, check=True)
        inputs[label+".json"] = build.digest(dev.reports/(label+".json"))
        for symbol in report["changes"]["gained"]:
            body = report["functions"][symbol]
            source, = body["sources"]
            row = image.validate(symbol, body["stock"])
            credit(row, "object-verified", f"source-trials/{name}/{source}", label)
    for item in cfg.get("source_revisions", []):
        name = identifier(item)
        label = f"source-revisions/{name}"
        require(label+"/proof.json" not in inputs, "duplicate source revision")
        report = source_revision.run(dev, name, check=True)
        affected = report.get("consumers", report["changed"])
        for path in ["proof.json", *sorted(set(report["changed"]) | set(affected))]:
            inputs[label+"/"+path] = build.digest(dev.reports/label/path)
        for symbol in report["changes"]["gained"] + list(report["initializers"]):
            body = report["functions"][symbol]
            source, = body["sources"]
            require(source in affected, "unbound revision source")
            row = image.validate(symbol, body["stock"])
            credit(row, "object-verified", label+"/"+source, label)
    for item in cfg.get("driver_benchmarks", []):
        from . import driver_benchmark
        name = identifier(item)
        label = f"driver-benchmarks/{name}"
        path = label+"/proof.json"
        require(path not in inputs, "duplicate driver benchmark")
        report = driver_benchmark.run(dev, name, check=True)
        parent = "source-revisions/"+identifier(report["recipe"]["revision"])
        require(inputs.get(parent+"/proof.json") == report["recipe"]["sha256"],
                "missing driver revision control")
        if delta := report["recipe"].get("source_delta"):
            base = "driver-benchmarks/"+identifier(delta["parent"])
            require(inputs.get(base+"/proof.json") == delta["parent_sha256"], "missing compiler control")
            parent = label
            for unit in report["changed"]:
                inputs[label+"/"+unit] = build.digest(dev.reports/label/unit)
        inputs[path] = build.digest(dev.reports/path)
        for symbol in report["changes"]["gained"]:
            body = report["functions"][symbol]
            source, = body["sources"]
            require(body["status"] == "agree" and source in report["artifacts"],
                    "unverified driver source")
            credit(image.validate(symbol, body["stock"]), "object-verified", parent+"/"+source, label)


def trials(dev, image, manifest, inputs):
    section_trials = set(dev.raw.get("corpus", {}).get("section_trials", []))
    flash_trials = set(dev.raw.get("corpus", {}).get("flash_rechecks", []))
    sections = {}
    for kind in ("recovery", "source-trials"):
        for report in sorted((dev.reports/kind).glob("*.json")):
            record = json.loads(report.read_bytes())
            if "functions" not in record:
                continue
            label = f"{kind}/{report.stem}"
            require(record["stock_sha256"] == manifest["stock_sha256"], f"stock mismatch in {label}")
            inputs[label+".json"] = build.digest(report)
            kernel = record.get("kernel_trial")
            if kernel and kernel.get("bindings", {}).get("family") == "sysfs-boolean":
                require("storage" in kernel, "missing boolean storage object")
                validate_trial(dev, kernel["storage"])
                checked_file(report.with_suffix(".state.c"), kernel["storage"]["source_sha256"])
                checked_file(report.with_suffix(".kernel.c"), kernel["source_sha256"])
            if kernel and kernel.get("bindings", {}).get("family") == "adc-thermistor":
                cfg = dev.raw["adc_trial"][report.stem]
                require(record["selection"] == cfg, "stale ADC trial")
                for suffix, rel in ((".kernel.c", "candidate.c"), (".h", cfg["header"]),
                                    (".registration.c", "registration.c"), (".patch", "changes.patch")):
                    checked_file(report.with_suffix(suffix), kernel["artifacts"][rel])
                from . import adc_recovery
                adc_recovery.run(dev, report.stem, check=True)
            patched = kernel and kernel.get("bindings", {}).get("family") == "unit-patch"
            if patched:
                cfg = dev.raw["unit_trial"][report.stem]
                require(cfg == record["selection"], "stale reconstructed unit")
                checked_file(dev.root/"trials"/(report.stem+".patch"), cfg["patch_sha256"])
                checked_file(report.with_suffix(".kernel.c"), kernel["artifacts"]["candidate.c"])
                if "terminal_bss" in cfg or "stage" in cfg:
                    from . import unit_recovery
                    unit_recovery.run(dev, report.stem, check=True)
            if kernel and kernel.get("bindings", {}).get("family") == "policy-byte":
                require(dev.raw["policy_trial"][report.stem] == record["selection"], "stale policy trial")
                for suffix, rel in ((".kernel.c", "candidate.c"), (".h", "linux/cpufreq.h"),
                                    (".inc", "policy-attribute.inc")):
                    checked_file(report.with_suffix(suffix), kernel["artifacts"][rel])
            variants = [record, *record.get("alternates", [])]
            if kernel and "directory" not in record:
                variants = []
            for trial in [*variants, *([kernel] if kernel else [])]:
                validate_trial(dev, trial)
            split = {}
            if patched and record["selection"].get("function_sections"):
                from . import unit_recovery
                require({"control.o", "candidate.o", "control-split.o", "candidate-split.o"}
                        <= kernel["artifacts"].keys(), "incomplete unit section archive")
                proof = unit_recovery.section_report(image, Path(kernel["archive"]),
                                                     unit_recovery.agreements(kernel["functions"]))
                require(proof == kernel.get("sections"), "stale unit section comparison")
                split = proof["agreements"]
            if kind == "source-trials" and report.stem in section_trials:
                sections[report.stem] = corpus_sections.compare(dev, report.stem, record, image)
                split = sections[report.stem]["agreements"]
            if kind == "source-trials" and report.stem in flash_trials:
                from . import flash_recheck, focaltech
                matched = flash_recheck.run(dev, report.stem, check=True)
                flash_trials.remove(report.stem)
                base = "unit-probes/"+report.stem+"-flash"
                for suffix in (".c", ".json"):
                    inputs[base+suffix] = build.digest(dev.reports/(base+suffix))
                for symbol in matched:
                    item = record["functions"][symbol]
                    require(item["sources"] == [focaltech.FLASH], "unexpected flash source")
                    row = image.validate(symbol, item["stock"])
                    credit(row, "object-verified", base+".c", base)
            for name, result in record["functions"].items():
                row = image.validate(name, result["stock"])
                if not row:
                    require(result["status"] != "agree", f"unbound match {label}/{name}")
                    continue
                if kind == "source-trials":
                    sources = result.get("sources", [])
                    group = record["recipe"]["group"]
                    if len(sources) == 1:
                        source = str(Path(label)/sources[0])
                        if not row["source"]:
                            row["source"] = source
                        row["area"] = "trial/"+group
                        if name in split:
                            credit(row, "object-verified", source, label+"/sections")
                    if result["status"] == "agree":
                        require(len(sources) == 1 and sources[0] in record["artifacts"] and
                                str(Path(sources[0]).with_suffix(".o")) in record["artifacts"],
                                f"unbound trial source {name}")
                        credit(row, "object-verified", source, label)
                    continue
                if kernel:
                    if name in split:
                        require(result["stock"] == split[name]["stock"], "changed unit section identity")
                        credit(row, "object-verified", label+".kernel.c", label+"/sections")
                    comparison = kernel["functions"].get(name, {})
                    if comparison.get("status") == "agree":
                        require(row["size"] == comparison["size"], f"kernel size mismatch {name}")
                        credit(row, "object-verified", label+".kernel.c", label+"/kernel")
                if variants and result["status"] == "agree":
                    comparisons = [result["comparison"], *result.get("alternate_comparisons", [])]
                    require(any(c.get("status") == "agree" and c["size"] == row["size"]
                                for c in comparisons[:len(variants)]), f"missing full comparison {name}")
                    credit(row, "isolated-verified", label+".c", label)
    require(set(sections) == section_trials, "missing configured function-section trial")
    require(not flash_trials, "missing configured flash trial")
    revised_sources(dev, image, inputs)
    return sections


def linked_reports(dev, run, image, donor, manifest, inputs):
    for report in sorted((dev.reports/"linked"/run).glob("*.json")):
        record = json.loads(report.read_bytes())
        group = report.stem
        if group not in ("audit", "controls") and "images" not in record:
            continue
        label = str(report.relative_to(dev.reports))
        require(record["inputs"] == manifest and record["run"] == run, f"stale report {label}")
        inputs[label] = build.digest(report)
        if group in ("audit", "controls"):
            comparison = record.get("import_comparison", {}) if group == "audit" else record
            matches = comparison.get("functions", {}).get("matches", [])
        else:
            if record["issues"]:
                continue
            source = linked.group_source(dev.raw["linked_trial"], dev.raw["drivers"][group], run, group, manifest)
            left, right = [record["images"][key]["comparisons"]["kbuild"]["functions"]
                           for key in ("stock", "linked")]
            matches = [dict(symbol=n, size=v["size"], source=source) for n, v in left.items()
                       if v["status"] == right[n]["status"] == "agree" and v["size"] == right[n]["size"]]
        for match in matches:
            name, source = match["symbol"], match["source"]
            require(str(Path(source).with_suffix(".o")) in manifest["artifacts"] and
                    all(im.spans.get(name, {}).get("size") == match["size"] for im in (image, donor)),
                    f"unbound linked comparison {name}")
            credit(image.rows[image.spans[name]["offset"]], "linked-verified", source, label[:-5])


def area(row):
    if row["scope"] == "module":
        return "module/" + Path(row["image"]).name
    if row["source"]:
        parts = Path(row["source"]).parts
        return "/".join(parts[:min(len(parts)-1, 3 if parts[0] == "drivers" else 2)]) or "other"
    prefix = re.split("[_.]", row["symbol"].strip("_"))[0].lower()
    return "unmapped/" + (prefix or "other")


def counts(rows):
    aliases = [r["aliases"] for r in rows if r["aliases"]]
    totals = {k: Counter(r[k] for r in rows) for k in ("status", "donor", "object_status")}
    verified = sum(totals["status"][v] for v in LEVELS)
    return dict(total=len(rows), verified=verified, remaining=len(rows)-verified,
                alias_addresses=len(aliases), aliases=sum(s.count("|")+1 for s in aliases), **totals)


def rollup(rows, key):
    groups = defaultdict(list)
    for row in rows:
        groups[row[key]].append(row)
    results = []
    for name, group in groups.items():
        s = counts(group)
        opened = [r for r in group if r["status"] not in LEVELS]
        results.append({key: name, "total": len(group), "verified": s["verified"], "remaining": len(opened),
                        "absent_open": sum(r["donor"] == "absent" for r in opened),
                        "remaining_bytes": sum(r["size"] for r in opened),
                        **{label: s["status"][label] for label in (*LEVELS, "open", "ambiguous", "unbounded")}})
    return sorted(results, key=lambda g: (-g["remaining"], g[key]))


def tsv(rows, fields=None):
    output = io.StringIO()
    writer = csv.DictWriter(output, fields or list(rows[0]), delimiter="\t", lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue()


GAP_FIELDS = "first_offset end_offset remaining bytes first_symbol last_symbol".split()


def classify_metadata(image):
    """A32 kallsyms can mark entire init-data tables T/t. Require ordered anchors.

    Exit functions can follow _einittext, so never classify the preceding code
    by an end-of-init-text address alone. Missing anchors leave all rows in play.
    """
    anchors = ("_einittext", "__arch_info_begin", "__pv_table_end", "__setup_start",
               "__initcall_start", "__initcall_end", "__initramfs_size")
    points = []
    for name in anchors:
        addresses = image.addresses.get(name, ())
        if len(addresses) != 1:
            return None
        points.append(next(iter(addresses))-image.origin)
    if any(a >= b for a, b in zip(points, points[1:])) or not 0 <= points[0] < points[-1] < len(image.data):
        return None
    first, last = points[1], points[-1]
    for pos, row in image.rows.items():
        if first <= pos <= last and row["status"] not in LEVELS and row["object_status"] == "no-candidate":
            row["section"] = "likely-init-data"
    return dict(zip(anchors, points))


def gaps(rows):
    """Consecutive open stock-only locations, bounded by any other text symbol."""
    result = []
    group = []
    for row in [*rows, None]:
        if (row and row["scope"] == "builtin" and row["donor"] == "absent"
                and row["status"] == "open" and row["section"] != "likely-init-data"):
            group.append(row)
            continue
        if group:
            first, last = group[0], group[-1]
            result.append(dict(first_offset=first["offset"], end_offset=last["offset"]+last["size"],
                               remaining=len(group), bytes=sum(r["size"] for r in group),
                               first_symbol=first["symbol"], last_symbol=last["symbol"]))
            group = []
    return sorted(result, key=lambda x: (-x["remaining"], -x["bytes"], x["first_offset"]))


def module_diagnostics(experiments):
    """Keep linker diagnostics visible and the full compiler log in module-trials.json."""
    for name, exp in sorted(experiments.items()):
        compiler = Counter()
        for line in exp["warnings"]:
            if ": warning: " in line:
                option = re.search(r"\[(-W[\w-]+)\]$", line)
                compiler[option[1] if option else "other"] += 1
            elif ": note: " not in line and not re.fullmatch(r"\d+ warnings? generated\.", line):
                yield f"{name} — {line}"
        if compiler:
            groups = ", ".join(f"{n} {k}" for k, n in compiler.most_common())
            yield f"{name} — {sum(compiler.values())} compiler warnings ({groups}). See module-trials.json."


def markdown(summary, runs, modules):
    lines = [f"# {summary['device']} function census for {summary['run']}", "",
             "Each stock text address counts once per image and section. "
             "Verified means a full compiled body comparison against stock. "
             "It includes available donor code and generated candidates.", "",
             "| Scope | Locations | Verified | Linked | Object only | Isolated only | Remaining | Ambiguous | Unbounded |",
             "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for key in ("builtin", "module", "overall"):
        s = summary[key]
        values = [s["total"], s["verified"], *(s["status"][k] for k in reversed(LEVELS)), s["remaining"],
                  s["status"]["ambiguous"], s["status"]["unbounded"]]
        lines.append("| " + key + " | " + " | ".join(f"{v:,}" for v in values) + " |")
    s = summary["overall"]
    lines.extend(["", f"**{s['verified']/s['total']:.1%}** of visible locations have body evidence. "
                  f"Remaining includes all ambiguous and unbounded entries. {s['aliases']:,} extra names "
                  f"at {s['alias_addresses']:,} addresses contribute no extra locations.",
                  "", "## Narrowing the search", "",
                  f"* {summary['open_callbacks']:,} of {summary['callback_targets']:,} distinct local function "
                  "addresses referenced by verified callers still need body evidence. See callbacks.tsv. "
                  "A reference alone cannot prove registration or execution.",
                  f"* {summary['absent_remaining']:,} of {summary['builtin']['donor']['absent']:,} "
                  "unambiguous stock names absent from the linked trial remain open. "
                  f"{summary['absent_likely_data']:,} appear to be initialization data. "
                  f"Start with the other {summary['absent_candidates']:,} in gaps.tsv. "
                  "Proximity only suggests grouping.",
                  f"* {summary['unresolved_remaining']:,} open entries have unresolved references in both images. "
                  "Improve relocation resolution before attempting new source for these.",
                  f"* {summary['paired_modules']} of {summary['module_count']} stock modules have paired trials. "
                  "The largest outstanding modules by location count are " +
                  ", ".join(f"{Path(g['image']).name} ({g['remaining']:,})" for g in modules[:3]) + ".",
                  "", "| First open stock-only name | Last name | Locations |",
                  "|---|---|---:|"])
    for g in runs[:8]:
        lines.append(f"| `{g['first_symbol']}` | `{g['last_symbol']}` | {g['remaining']:,} |")
    if summary.get("linked_controls"):
        lines.extend(["", "## Independent linked kernels", "",
                      "A direct match requires the same object to verify against stock and its own linked kernel. "
                      "Primary-only and control-only counts compare direct Kbuild results. Added excludes "
                      "locations already verified by another method. All earlier agreements stay in the inventory. "
                      "Each control preserves the complete Module.symvers export table.", "",
                      "| Control | Direct matches | Primary only | Control only | Added | Stronger evidence | New complete files |",
                      "| --- | ---: | ---: | ---: | ---: | ---: | ---: |"])
        for r in summary["linked_controls"]:
            lines.append(f"| {r['run']} | {r['verified']:,} | {r['primary_only']:,} | {r['control_only']:,} | "
                         f"{r['added']:,} | {r['strengthened']:,} | {r['added_units']:,} |")
        lines.extend(["", "The primary object_status remains visible. Each functions-RUN.tsv contains the "
                      "independent control verdicts. The linked_gain column identifies newly covered locations. "
                      "Each row of covered.tsv names a single run that verified the complete emitted function set."])
    if summary.get("branch_trials"):
        lines.extend(["", "## Local branch evidence", "",
                      "Only previously open callers qualify. Two separate function-section builds must agree, "
                      "each changed branch must reach the same named entry, and the entire caller must match "
                      "both stock and its linked control. These are object-only results."])
        for trial, count in summary["branch_trials"].items():
            lines.append(f"* [{trial}](branches-{trial}.json) added {count:,} callers.")
    if summary.get("paired_modules"):
        lines.extend(["", "## Paired modules", "",
                      f"{summary['paired_verified']:,} of {summary['paired_locations']:,} locations in paired "
                      "modules have compiled body evidence. Each module comparison is independent of the function count. "
                      "A module match uses the standard ELF comparator. It does not prove loadability or signing.", "",
                      "| Module | Verified | Locations | Module comparison | Symbol version differences |",
                      "| --- | ---: | ---: | --- | ---: |"])
        for group in modules:
            if group["module_status"] != "unpaired":
                lines.append(f"| {Path(group['image']).name} | {group['verified']:,} | {group['total']:,} | "
                             f"{group['module_status']} | {group['version_differences']} |")
        if summary.get("alternate_modules"):
            lines.extend(["", "### Independent donor comparisons", "",
                          "Each row uses one build. The inventory combines verified locations across builds. "
                          "The primary build supplies the module verdict and the diagnosis for open rows.", "",
                          "| Module | Trial | Verified | Added to union | ELF result | Primary |",
                          "| --- | --- | ---: | ---: | --- | --- |"])
            for item in summary["alternate_modules"]:
                lines.append(f"| {Path(item['image']).name} | {item['trial']} | {item['verified']:,} | "
                             f"{item['added']:,} | {item['status']} | {item['primary']} |")
        for warning in summary["module_warnings"]:
            lines.extend(["", f"Build diagnostic `{warning}`"])
    lines.extend(["", "## Limits and evidence", ""])
    lines.extend("* "+s for s in summary["filters"])
    lines.extend(["", "functions.tsv gives the stock offset in decimal bytes. For modules this is section-relative. "
                  "The donor column describes span similarity by name. object_status reports the independent Kbuild "
                  "comparison in stock/linked order or the function verdict for paired modules. "
                  "Evidence lists successful comparisons. The status column "
                  "shows the strongest result. areas.tsv groups source paths and uses name prefixes for unmapped code. "
                  "objects.tsv records the C inventory. summary.json binds all input reports and aggregate counts.", ""])
    return "\n".join(lines)


def preserve(folder, summary, rows):
    """An increase elsewhere must never hide a lost body or a changed stock image."""
    previous = folder/"summary.json"
    table = folder/"functions.tsv"
    if not previous.exists() and not table.exists():
        return
    require(previous.is_file() and table.is_file(), "incomplete previous corpus")
    old = json.loads(previous.read_bytes())
    require(old["stock_sha256"] == summary["stock_sha256"] and
            old["inputs"]["modules.tsv"] == summary["inputs"]["modules.tsv"],
            "stock inventory changed, use a separate profile")
    checked_file(table, old["reports"]["functions.tsv"])

    def key(r):
        return r["scope"], r["image"], r["section"], int(r["offset"]), int(r["size"]), r["symbol"]

    current = {key(r): LEVELS.index(r["status"]) for r in rows if r["status"] in LEVELS}
    with table.open(encoding="utf-8", newline="") as stream:
        for r in csv.DictReader(stream, delimiter="\t"):
            if r["status"] in LEVELS:
                require(current.get(key(r), -1) >= LEVELS.index(r["status"]),
                        f"refusing to lose corpus agreement {r['image']} {r['symbol']} at {r['offset']}")


def save(folder, files, check):
    for name, content in files.items():
        path = folder/name
        if check:
            require(path.is_file() and path.read_bytes() == content.encode(), f"stale corpus report {path}")
        else:
            build.put(path, content)


def direct(image, donor, tree, out, manifest, *, source_index=None):
    """Keep all Kbuild comparison inputs local to one linked image."""
    similarities(image, donor)
    candidates, units, skipped = objects(tree, out, manifest, source_index=source_index)
    compare_objects(image, donor, candidates)
    references = []
    output = corpus_data.projections(out/"vmlinux", donor)
    regions = corpus_data.regions(image, donor, output)
    layout = corpus_extents.symbols(out/"vmlinux")
    for row, proof in corpus_locals.retry(image, donor, candidates, out, units, [image.bases, donor.bases],
                                          regions, layout, function_literals="external_compiler" in manifest):
        credit(row, "linked-verified", proof["source"], "kbuild-locals")
        references.append(proof)
    repeated, image.repeated_rounds = corpus_repeated.resolve(image, donor, candidates, out, units, layout, regions)
    image.repeated_bodies = list(repeated.values())
    for match in image.repeated_bodies:
        row = image.validate(match["symbol"], match["stock"])
        require(row["status"] == "ambiguous" and not row["aliases"], "invalid repeated location")
        row["object_status"] = "agree/agree"
        credit(row, "linked-verified", match["source"], "kbuild-repeated")
    image.nested_bodies = []
    for row, proof in corpus_nested.retry(image, donor, candidates, out, units, layout, regions):
        row["object_status"] = "agree/agree"
        credit(row, "linked-verified", proof["source"], "kbuild-nested")
        image.nested_bodies.append(proof)
    covered = summarize_units(image, candidates, units)
    return units, skipped, references, output, regions, covered


def combine(rows, controls, run):
    """Credit only whole, independently verified bodies at the same stock location."""
    require(rows.keys() == controls.keys(), "different stock locations in linked control")
    stats = dict(verified=0, added=0, strengthened=0, primary_only=0, control_only=0)
    for offset, other in controls.items():
        row = rows[offset]
        require(all(row[k] == other[k] for k in ("image", "offset", "size", "symbol", "aliases")),
                "stock identity changed in linked control")
        primary = row["object_status"] == "agree/agree"
        if other["status"] != "linked-verified":
            stats["primary_only"] += int(primary)
            continue
        require(other["object_status"] == "agree/agree" and other["source"] and
                other["evidence"] in ("kbuild", "kbuild-locals", "kbuild-repeated", "kbuild-nested"),
                "incomplete linked control evidence")
        repeated = other["evidence"] == "kbuild-repeated" and not row["aliases"]
        if repeated and row["status"] in LEVELS:
            require(row["source"] == other["source"], "repeated symbol has conflicting source owners")
        require((row["status"] in ("open", *LEVELS) or repeated and row["status"] == "ambiguous")
                and row["section"] != "likely-init-data",
                "cannot merge an ambiguous or metadata location")
        stats["verified"] += 1
        stats["control_only"] += int(not primary)
        stats["added"] += int(row["status"] in ("open", "ambiguous"))
        stats["strengthened"] += int(row["status"] in LEVELS[:-1])
        if row["status"] in ("open", "ambiguous"):
            row["linked_gain"] = run
        credit(row, "linked-verified", other["source"], run+"/"+other["evidence"])
    return stats


def check_control(primary, control, manifest, record):
    require(all(record[k] == manifest[k] for k in ("stock_sha256", "revision", "seed_sha256"))
            and record["artifacts"][".config"] == manifest["artifacts"][".config"],
            "linked control stock, donor or configuration mismatch")
    # A changed main-file identity can silently change the types seen by genksyms.
    # Compare complete rows (including owner and export class) independent of order.
    def exports(folder):
        return Counter((folder/"Module.symvers").read_bytes().splitlines())
    before, after = exports(primary), exports(control)
    require(before == after, f"linked control exports differ: {sum((before-after).values())} "
            f"missing, {sum((after-before).values())} new or changed. Check genksyms and audit-linked")
    return sum(before.values())


def callback_rows(image, runs):
    """Join local function pointer proofs to independent body verdicts, by address."""
    records, callers = [], defaultdict(set)
    for run, refs in runs.items():
        for ref in refs:
            if ref["section"] not in (".text", ".init.text"):
                continue
            name = ref["target"]
            if ref.get("callback_entry"):
                addr = json.loads(ref["callback_entry"])["stock"]
            else:
                addr = corpus_data.address(image, name)
            require(addr is not None and addr in image.addresses.get(name, ()), "unbound callback reference")
            offset = addr-image.origin
            target = image.rows.get(offset)
            caller = image.spans[ref["symbol"]]["offset"]
            require(target and target["symbol"] == name and target["size"] and not target["aliases"]
                    and image.rows[caller]["status"] == "linked-verified", "inconsistent callback identity")
            callers[offset].add(ref["symbol"])
            records.append(dict(run=run, source=ref["source"], caller=ref["symbol"], caller_offset=caller,
                                target=name, target_offset=offset, target_size=target["size"],
                                target_status=target["status"], proof=ref["proof"]))
    for offset, names in callers.items():
        image.rows[offset]["referenced_by"] = "|".join(sorted(names))
    remaining = sum(image.rows[pos]["status"] not in LEVELS for pos in callers)
    return sorted(records, key=lambda r: (r["target_offset"], r["caller_offset"], r["run"])), len(callers), remaining


def control_names(dev, run):
    seen = {run}
    names = []
    for name in dev.raw.get("corpus", {}).get("linked_controls", {}).get(run, []):
        name = identifier(name)
        require(name not in seen, "duplicate linked control run")
        seen.add(name)
        names.append(name)
    return names


def scan_control(dev, run, name, manifest, blob, check=True):
    """Build independent evidence. Never import verdicts from another control."""
    inputs = {}
    _, record, out, data = linked.artifacts(dev, name)
    root = linked.location(dev, name)
    exports = check_control(linked.location(dev, run)/"out/kernel", out, manifest, record)
    inputs[name+"/linked.json"] = build.digest(root/"linked.json")
    inputs[name+"/vmlinux"] = build.digest(out/"vmlinux")
    key = dict(name=name, pins=inputs, stock=sha256(blob).hexdigest(), linked=sha256(data).hexdigest(),
               record=record, tree=scan_cache.tree(root/"tree"), out=scan_cache.tree(out),
               code=scan_cache.code("corpus_profile", "scan_body")) if not check else {}
    body = scan_cache.reuse(dev, "controls", key, lambda: scan_body(name, root, out, record, blob, data),
                            enabled=not check)
    return (record, exports, inputs, *body)


def scan_body(name, root, out, record, blob, data):
    """Everything in a control scan that depends only on the pinned inputs."""
    reports = {}
    fresh = Image(blob)
    items, skipped, refs, output, regions, complete = direct(fresh, Image(data), root/"tree", out, record)
    reports[f"nested-{name}.json"] = json.dumps(fresh.nested_bodies, sort_keys=True, indent=2)+"\n"
    reports[f"repeated-{name}.json"] = json.dumps(fresh.repeated_bodies, sort_keys=True, indent=2)+"\n"
    reports[f"objects-{name}.tsv"] = tsv(items)
    reports[f"locals-{name}.tsv"] = tsv(refs, LOCAL_FIELDS)
    reports[f"regions-{name}.json"] = json.dumps(dict(output=output, regions=regions), indent=2,
                                                  sort_keys=True)+"\n"
    reports[f"functions-{name}.tsv"] = tsv(fresh.rows.values(), FIELDS)
    return fresh.rows, refs, complete, skipped, reports


def scan_modules(dev, run, check):
    inputs = {}
    rows = list(module_rows(dev, inputs))
    experiments = corpus_modules.run(dev, run, rows, check, credit)
    return rows, experiments, inputs


def control_runs(dev, run, image, units, covered, inputs, pointers, scans):
    """Only combine linked trials of the same stock, pinned base and kernel configuration."""
    reports, details = {}, []
    fingerprints = Counter((u["source"], u["original_sha256"], u["emitted_sha256"]) for u in units)
    included = {u["source"]: dict(u, run=run) for u in covered}
    for name in list(scans):
        # Drop the future once consumed. Each result holds a full address inventory.
        record, exports, pins, rows, refs, complete, skipped, files = scans.pop(name)()
        inputs.update(pins)
        stats = combine(image.rows, rows, name)
        pointers[name] = refs
        before = len(included)
        for unit in complete:
            key = unit["source"], unit["original_sha256"], unit["emitted_sha256"]
            if fingerprints[key] == 1:
                included.setdefault(unit["source"], dict(unit, run=name))
        details.append(dict(run=name, compiler_sha256=record["compiler_sha256"], flags=record["flags"],
                            diagnostic_paths=len(record.get("diagnostic_paths", {})), skipped=skipped,
                            matching_exports=exports,
                            complete_units=len(complete), added_units=len(included)-before, **stats))
        reports.update(files)
        del rows
    return reports, details, sorted(included.values(), key=lambda u: (-u["verified"], u["source"]))


def run(dev, run, check=False, *, destination=None, worker_limit=None):
    """Optionally stage the census separately while preserving the live baseline."""
    from concurrent.futures import ProcessPoolExecutor
    from functools import partial
    from contextlib import nullcontext
    jobs = dev.raw.get("corpus", {}).get("workers", 1)
    require(type(jobs) is int and 1 <= jobs <= 8, "expected 1 to 8 corpus workers")
    if worker_limit is not None:
        require(type(worker_limit) is int and worker_limit > 0, "expected a positive worker limit")
        jobs = min(jobs, worker_limit)
    names = control_names(dev, run)
    _, manifest, out, data = linked.artifacts(dev, run)
    blob = stock.kernel_bytes(dev.stock_kernel)
    # Merge in configured order even if the workers finish out of order.
    with (ProcessPoolExecutor(max_workers=jobs-1) if jobs > 1 else nullcontext()) as pool:
        def schedule(fn, *args):
            return pool.submit(fn, *args).result if pool else partial(fn, *args)
        modules = schedule(scan_modules, dev, run, check)
        scans = {n: schedule(scan_control, dev, run, n, manifest, blob, check) for n in names}
        summary = assemble(dev, run, check, manifest, out, data, blob, modules, scans,
                           destination=destination)
    if not check:
        from . import next_step
        next_step.record(dev, run, summary)
    return summary


def assemble(dev, run, check, manifest, out, data, blob, module_job, scans, *, destination=None):
    root = linked.location(dev, run)
    inputs = {"linked.json": build.digest(root/"linked.json")}
    if (out/"vmlinux").is_file():
        inputs["vmlinux"] = build.digest(out/"vmlinux")
    image = Image(blob)
    donor = Image(data)
    units, skipped, references, output, regions, covered = direct(image, donor, root/"tree", out, manifest)
    sections = trials(dev, image, manifest, inputs)
    linked_reports(dev, run, image, donor, manifest, inputs)
    anchors = classify_metadata(image)
    inline = corpus_inline.run(dev, image, root/"tree", out, units, check)
    for name, evidence in inline.get("results", {}).items():
        row = image.validate(name, evidence["stock"])
        row["source"] = evidence["source"]
        if evidence["status"] == "agree":
            credit(row, "object-verified", evidence["source"], "inline-probe")
    pointers = {run: references}
    control_files, controls, covered = control_runs(dev, run, image, units, covered, inputs, pointers, scans)
    if dev.raw.get("corpus", {}).get("static_inline"):
        from . import scout_inline
        static = scout_inline.evaluate(dev, image, image.rows, root/"tree", out, units, check)
        for name, proof in static["results"].items():
            if proof["status"] == "agree":
                row = image.validate(name, proof["stock"])
                require(proof["repeated_builds"] == 2 and proof["comparison"]["status"] == "agree"
                        and proof["size"] == row["size"], "unverified static definition")
                credit(row, "object-verified", proof["source"], "inline-static")
        control_files["inline-static.json"] = json.dumps(static, sort_keys=True, indent=2)+"\n"
    # Only controls validated above may supply stock diagnostic filenames.
    for trial in dev.raw.get("corpus", {}).get("inline_controls", {}).get(run, []):
        from . import inline_paths
        require(trial != run and trial in pointers and inline, "missing inline or linked control")
        path = linked.location(dev, trial)/"linked.json"
        checked_file(path, inputs[trial+"/linked.json"])
        paths = json.loads(path.read_bytes())["diagnostic_paths"]
        results = inline_paths.evaluate(dev, image, root/"tree", out, inline, units, paths, check)
        for name, evidence in results.items():
            if evidence["status"] == "agree":
                row = image.validate(name, evidence["stock"])
                credit(row, "object-verified", evidence["source"], "inline-filename/"+trial)
        control_files["inline-control-"+trial+".json"] = json.dumps(results, sort_keys=True, indent=2)+"\n"
    branch_summary = {}
    if pins := dev.raw.get("corpus", {}).get("branch_trials", {}).get(run):
        from . import corpus_branches
        for trial, pin in pins.items():
            require(trial in pointers, "branch trial requires a paired Kbuild inventory")
            suffix = "" if trial == run else "-"+trial
            inventory = control_files["objects"+suffix+".tsv"] if suffix else tsv(units)
            candidates = (csv.DictReader(io.StringIO(control_files["functions"+suffix+".tsv"]), delimiter="\t")
                          if suffix else image.rows.values())
            report = corpus_branches.probe(dev, trial, pin, image, inventory, candidates)
            for symbol, item in report["agreements"].items():
                row = image.validate(symbol, item["stock"])
                credit(row, "object-verified", item["source"], "branch-sections/"+trial)
            branch_summary[trial] = len(report["agreements"])
            control_files["branches-"+trial+".json"] = json.dumps(report, sort_keys=True, indent=2)+"\n"
    if dev.raw.get("corpus", {}).get("control_evidence"):
        from . import control_evidence
        control_evidence.merge(dev, run, image, inputs)
    callbacks, callback_targets, open_callbacks = callback_rows(image, pointers)
    builtin = list(image.rows.values())
    modules, experiments, module_inputs = module_job()
    inputs.update(module_inputs)
    builds = [(path, d) for trial in experiments.values() for path, d in trial["comparisons"].items()]
    paired = {path: d for path, d in builds if d["primary"]}
    multiplicity = Counter(path for path, _ in builds)
    alternatives = [dict(image=path, trial=d["trial"], verified=d["counts"].get("agree", 0),
                         added=d["added"], status=d["module"]["status"], primary=d["primary"])
                    for path, d in builds if multiplicity[path] > 1]
    alternatives.sort(key=lambda r: (r["image"], not r["primary"], -r["verified"], r["trial"]))
    rows = builtin + modules
    for row in rows:
        row["area"] = row["area"] or area(row)
    runs = gaps(builtin)
    metadata = [row for row in builtin if row["section"] == "likely-init-data"]
    absent_data = sum(row["donor"] == "absent" for row in metadata)
    candidates_count = sum(g["remaining"] for g in runs)
    by_module = rollup(modules, "image")
    for group in by_module:
        verdict = paired.get(group["image"], {}).get("module", {})
        group.update(module_status=verdict.get("status", "unpaired"), version_differences=verdict.get("versions", ""))
    retried = len({proof["symbol"] for proof in references})
    adjacent = len({r["symbol"] for r in references if r.get("next_object")})
    terminal = len({r["symbol"] for r in references if r.get("next_distance")})
    repeated = len({r["symbol"] for r in references if r.get("neighbor_pair")})
    owners = len({r["symbol"] for r in references if r.get("owner_interval")})
    entries = len({r["symbol"] for r in references if r.get("callback_entry")})
    private = len({r["symbol"] for r in references if r.get("constant")})
    table_callers = {(path, f["section"], f["section_offset"]) for path, d in builds
                     for f in d["functions"] if f.get("tables") and f["status"] == "agree"}
    jump_callers = {(path, f["section"], f["section_offset"]) for path, d in builds
                    for f in d["functions"] if f["status"] == "agree"
                    and any("landing" in entry for entry in f.get("moved", []))}
    private_bodies = {(path, f["section"], f["section_offset"]) for path, d in builds
                      for f in d["functions"] if f.get("private") and f["status"] == "agree"}
    filters = [
        "Built-ins use classic ARM kallsyms T/t/W/w through the next distinct symbol. These spans may include "
        "assembly, labels, padding or data. Modules use defined ELF STT_FUNC entries, including zero sizes as unbounded.",
        f"{len(metadata):,} provisional likely-init-data entries stay in the census and are excluded only from "
        "gap ranking. This flag requires ordered linker anchors and no candidate C object between "
        "__arch_info_begin and __initramfs_size, including setup, events and initcall tables.",
        "Stripped or unnamed functions and inlined operations have no independent denominator. "
        "This measures visible body coverage. It cannot establish complete drivers, data, hardware behavior or bootability.",
        f"The direct scan covers {len(units):,} in-tree C files compiled with the trial wrapper. "
        f"{sum(skipped.values()):,} other command files are outside this scan, including assembly, generated and host code. "
        "The first pass requires unique bounded stock and linked names, one candidate and full matches against both images "
        "using the A32 relocation checker. No size, subsystem or complexity threshold applies.",
        f"{len(image.nested_bodies):,} primary callers used private table children. Each child requires "
        "a verified repeated callback, a unique relocated read-only object or an exact unrelocated input "
        "interval bound by independent named anchors in both images. See nested.json and the controls.",
        f"{len(image.repeated_bodies):,} repeated local names in the primary run were resolved using ELF ownership "
        "and the complete text sequence between two unique names. Later rounds use verified callbacks from earlier rounds in the same object. Both bodies must match in full. "
        "See repeated.json and corresponding control files for all offsets, sources and local references.",
        f"{retried:,} direct agreements required local address resolution. locals.tsv lists each target. "
        "Named targets require independent bounds in both images. regions.json records "
        "the linker bounds and vmlinux sections checked against Image. Initialized data must "
        "also agree in full, including pointers. A callback address does not verify the callback body.",
        f"{adjacent:,} callers required adjacent named objects to establish the difference between object size "
        f"and symbol spacing. {private:,} callers required read-only objects located uniquely by relocated bytes "
        "or independently placed by two or more input anchors and a complete literal interval. Named objects "
        "use ELF sizes. No credit extends beyond those sizes. The search uses no address from the calling code. "
        "See locals.tsv for the evidence.",
        "Trial areas use configured driver groups. sections.json records separate builds with "
        "-ffunction-sections. Changed instructions must branch to the same named entry in the object and stock. "
        "For unresolved callback pointers, both objects must have identical caller instructions and identify "
        "the same unique function entry. Every caller must pass the full stock comparison. These object-only "
        "results give no credit to the implementation of a callback.",
        "inline.json records optional probes of absent names found in compiled donor C files. Compiler "
        "inline remarks are leads only. A separate emitted function must reproduce twice and match stock. Optional inline-control reports repeat the check with an independently verified diagnostic path.",
        f"{terminal:,} primary callers required proof at the end of an input section. next_distance and "
        "next_size describe the following output object. Its identity and spacing must agree in both "
        "images. The gap must be zero in both initialized images or belong to verified NOBITS storage. "
        f"{repeated:,} primary callers needed a repeated private label resolved by an adjacent, unique "
        "object in the same input section. neighbor_pair records both independent addresses. These "
        "counts can overlap. All callers must still agree in full.",
        f"{owners:,} primary callers needed source ownership and two unique neighboring data anchors. "
        f"{entries:,} needed an independent check of a local function entry. See owner_interval and "
        "callback_entry in locals.tsv. The latter verifies only the pointer destination. callbacks.tsv "
        "records each run separately and referenced_by lists distinct verified callers of local function "
        "pointers. The inventory does not infer indirect calls from those pointers.",
        f"{len(covered):,} C units have direct agreements for all emitted functions. See covered.tsv. "
        "These files can leave the initial body search. Their tables, inline callers and registration still need review.",
        "Pinned linked artifacts and donor C inputs are checked. The broad object inventory is hashed on this run "
        "and checked on subsequent checks. This scan does not rebuild the donor.",
        "module-trials.json binds paired external modules to ordered C units and two identical clean builds. "
        "Verified module bodies require matching A32 code, relocations, local targets and source ownership. "
        "Module ABI, dependencies, metadata, loadability and signing remain separate.",
        f"{len(table_callers):,} module locations have evidence from relocated data tables. Each referenced "
        "table graph must match throughout, including scalar contents, nested objects and callback destinations.",
        f"{len(jump_callers):,} module locations include moved jump tables with relocations on the destination "
        "instructions. Each case needs the same internal offset, A32 code mapping and a separate operand check.",
        f"{len(private_bodies):,} verified module bodies share names with other functions. See private_symbols "
        "for ELF neighbors, source files and section offsets. A qualified name alone earns no body credit.",
        "Linked status includes direct matches and specialized linked reports. Object-only status covers kernel-header "
        "and source trials. Isolated status covers standalone generated C. Existing report evidence is imported "
        "with stock and artifact digest checks. Compiler calibration, names, raw equality, ABI and replay alone earn no credit.",
    ]
    for name in dev.raw.get("corpus", {}).get("control_evidence", []):
        if dev.raw["control_evidence"][name]["method"] == "syscall-pairs":
            matched = sum(row["evidence"] == "control-evidence/"+name for row in builtin)
            filters.append(f"{matched:,} ARM syscall addresses have a registered SyS_ and sys_ pair. "
                           "Each is counted once after complete comparisons in two linked builds. "
                           "Raw control reports retain their original ambiguous verdicts.")
    columns = FIELDS + (["linked_gain"] if controls else []) + ["referenced_by"]
    files = {"functions.tsv": tsv(rows, columns), "areas.tsv": tsv(rollup(rows, "area")),
             "callbacks.tsv": tsv(callbacks, CALLBACK_FIELDS),
             "nested.json": json.dumps(image.nested_bodies, sort_keys=True, indent=2)+"\n",
             "repeated.json": json.dumps(image.repeated_bodies, sort_keys=True, indent=2)+"\n",
             "sections.json": json.dumps(sections, indent=2, sort_keys=True)+"\n",
             "inline.json": json.dumps(inline, indent=2, sort_keys=True)+"\n",
             "covered.tsv": tsv([{k: unit[k] for k in ("source", "object", "verified", "run")} for unit in covered],
                                ["source", "object", "verified", "run"]),
             "modules.tsv": tsv(by_module, [*rollup(builtin, "image")[0], "module_status", "version_differences"]),
             "module-trials.json": json.dumps(experiments, indent=2, sort_keys=True)+"\n",
             "gaps.tsv": tsv(runs, GAP_FIELDS), "objects.tsv": tsv(units),
             "regions.json": json.dumps(dict(output=output, regions=regions), indent=2, sort_keys=True)+"\n",
             "locals.tsv": tsv(references, LOCAL_FIELDS), **control_files}
    summary = dict(device=dev.name, run=run, revision=manifest["revision"], stock_sha256=manifest["stock_sha256"],
                   linked_sha256=sha256(data).hexdigest(), inputs=inputs, filters=filters,
                   builtin=counts(builtin), module=counts(modules), overall=counts(rows), branch_trials=branch_summary,
                   module_count=len(by_module), paired_modules=len(paired), c_units=len(units),
                   paired_locations=sum(g["total"] for g in by_module if g["image"] in paired),
                   paired_verified=sum(g["verified"] for g in by_module if g["image"] in paired),
                   module_warnings=list(module_diagnostics(experiments)), alternate_modules=alternatives,
                   skipped_commands=skipped, local_matches=retried, linked_controls=controls,
                   adjacent_callers=adjacent, constant_callers=private, module_table_callers=len(table_callers),
                   module_jump_callers=len(jump_callers),
                   module_private_bodies=len(private_bodies),
                   terminal_callers=terminal, repeated_callers=repeated,
                   owner_callers=owners, entry_callers=entries,
                   callback_targets=callback_targets, open_callbacks=open_callbacks,
                   covered_units=len(covered), covered_bodies=sum(unit["verified"] for unit in covered),
                   absent_remaining=candidates_count+absent_data, absent_candidates=candidates_count,
                   absent_likely_data=absent_data, likely_init_data=len(metadata), metadata_anchors=anchors,
                   unresolved_remaining=sum(r["object_status"] == "unresolved/unresolved" and
                                            r["status"] not in LEVELS for r in builtin),
                   reports={k: sha256(v.encode()).hexdigest() for k, v in files.items()})
    files["summary.md"] = markdown(summary, runs, by_module)
    files["summary.json"] = json.dumps(summary, indent=2, sort_keys=True)+"\n"
    folder = dev.reports/"corpus"/run
    if not check:
        preserve(folder, summary, rows)
    save(folder if destination is None else destination, files, check)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-d", "--device", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    try:
        summary = run(Device(args.device), args.run, args.check)["overall"]
    except (ConfigError, OSError, ValueError, KeyError) as exc:
        parser.error(str(exc))
    print(f"{summary['verified']:,} verified of {summary['total']:,} visible locations, "
          f"{summary['remaining']:,} remaining")


if __name__ == "__main__":
    main()

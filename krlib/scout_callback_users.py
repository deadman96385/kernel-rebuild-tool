"""Corroborate A32 callers of previously proved, repeated local callback bodies."""
from collections import ChainMap, Counter, defaultdict
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import struct

from . import corpus_data, corpus_delta, corpus_diagnostics, corpus_extents, corpus_locals
from . import corpus_owners, corpus_profile as cp, corpus_repeated, driver, kernel_trial, linked, native, stock
from .elfmod import Module
from .workspace import identifier

SIDES = ("stock", "linked")


def digest(data):
    return sha256(data).hexdigest()


def fingerprint(matches):
    identities = sorted((m["source"], name, m["stock"]["size"], tuple(sorted(m["callbacks"])))
                        for name, m in matches.items())
    return digest(json.dumps(identities).encode())


def valid_prior(source, key, entries, records, direct, images, pending):
    """Only completed round-zero callbacks, never another provisional caller."""
    if key[:2] != (".text", 0) or key not in entries or len(records) != 1 or len(images) != 2:
        return
    name, size = entries[key]
    record, = records
    if (record["source"] != source or record["symbol"] != name or record["owner"] != Path(source).name
            or record["round"] != 0 or key[2] != record["input_offset"] or name in pending
            or key[2] < 0 or key[2] % 4 or size < 4 or size % 4):
        return
    previous = direct.get(record["stock"]["offset"])
    if (not previous or previous["status"] != "linked-verified" or previous["object_status"] != "agree/agree"
            or previous["evidence"] != "kbuild-repeated" or previous["source"] != source
            or previous["symbol"] != name or previous["aliases"] or int(previous["size"]) != size
            or int(previous["offset"]) != record["stock"]["offset"]):
        return
    for tag, im in zip(SIDES, images):
        span = record[tag]
        pos = span["offset"]
        site = im.rows.get(pos)
        if (span["size"] != size or pos % 4 or not 0 <= pos < pos+size <= len(im.data)
                or digest(im.data[pos:pos+size]) != span["sha256"] or not site
                or site["symbol"] != name or site["aliases"] or site["size"] != size
                or site["status"] != "ambiguous" or im.origin+pos not in im.addresses.get(name, ())
                or im.repeated_sites.get((name, im.origin+pos)) != ("t", size)
                or pending.intersection(span["checked_targets"])):
            return
    return record


def targets(body):
    return {v[0] for (_, kind), v in body[1].items() if kind in (43, 44) and len(v) == 1
            and (v[0][0].startswith(".") or v[0][0] in corpus_data.REGIONS)}


def verify(source, name, body, images, entries, ordinary, callbacks):
    """Replace exact .text starts under private names, then try every alternative."""
    bases, private, details = ordinary
    additions = {}
    sites = targets(body)
    for key in sorted(sites-bases.keys()):
        if key not in callbacks:
            continue
        record = callbacks[key]
        symbol = record["symbol"]
        if (key != (".text", 0, record["input_offset"]) or record["source"] != source or symbol == name
                or entries.get(key) != (symbol, record["stock"]["size"]) or record["round"] != 0
                or record["owner"] != Path(source).name or record["linked"]["size"] != record["stock"]["size"]):
            return "invalid-callback", None
        additions[key] = (f"\0callback-user:{source}:{key[2]}:{symbol}", entries[key][1])
    if not additions:
        return ("no-new-callback" if any(k[0] == ".text" for k in sites) else "no-text-reference"), None
    used_offsets = set()
    for (pos, kind), refs in body[1].items():
        if len(refs) != 1 or pos < 0 or pos % 4 or pos+4 > len(body[0]) or pos in used_offsets:
            return "bad-relocation", None
        used_offsets.add(pos)
        if refs[0] in additions:
            word, = struct.unpack_from("<I", body[0], pos)
            if word >> 28 == 15 or word & 0x0ff00000 != {43: 0x03000000, 44: 0x03400000}.get(kind):
                return "bad-callback-operand", None
    original, previous = corpus_locals.rewrite(body, bases)
    converted, used = corpus_locals.rewrite(body, bases | additions)
    if used != previous | additions.keys() or len(images) != 2:
        return "missing-rewrite", None
    labels = {bases[k][0] for k in previous}
    tokens = {t[0] for t in additions.values()}
    external = {r[1] for vs in body[1].values() for r in vs if r[0] in ("external", "function")}
    if labels & tokens or len(labels) != len(previous) or tokens & external:
        return "name-collision", None
    result = {}
    for tag, im in zip(SIDES, images):
        local = {n: private[tag][n] for n in labels if n in private[tag]}
        if (external.intersection(local) or any(n in im.addresses or n in private[tag] for n in tokens)
                or any(len(v) != 1 or (n in im.addresses and im.addresses[n] != v) for n, v in local.items())):
            return "shadowed-reference", None
        addresses = ChainMap(local, im.addresses)
        if im.compare(name, original, addresses) != "unresolved":
            return "not-unresolved", None
        mapping = {token: {im.origin+callbacks[k][tag]["offset"]} for k, (token, _) in additions.items()}
        scoped = addresses.new_child(mapping)
        span = im.spans[name]
        check = driver.compare_body(im.data, im.origin, span, converted, scoped)
        if check["status"] != "agree":
            return tag+"-"+check["status"], None
        if not (labels | tokens) <= set(check["checked_targets"]):
            return "unchecked-reference", None
        alternatives, interior = 0, 0
        for k, (token, size) in additions.items():
            chosen, = mapping[token]
            candidates = im.addresses.get(callbacks[k]["symbol"], set())
            if len(candidates) < 2 or chosen not in candidates:
                return "not-repeated", None
            wrong = sorted(candidates-{chosen})
            # Four-byte return stubs have no second A32 instruction.
            for address in [*wrong, chosen+(4 if size > 4 else 2)]:
                bad = driver.compare_body(im.data, im.origin, span, converted, scoped.new_child({token: {address}}))
                if bad.get("status") != "target-diff" or bad.get("target") != token:
                    return "failed-negative-control", None
            alternatives += len(wrong)
            interior += 1
        result[tag] = dict(span, checked_targets=check["checked_targets"], alternatives=alternatives,
                           interior=interior)
    locals_used = [dict(location=k, target=entries[k][0], size=entries[k][1], proof=details.get(k))
                   for k in sorted(previous)]
    calls = {callbacks[k]["symbol"]: callbacks[k] for k in sorted(additions)}
    if len(calls) != len(additions):
        return "ambiguous-callback", None
    return "agree", dict(source=source, callbacks=calls, locals=locals_used, **result)


def read_unit(unit, tree, out):
    """Authenticate a direct-inventory unit before interpreting its relocations."""
    source = unit["source"]
    path = out/native.relative(unit["object"])
    src = tree/native.relative(source)
    cp.checked_file(src, unit["source_sha256"])
    cp.checked_file(path, unit["object_sha256"])
    cmd = path.with_name("."+path.name+".cmd")
    corpus_diagnostics.arguments(cmd.read_bytes(), unit["command_sha256"], src, path.relative_to(out))
    module = Module(path, named_arm_calls=True)
    cp.require(digest(json.dumps(sorted(module.functions)).encode()) == unit["emitted_sha256"],
               "emitted symbol inventory differs")
    entries, claims = kernel_trial.layout(path), corpus_owners.inputs(path)
    cp.require(isinstance(claims, corpus_owners.Claims), "missing ARM source ownership")
    bodies = defaultdict(list)
    for (_, symbol), body in module.bodies().items():
        bodies[symbol].append(body)
    return path, module, entries, claims, bodies


def inspect(unit, rows, records, direct, tree, out, images, regions, layout, literals):
    source = unit["source"]
    path, module, entries, claims, bodies = read_unit(unit, tree, out)
    jobs, needed = {}, set()
    for row in rows:
        name = row["symbol"]
        opts = bodies[name]
        if (len(opts) != 1 or not opts[0] or name in jobs
                or images[0].spans.get(name, {}).get("offset") != int(row["offset"])
                or any(im.spans.get(name, {}).get("size") != int(row["size"]) for im in images)):
            yield name, "unproved-caller", None
            continue
        jobs[name] = opts[0]
        needed.update(targets(opts[0]))
    ordinary = corpus_locals.resolve(path, entries, needed, *images, [im.bases for im in images],
                                     regions, layout, function_literals=literals)
    previous = {}
    for key in sorted(needed.intersection(entries)-ordinary[0].keys()):
        symbol, size = entries[key]
        record = valid_prior(source, key, entries, records.get((source, symbol), ()), direct, images, set(jobs))
        if not record:
            continue
        owner = corpus_repeated.owner_proof(module, entries, claims, layout, record["owner"], symbol,
                                            images[1].origin+record["linked"]["offset"], size)
        if (not owner or any(json.dumps(v) != json.dumps(record.get(k)) for k, v in owner.items())
                or len(bodies[symbol]) != 1 or not bodies[symbol][0] or len(bodies[symbol][0][0]) != size):
            continue
        previous[key] = record
    # Reproduce the earlier callbacks directly, without making any of the newly
    # proposed caller or callback bindings available to these comparisons.
    prior_keys = {k for r in previous.values() for k in targets(bodies[r["symbol"]][0])}
    prior_bases, prior_private = {}, dict(stock={}, linked={})
    if prior_keys:
        prior_bases, prior_private, _ = corpus_locals.resolve(path, entries, prior_keys, *images,
                                                             [im.bases for im in images], regions, layout)
    for key, record in list(previous.items()):
        revised, used = corpus_locals.rewrite(bodies[record["symbol"]][0], prior_bases)
        for tag, im in zip(SIDES, images):
            addresses = ChainMap({prior_bases[k][0]: prior_private[tag][prior_bases[k][0]]
                                  for k in used if prior_bases[k][0] in prior_private[tag]}, im.addresses)
            verified = driver.compare_body(im.data, im.origin, record[tag], revised, addresses)
            if verified["status"] != "agree" or verified["checked_targets"] != record[tag]["checked_targets"]:
                del previous[key]
                break
    for name, body in jobs.items():
        verdict, result = verify(source, name, body, images, entries, ordinary, previous)
        yield name, verdict, result


def load_control(dev, primary, checkpoint, control, sources, *, callbacks=False):
    """Pin two images, inputs and open direct-inventory callers for a scoped replay."""
    primary, control = identifier(primary), identifier(control)
    folder, _ = corpus_delta.basis(dev, primary, checkpoint)
    raw, meta, census = corpus_delta.read(folder)
    cp.require(dev.arch == "arm" and dev.name == meta["device"] and primary == meta["run"]
               and control in {r["run"] for r in meta["linked_controls"]}, "invalid direct census")
    pins = dict(summary=digest(raw["summary.json"]), stock=meta["stock_sha256"],
                inventory=meta["reports"]["functions.tsv"], manifest=meta["inputs"][control+"/linked.json"],
                vmlinux=meta["inputs"][control+"/vmlinux"])

    def table(kind, ext="tsv"):
        name = f"{kind}-{control}.{ext}"
        blob = (dev.reports/"corpus"/primary/name).read_bytes()
        pins[kind] = meta["reports"][name]
        cp.require(digest(blob) == pins[kind], f"changed direct inventory {name}")
        return json.loads(blob) if ext == "json" else csv.DictReader(io.StringIO(blob.decode()), delimiter="\t")

    sources = sorted({native.relative(s) for s in sources})
    records, units, jobs = defaultdict(list), {}, defaultdict(list)
    if callbacks:
        for r in table("repeated", "json"):
            if r["source"] in sources:
                records[r["source"], r["symbol"]].append(r)
    for unit in table("objects"):
        src = unit["source"]
        if src in sources:
            cp.require(src not in units, "multiple objects for one source")
            units[src] = unit
    cp.require(units and len(units) == len(sources) == len({u["object"] for u in units.values()}),
               "missing or reused object")
    direct = {}
    for row in table("functions"):
        site = tuple(row[k] for k in corpus_delta.IDENTITY[:4])
        if site[:3] != ("builtin", "kernel", "kallsyms") or row["source"] not in units:
            continue
        pos = int(row["offset"])
        cp.require(pos not in direct, "duplicate direct address")
        direct[pos] = row
        if row["status"] == "open" and not row["aliases"] and row["object_status"] == "unresolved/unresolved":
            base = census.get(site)
            cp.require(base and all(row[k] == base[k] for k in corpus_delta.IDENTITY), "wrong stock caller")
            if base["status"] == "open":
                jobs[row["source"]].append(row)
    root = linked.location(dev, control)
    out = root/"out/kernel"
    cp.checked_file(dev.stock_kernel, pins["stock"])
    cp.checked_file(root/"linked.json", pins["manifest"])
    cp.checked_file(out/"vmlinux", pins["vmlinux"])
    manifest = json.loads((root/"linked.json").read_bytes())
    image = "arch/arm/boot/Image"
    link = (out/image).read_bytes()
    pins["image"] = digest(link)
    cp.require(manifest["stock_sha256"] == pins["stock"] and manifest["artifacts"]["vmlinux"] == pins["vmlinux"]
               and manifest["artifacts"][image] == pins["image"], "wrong linked artifacts")
    images = cp.Image(stock.kernel_bytes(dev.stock_kernel)), cp.Image(link)
    layout = corpus_extents.symbols(out/"vmlinux")
    regions = corpus_data.regions(*images, corpus_data.projections(out/"vmlinux", images[1]))
    if window := corpus_extents.bss_window(images, layout):
        regions[".bss"] = window
    context = dict(tree=root/"tree", out=out, images=images, regions=regions, layout=layout,
                   literals="external_compiler" in manifest)
    if callbacks:
        context.update(records=records, direct=direct)
    return pins, units, jobs, context


def run(dev, primary, checkpoint, control, sources):
    pins, units, jobs, context = load_control(dev, primary, checkpoint, control, sources, callbacks=True)
    matches, rejected, outside = {}, {}, []
    for source, rows in sorted(jobs.items()):
        for name, verdict, result in inspect(units[source], rows, **context):
            cp.require(name not in matches and name not in rejected and name not in outside, "reused caller")
            if result:
                matches[name] = result
            elif verdict == "no-text-reference":
                outside.append(name)
            else:
                rejected[name] = verdict
    cp.require(len(matches) == len({m["stock"]["offset"] for m in matches.values()}), "duplicate stock caller")
    return dict(primary=primary, checkpoint=checkpoint, control=control, inputs=pins, units=units,
                matches=matches, fingerprint=fingerprint(matches), unresolved=rejected, outside=sorted(outside),
                bytes=sum(m["stock"]["size"] for m in matches.values()),
                references=sum(len(m["callbacks"]) for m in matches.values()),
                alternatives=sum(m[k]["alternatives"] for m in matches.values() for k in SIDES),
                interior=sum(m[k]["interior"] for m in matches.values() for k in SIDES))


def paired(reports, expected):
    """Require the complete expected set and identical stock witnesses in both controls."""
    cp.require(len(reports) == 2, "need two callback controls")
    a, b = reports
    cp.require(a["control"] != b["control"]
               and all(a[k] == b[k] for k in ("primary", "checkpoint"))
               and all(a["inputs"][k] == b["inputs"][k] for k in ("stock", "summary", "inventory"))
               and all(a["inputs"][k] != b["inputs"][k] for k in ("manifest", "vmlinux", "image", "objects"))
               and a["matches"] and a["matches"].keys() == b["matches"].keys()
               and all(fingerprint(r["matches"]) == r["fingerprint"] == expected for r in reports),
               "different or incomplete callback evidence")
    results, seen = {}, set()
    for name in sorted(a["matches"]):
        x, y = (r["matches"][name] for r in reports)
        source, span = x["source"], x["stock"]
        first, second = (r["units"][source] for r in reports)
        cp.require(y["source"] == source and y["stock"] == span and span["offset"] not in seen
                   and all(first[k] == second[k] for k in ("source", "object", "source_sha256"))
                   and first["source"] == source
                   and all(first[k] != second[k] for k in ("object_sha256", "command_sha256"))
                   and x["callbacks"] and x["callbacks"].keys() == y["callbacks"].keys(),
                   f"independent callback controls disagree on {name}")
        for symbol, left in x["callbacks"].items():
            right = y["callbacks"][symbol]
            cp.require(symbol not in a["matches"] and left["symbol"] == symbol and left["source"] == source
                       and left["round"] == 0 and left["owner"] == Path(source).name
                       and all(left[k] == right[k] for k in ("stock", "owner", "round", "source", "symbol")),
                       f"prior callback differs for {symbol}")
        seen.add(span["offset"])
        results[name] = dict(source=source, stock=span)
    return results


def replay(dev, spec, inputs, attachments):
    reports = []
    for control in spec["controls"]:
        report = run(dev, spec["primary"], spec["checkpoint"], control, spec["sources"])
        filename = f"callback-users-{control}.json"
        attachments[filename] = json.dumps(report, sort_keys=True, indent=2)+"\n"
        inputs[filename] = digest(attachments[filename].encode())
        reports.append(report)
    return paired(reports, spec["fingerprint"])

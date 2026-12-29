"""Check ARM calls to global functions that share their spelling with local functions."""
from collections import ChainMap, Counter
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile

from . import corpus_locals, corpus_profile as cp, corpus_repeated, driver, scout_scalars
from .scout_callback_users import SIDES, digest, load_control, read_unit, targets
from .scout_definitions import definitions


def global_site(image, table, name):
    """Retain kallsyms case. Never choose from repeated addresses by caller bytes."""
    sites = [(x, k) for x, k, n in table if n == name]
    if (len(sites) < 2 or Counter(k for _, k in sites) != {"T": 1, "t": len(sites)-1}
            or len(image.addresses[name]) != len(sites)):
        return
    for pos, kind in sites:
        row = image.rows.get(pos)
        if (not row or row["symbol"] != name or row["aliases"] or row["status"] != "ambiguous"
                or pos % 4 or row["size"] % 4 or not 0 <= pos < pos+row["size"] <= len(image.data)
                or image.repeated_sites.get((name, image.origin+pos)) != ("t", row["size"])):
            return
    return next(x for x, k in sites if k == "T")


def branch_imports(path, site, body, names):
    """Require actual undefined global ELF references with no interior addend."""
    refs = {}
    for (pos, kind), options in body[1].items():
        for ref in options:
            if ref[0] not in ("function", "external") or ref[1] not in names:
                continue
            if (ref != ("external", ref[1], -8) or kind not in (28, 29)
                    or len(options) != 1 or pos in refs or pos % 4 or not 0 <= pos <= site["size"]-4):
                return
            refs[pos] = (kind, ref[1])
    if not refs:
        return
    observed = {}
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        for section in elf.iter_sections():
            if section["sh_type"] != "SHT_REL" or elf.get_section(section["sh_info"]).name != site["section"]:
                continue
            symbols = elf.get_section(section["sh_link"])
            for rel in section.iter_relocations():
                pos = rel["r_offset"]-site["offset"]
                if pos not in refs:
                    continue
                sym = symbols.get_symbol(rel["r_info_sym"])
                if (pos in observed or sym["st_shndx"] != "SHN_UNDEF" or sym["st_value"] or sym["st_size"]
                        or sym["st_info"]["bind"] != "STB_GLOBAL" or sym["st_other"]["visibility"] != "STV_DEFAULT"
                        or sym["st_info"]["type"] not in ("STT_NOTYPE", "STT_FUNC")):
                    return
                observed[pos] = (rel["r_info_type"], sym.name)
    if observed == refs:
        return sorted((pos, kind, n) for pos, (kind, n) in refs.items())


def compare(name, unit, body, spans, ctx, imports=(), providers=None):
    path, _, entries, _, _ = unit
    images = ctx["images"]
    bases, private, details = corpus_locals.resolve(path, entries, targets(body), *images,
                                                    [i.bases for i in images], ctx["regions"], ctx["layout"],
                                                    function_literals=ctx["literals"])
    fresh, used = corpus_locals.rewrite(body, bases)
    names = {bases[k][0] for k in used}
    external = {t[1] for ops in body[1].values() for t in ops if t[0] in ("external", "function")}
    required = Counter(n for _, _, n in imports)
    result = dict(locals=[(k, bases[k], details.get(k)) for k in sorted(used)], imports=imports)
    for side, im, row in zip(SIDES, images, spans):
        local = {n: private[side][n] for n in names if n in private[side]}
        if (len(names) != len(used) or external.intersection(local)
                or any(len(a) != 1 or n in im.addresses and a != im.addresses[n] for n, a in local.items())):
            return
        addresses = ChainMap(local, im.addresses)
        if imports:
            if driver.compare_body(im.data, im.origin, row, fresh, addresses)["status"] != "unresolved":
                return
            addresses = addresses.new_child({n: {im.origin+providers[n][side]["offset"]} for n in required})
        check = driver.compare_body(im.data, im.origin, row, fresh, addresses)
        if (check["status"] != "agree" or required-Counter(check["checked_targets"])
                or not names.issubset(check["checked_targets"])):
            return
        negatives = []
        for target in sorted(required):
            addr, = addresses[target]
            alternatives = (im.addresses[target]-{addr}) | {addr+4}
            for wrong in sorted(alternatives):
                bad = driver.compare_body(im.data, im.origin, row, fresh, addresses.new_child({target: {wrong}}))
                if bad["status"] != "target-diff" or bad.get("target") != target:
                    return
                negatives.append((target, wrong))
        off, size = row["offset"], row["size"]
        result[side] = dict(offset=off, size=size, sha256=digest(im.data[off:off+size]),
                            checked_targets=check["checked_targets"], rejected=negatives)
    return result


def run(dev, spec, control):
    sources = set(spec["providers"].values()) | set(spec["users"].values())
    pins, units, jobs, ctx = load_control(dev, spec["primary"], spec["checkpoint"], control, sources)
    loaded = {src: read_unit(u, ctx["tree"], ctx["out"]) for src, u in units.items()}
    images, layout = ctx["images"], ctx["layout"]
    tables = [cp.builtins.symbol_table(im.data)[1] for im in images]
    pairs = {a["offset"]: (b["offset"], proof) for a, b, proof in corpus_repeated.pairs(*images)}
    matches = {}
    for name, source in sorted(spec["providers"].items()):
        offsets = [global_site(im, table, name) for im, table in zip(images, tables)]
        cp.require(None not in offsets and offsets[0] in pairs and pairs[offsets[0]][0] == offsets[1],
                   f"no unique global neighborhood for {name}")
        rows = [im.rows[x] for im, x in zip(images, offsets)]
        unit = loaded[source]
        path, module, entries, claims, bodies = unit
        defs = list(definitions(path.read_bytes(), {name}))
        cp.require(len(defs) == 1 and defs[0][1]["binding"] == 1, f"wrong global input for {name}")
        site = defs[0][1]
        sec, pos, size = site["section"], site["offset"], site["size"]
        key = sec, 0, pos
        addr = offsets[1]+images[1].origin
        cp.require(sec in (".text", ".init.text") and rows[0]["size"] == rows[1]["size"] == size
                   and entries.get(key) == (name, size) and claims.get(key) == (None, name, size)
                   and module.functions.get((sec, name)) == [(pos, size)] and len(bodies[name]) == 1
                   and bodies[name][0] and layout.functions.get((None, name)) == [(sec, addr, size)]
                   and layout.starts[sec, addr] == 1, f"global ownership differs for {name}")
        result = compare(name, unit, bodies[name][0], rows, ctx)
        cp.require(result, f"global body differs for {name}")
        matches[name] = dict(source=source, input=site, neighbors=pairs[offsets[0]][1], **result)
    for name, source in sorted(spec["users"].items()):
        unit = loaded[source]
        path, module, entries, claims, _ = unit
        rows = [r for r in jobs[source] if r["symbol"] == name]
        cp.require(len(rows) == 1 and name not in matches, f"wrong global caller {name}")
        job = scout_scalars.caller(name, rows[0], Path(source).name, images, entries, claims, layout,
                                   module, module.bodies())
        cp.require(job, f"unproved caller extent for {name}")
        site, body = job
        imports = branch_imports(path, site, body, spec["providers"])
        cp.require(imports, f"invalid global imports in {name}")
        result = compare(name, unit, body, [i.spans[name] for i in images], ctx, imports, matches)
        cp.require(result, f"caller differs for {name}")
        matches[name] = dict(source=source, input=site, **result)
    return dict(control=control, inputs=pins, matches=matches, units=units)


def replay(dev, spec, inputs, attachments):
    from .scout_sections import paired, signature
    reports = []
    for control in spec["controls"]:
        report = run(dev, spec, control)
        filename = f"globals-{control}.json"
        attachments[filename] = json.dumps(report, sort_keys=True, indent=2)+"\n"
        inputs[filename] = digest(attachments[filename].encode())
        reports.append(report)
    left, right = reports
    return paired(left, right, signature(left))

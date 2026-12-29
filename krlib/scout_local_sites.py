"""Resolve repeated local ARM entries by their ELF owner and both stock neighbors."""
from pathlib import Path
import json

from . import corpus_profile as cp, corpus_repeated, scout_owners
from .scout_callback_users import digest, load_control, read_unit
from .scout_global_calls import compare
from .scout_sections import paired, signature


def local_entry(unit, source, layout, address, name, size):
    """Decide ownership before comparing any candidate bytes."""
    _, module, entries, claims, bodies = unit
    owner = Path(source).name
    locations = [key for key, value in claims.items() if value[1] == name]
    if claims.files != {owner: 1} or len(locations) != 1 or len(bodies.get(name, ())) != 1:
        return
    key, = locations
    sec, which, off = key
    body, = bodies[name]
    if (which or sec not in (".text", ".init.text", ".exit.text") or off % 4 or off < 0
            or not size or size % 4 or not body or len(body[0]) != size or address % 4
            or entries.get(key) != (name, size) or claims[key] != (owner, name, size)
            or module.functions.get((sec, name)) != [(off, size)] or layout.starts[sec, address] != 1
            or (sec, address, size) not in layout.functions.get((owner, name), ())):
        return
    block = layout.file_blocks.get((sec, address))
    if not block or not 1 <= block <= layout.files[owner]:
        return
    positions = [pos for s, pos, _ in layout.functions[owner, name]
                 if layout.file_blocks.get((s, pos)) == block]
    if positions != [address]:
        return
    proof = dict(section=sec, offset=off, size=size, file=owner, block=block)
    if layout.files[owner] > 1:
        peers = scout_owners.peers(module, entries, layout, claims, owner, name)
        if (not peers or peers["block"] != block
                or sec == ".text" and peers["text_base"]+off != address):
            return
        proof["peers"] = {k: v for k, v in peers.items() if k != "text_base"}
    return proof, body


def run(dev, spec, control):
    pins, units, _, ctx = load_control(dev, spec["primary"], spec["checkpoint"], control, spec["sources"])
    images = ctx["images"]
    offsets = set(spec["offsets"])
    cp.require(offsets and len(offsets) == len(spec["offsets"]), "empty or repeated stock request")
    local = [{x for x, kind, _ in cp.builtins.symbol_table(im.data)[1] if kind == "t"} for im in images]
    loaded = {src: read_unit(u, ctx["tree"], ctx["out"]) for src, u in units.items()}
    results, used = {}, set()
    for a, b, neighbors in corpus_repeated.pairs(*images):
        pos = a["offset"]
        if (pos not in offsets or pos not in local[0] or b["offset"] not in local[1]
                or a["symbol"] != b["symbol"] or b["status"] != "ambiguous"):
            continue
        name = a["symbol"]
        addr = images[1].origin+b["offset"]
        owners = []
        for src, unit in loaded.items():
            if name not in unit[4]:
                continue
            found = local_entry(unit, src, ctx["layout"], addr, name, a["size"])
            if found:
                owners.append((src, *found))
        if len(owners) != 1:
            continue
        source, site, body = owners[0]
        result = compare(name, loaded[source], body, (a, b), ctx)
        if not result:
            continue
        identity = source, site["section"], site["offset"]
        cp.require(identity not in used and str(pos) not in results, "reused local input")
        used.add(identity)
        results[str(pos)] = dict(symbol=name, source=source, input=site, neighbors=neighbors, **result)
    return dict(control=control, inputs=pins, units=units, matches=results)


def replay(dev, spec, inputs, attachments):
    reports = []
    for control in spec["controls"]:
        report = run(dev, spec, control)
        cp.require(set(report["matches"]) == {str(x) for x in spec["offsets"]}, "missing local entries")
        filename = f"local-sites-{control}.json"
        attachments[filename] = json.dumps(report, sort_keys=True, indent=2)+"\n"
        inputs[filename] = digest(attachments[filename].encode())
        reports.append(report)
    left, right = reports
    return paired(left, right, signature(left))

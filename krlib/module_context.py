"""Bounded A32 call-site evidence for source recovery in relocatable modules."""
import csv
import json
import struct

from . import build, module_bodies, native
from .config import ConfigError
from .workspace import identifier


def immediate(word):
    value, rotation = word & 255, ((word >> 8) & 15)*2
    return ((value >> rotation) | (value << (32-rotation))) & 0xffffffff


def setup(code, refs, data, site):
    """Read the contiguous unconditional assignments immediately preceding a call.

    Report individual instructions only. A write alone does not establish that
    the callee uses a register or that the assignment executes on every path.
    """
    assigned = {}
    occupied = {p for p, _ in refs}
    for pos in range(site-4, max(-1, site-36), -4):
        if pos in data or pos in occupied:
            break
        word, = struct.unpack_from("<I", code, pos)
        reg = (word >> 12) & 15
        if reg > 3:
            break
        bits = word & 0xffff0000
        if bits == 0xe28d0000:
            source = dict(stack_address=immediate(word))
        elif bits == 0xe3a00000:
            source = dict(constant=immediate(word))
        elif word & 0xfff00ff0 == 0xe0800000 and word & 15 != 15 and (word >> 16) & 15 != 15:
            source = dict(add_registers=[(word >> 16) & 15, word & 15])
        elif word & 0xffff0ff0 == 0xe1a00000 and word & 15 != 15:
            source = dict(register=word & 15)
        else:
            break
        assigned.setdefault(reg, dict(offset=pos, register=reg, source=source))
    return [assigned[r] for r in sorted(assigned)]


def observe(index, key):
    """Extract direct, named ARM calls and referenced literal strings."""
    body = index.bodies.get(key)
    if not body or not index.named.get(key):
        return
    code, refs = body
    mapping = index.instructions(key)
    if mapping is None:
        return
    data = {p for p, tag in mapping if tag == "data"}
    calls = []
    strings = {}
    for (pos, kind), targets in sorted(index.named[key][1].items()):
        if len(targets) != 1:
            continue
        t = targets[0]
        if kind in (43, 44) and t[0] == "string" and pos not in data:
            strings.setdefault(t[1], []).append(pos)
        if kind not in (28, 29) or pos in data or t[0] not in ("function", "external") or t[2] != -8:
            continue
        word, = struct.unpack_from("<I", code, pos)
        if word >> 28 == 15 or (word >> 25) & 7 != 5:
            continue
        calls.append(dict(offset=pos, target=t[1], binding=t[0], link=bool(word & (1 << 24)),
                          assignments=setup(code, refs, data, pos)))
    stores = []
    # Stop at a direct branch, BX/BLX or literal pool. Report only
    # unconditional STR Rd,[SP,#imm] observations in the first 64 bytes.
    for pos in range(0, min(64, len(code)), 4):
        word, = struct.unpack_from("<I", code, pos)
        if pos in data or (word >> 25) & 7 == 5 or word & 0x0ffffff0 in (0x012fff10, 0x012fff30):
            break
        reg = (word >> 12) & 15
        if word & 0xffff0000 == 0xe58d0000 and reg <= 3:
            stores.append(dict(offset=pos, register=reg, stack_offset=word & 0xfff))
    return dict(section=key[0], symbol=key[1], size=len(code), calls=calls, stack_stores=stores,
                strings=[dict(value=s.decode("utf-8", "backslashreplace"), offsets=values)
                         for s, values in strings.items()])


def context(index, key):
    result = observe(index, key)
    if not result:
        raise ConfigError(f"unsupported or ambiguous ARM body {key}")
    callers = []
    for name, body in sorted(index.named.items()):
        if not body or not any(k in (28, 29) and t == (("function", key[1], -8),)
                               for (_, k), t in body[1].items()):
            continue
        info = observe(index, name)
        if info:
            callers.extend(dict(caller=name[1], section=name[0], **call) for call in info["calls"]
                           if call["binding"] == "function" and call["target"] == key[1])
    return dict(**result, callers=callers)


def run(dev, run, stem, symbol, check=False):
    run, stem, symbol = map(identifier, (run, stem, symbol))
    folder = dev.reports/"corpus"/run
    summary = json.loads((folder/"summary.json").read_bytes())
    path = folder/"module-trials.json"
    inventory = dev.reports/"modules.tsv"
    if (summary["run"] != run or build.digest(path) != summary["reports"][path.name]
            or build.digest(inventory) != summary["inputs"]["modules.tsv"]):
        raise ConfigError("changed module inventory or profile")
    with inventory.open() as stream:
        rows = [r for r in csv.DictReader(stream, delimiter="\t") if r["stem"] == stem]
    if len(rows) != 1:
        raise ConfigError(f"expected one module for {stem}")
    entry, = rows
    filename = native.relative(entry["file"])
    stock = dev.stock/filename
    if build.digest(stock) != entry["sha256"]:
        raise ConfigError("changed stock module")
    index = module_bodies.Index(stock, stem)
    keys = [k for k in index.bodies if k[1] == symbol]
    if len(keys) != 1:
        raise ConfigError("expected one section and symbol")
    key, = keys
    result = context(index, key)
    evidence = {}
    for trial, info in json.loads(path.read_bytes()).items():
        comparison = info["comparisons"].get(filename)
        if not comparison:
            continue
        candidates = [f for f in comparison["functions"] if (f["section"], f["symbol"]) == key]
        if len(candidates) != 1 or comparison["stock_sha256"] != entry["sha256"]:
            raise ConfigError(f"unbound comparison for {trial}")
        row, = candidates
        if index.module.functions[key] != [(row["section_offset"], result["size"])]:
            raise ConfigError("changed stock location")
        evidence[trial] = dict(revision=info["revision"], status=row["status"], sources=row["sources"],
                               module_sha256=comparison["trial_sha256"])
    if not evidence:
        raise ConfigError("expected paired module source evidence")
    record = dict(run=run, image=filename, stem=stem, stock_sha256=entry["sha256"],
                  observations=result, trials=evidence,
                  scope="Named A32 ELF calls and nearby writes only. No inferred prototype or verification credit.")
    dest = folder/"context"/stem/(symbol+".json")
    blob = (json.dumps(record, sort_keys=True, indent=2)+"\n").encode()
    if check:
        if not dest.is_file() or dest.read_bytes() != blob:
            raise ConfigError(f"module context replay differs from {dest}")
    else:
        build.put(dest, blob)
    return dest

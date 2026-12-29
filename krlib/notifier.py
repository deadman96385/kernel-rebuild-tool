"""Identify same-name A32 notifier callbacks by the registration data flow."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

from . import build, driver, kernel_trial, state_link
from .config import ConfigError
from .elfmod import Module


def require(condition, message):
    if not condition:
        raise ConfigError(message)


def branch(word, pc):
    return pc+8+4*((word & 0x7fffff)-(word & 0x800000))


def straight_line(words, first, last, refs=None):
    """No direct branch into the middle of the materialization and store."""
    for i, op in enumerate(words):
        if (op >> 25 & 7) != 5 or not first*4 < branch(op, i*4) <= last*4:
            continue
        # Module.bodies clears the branch immediate and records its REL addend separately.
        targets = (refs or {}).get((i*4, 28), ())
        if (op == 0xeb000000 and len(targets) == 1 and targets[0][0] in ("external", "function")
                and targets[0][2] == -8):
            continue
        return False
    return True


def trace(code, call):
    """MOVW, MOVT, pre-indexed STR, optional MOV into r0, and a direct B/BL."""
    require(len(code) % 4 == call % 4 == 0 and 12 <= call <= len(code)-4, "invalid notifier trace bounds")
    words = [w for w, in struct.iter_unpack("<I", code)]
    end = call//4
    require(words[end] >> 24 in (0xea, 0xeb), "expected an unconditional notifier call")
    store = end-1
    base = 0
    if words[store] & 0xfffffff0 == 0xe1a00000:
        base = words[store] & 15
        store -= 1
    require(store >= 2 and base < 13 and straight_line(words, store-2, end), "nonlinear notifier trace")
    lo, hi, write = words[store-2:store+1]
    reg = (lo >> 12) & 15
    require(reg < 13 and reg != base and lo >> 20 == 0xe30
            and hi & 0xfff0f000 == 0xe3400000 | (reg << 12)
            and write & 0xff7ff000 == 0xe5200000 | (base << 16) | (reg << 12),
            "notifier pointer does not reach registration argument")
    displacement = (write & 4095)*(1 if write & (1 << 23) else -1)
    require(displacement and displacement % 4 == 0, "unaligned notifier field")
    return dict(low=4*(store-2), high=4*(store-1), store=4*store, call=call,
                address=state_link.mov_imm(lo) | (state_link.mov_imm(hi) << 16),
                displacement=displacement, tail=words[end] >> 24 == 0xea)


def binding(path, name):
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        definitions = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                       if s.name == name and s["st_shndx"] != "SHN_UNDEF"]
        require(len(definitions) == 1, "expected one defined notifier callback")
        entry, = definitions
        bind = entry["st_info"]["bind"]
        require(bind in ("STB_LOCAL", "STB_GLOBAL") and entry["st_info"]["type"] == "STT_FUNC"
                and entry["st_size"] and elf.get_section(entry["st_shndx"]).name == ".text",
                "unexpected callback binding")
        return "t" if bind == "STB_LOCAL" else "T"


def stock_trace(data, origin, table, addresses, span, api, name, kind):
    start = span["offset"]
    code = data[start:start+span["size"]]
    require(len(code) == span["size"] and len(code) % 4 == 0 and len(addresses.get(api, ())) == 1
            and sum(p == start for p, _, _ in table) == 1, "unbounded notifier owner or API")
    calls = [i*4 for i, (op,) in enumerate(struct.iter_unpack("<I", code))
             if op >> 24 in (0xea, 0xeb) and addresses[api] == {branch(op, start+origin+i*4)}]
    require(len(calls) == 1, "expected one notifier registration")
    result = trace(code, calls[0])
    hits = [i for i, (pos, k, n) in enumerate(table)
            if n == name and k == kind and pos+origin == result["address"]]
    require(len(hits) == 1 and hits[0]+1 < len(table), "unexpected notifier address or symbol binding")
    i, = hits
    begin, end = table[i][0], table[i+1][0]
    require(0 <= begin < end <= len(data) and (begin | end) % 4 == 0
            and (not i or table[i-1][0] < begin), "aliased or unbounded notifier")
    return result, dict(offset=begin, size=end-begin, sha256=sha256(data[begin:end]).hexdigest())


def compiled(path, caller, name, api, separate_import):
    bodies = Module(path, named_arm_calls=True).bodies()
    require((".text", caller) in bodies and bodies[".text", caller], "missing notifier initializer")
    code, refs = bodies[".text", caller]
    calls = [p for (p, k), v in refs.items() if k in (28, 29) and v == (("external", api, -8),)]
    require(len(calls) == 1, "unexpected registration relocation count")
    proof = trace(code, calls[0])
    require(proof["address"] == 0 and (proof["call"], 29 if proof["tail"] else 28) in refs,
            "unexpected notifier addend or branch relocation")
    external = (("external", name, 0),)
    expected = external
    if not separate_import:
        entries = kernel_trial.layout(path)
        keys = [k for k, (n, _) in entries.items() if k[0] == ".text" and n == name]
        require(len(keys) == 1 and (".text", name) in bodies, "missing linked notifier")
        expected = (keys[0],)
    bound = dict(refs)
    for key in ((proof["low"], 43), (proof["high"], 44)):
        require(refs.get(key) == expected, "wrong notifier relocation")
        bound[key] = external
    return proof, (code, bound)


def resolve(cfg, objects, units, selected, data, origin, table, addresses):
    """Scope the unique address to this registration. Keep original ambiguity in the proof."""
    spec = cfg["notifier"]
    name, caller, api = (spec[k] for k in ("callback", "caller", "api"))
    require(selected.get(name) == {"reason": "ambiguous"} and "offset" in selected.get(caller, {}),
            "expected duplicate callback and unique notifier owner")
    owners = [[s for s, u in units.items() if n in u["functions"]] for n in (caller, name)]
    require(all(len(hits) == 1 for hits in owners), "ambiguous candidate notifier owner")
    (src,), (target,) = owners
    kind = binding(objects[target], name)
    require(src == target or kind == "T", "imported callback must have global linkage")
    original, span = stock_trace(data, origin, table, addresses, selected[caller], api, name, kind)
    trial, body = compiled(objects[src], caller, name, api, src != target)
    require(all(original[k] == trial[k] for k in ("displacement", "tail")), "notifier field or call differs")
    link = cfg.get("state_link") or spec
    linker = Path(link["linker"])
    require(linker.is_absolute() and build.digest(linker) == link["sha256"], "unverified notifier linker")
    scoped = dict(addresses)
    scoped[name] = {original["address"]}
    check = driver.compare_body(data, origin, selected[caller], body, scoped)
    with TemporaryDirectory(dir=objects[src].parent) as folder:
        output = Path(folder)/"registration.o"
        subprocess.run([linker, "-r", "-o", output, *(objects[s] for s in dict.fromkeys([src, target]))], check=True)
        linked, linked_body = compiled(output, caller, name, api, False)
        require(binding(output, name) == kind and linked == trial
                and driver.compare_body(data, origin, selected[caller], linked_body, scoped) == check,
                "notifier evidence differs after partial link")
        digest = build.digest(output)
    old = units[src]["functions"][caller]
    if check["status"] == "agree":
        units[src]["functions"][caller] = dict(**check, original=old, notifier=name)
    before = units[target]["functions"][name]
    obj = Module(objects[target], named_arm_calls=True)
    # The callback itself still needs every instruction and relocation verified.
    row = driver.compare_body(data, origin, span, obj.bodies()[".text", name], addresses)
    units[target]["functions"][name] = dict(**row, original=before, registration=caller)
    selected[name] = span
    return dict(caller=caller, api=api, callback=name, binding=kind, stock=original, compiled=trial,
                sha256=digest, caller_comparison=check, source=src, target=target,
                original_addresses=sorted(addresses[name]))

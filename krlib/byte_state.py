"""Independent width witnesses for word-aligned runs of small BSS objects."""
from collections import defaultdict
import struct

from . import kernel_trial, notifier, state_link
from .config import ConfigError
from .elfmod import Module


def traces(code, address, refs=None, target=None):
    """Follow an A32 address through its live range to byte reads and writes.

    Only direct accesses at offset zero qualify. Across calls track only
    callee-saved pointers. Reject side entrances, conditional updates and
    any unknown instruction that might replace the pointer.
    """
    import capstone
    from capstone import arm
    if len(code) % 4 or (refs is None) != (target is None):
        raise ConfigError("invalid byte trace input")
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    cs.detail = True
    words = [w for w, in struct.iter_unpack("<I", code)]
    hits = []
    for start, op in enumerate(words):
        if op >> 20 != 0xe30 or state_link.mov_imm(op) != address & 65535:
            continue
        reg = (op >> 12) & 15
        if reg >= 13 or refs is not None and refs.get((start*4, 43)) != (target,):
            continue
        base = arm.ARM_REG_R0+reg
        high = None
        for ins in cs.disasm(code[4*(start+1):4*(start+33)], 4*(start+1)):
            i = ins.address//4
            w = words[i]
            if high is None:
                if i > start+4:
                    break
                if w & 0xfff0f000 == 0xe3400000 | reg << 12:
                    if (state_link.mov_imm(w) != address >> 16 or
                            refs is not None and refs.get((i*4, 44)) != (target,)):
                        break
                    high = i
                    continue
            if ins.id in (arm.ARM_INS_BL, arm.ARM_INS_BLX):
                if high is None or reg not in (4, 5, 6, 7, 8, 10, 11) or ins.cc != arm.ARM_CC_AL:
                    break
                continue
            if ins.id == arm.ARM_INS_B and ins.cc != arm.ARM_CC_AL and high is not None:
                continue  # Fall-through only, no incoming edge to this interval is allowed.
            read, written = ins.regs_access()
            if ins.cc != arm.ARM_CC_AL or arm.ARM_REG_PC in written or ins.writeback:
                break
            if base in read:
                if (high is None or w & 0xffef0fff != 0xe5c00000 | (reg << 16)
                        or w >> 12 & 15 >= 13 or not notifier.straight_line(words, start, i, refs)):
                    break
                hits.append(dict(low=4*start, high=4*high, access=4*i,
                                 action="read" if w & (1 << 20) else "write", width=1))
            if base in written:
                break
    return hits


def branch_writes(code, reads, refs=None):
    """One direct edge from a proven LDRB through CMP and BNE to STRB.

    The taken edge carries the same address. Make no claim about the
    alternate path, other predecessors of the store or the byte value.
    """
    hits = []
    for read in reads:
        at = read["access"]
        if read["action"] != "read" or at+12 > len(code):
            continue
        load, compare, jump = struct.unpack_from("<III", code, at)
        reg, dest = load >> 16 & 15, load >> 12 & 15
        if (reg == dest or load & 0xfff00fff != 0xe5d00000 or compare != 0xe3500000 | dest << 16
                or jump >> 24 != 0x1a):
            continue
        target = notifier.branch(jump, at+8)
        if not at+12 < target <= len(code)-4:
            continue
        store, = struct.unpack_from("<I", code, target)
        if (store & 0xffff0fff != 0xe5c00000 | reg << 16 or (store >> 12 & 15) >= 13
                or any(p in (at, at+4, at+8, target) for p, _ in refs or ())
                or not notifier.straight_line([w for w, in struct.iter_unpack("<I", code)],
                                               read["low"]//4, at//4+2, refs)):
            continue
        hits.append(dict(read, action="write", access=target, branch=at+8))
    return hits


def paired(stock, separate, linked, action):
    if separate != linked:
        raise ConfigError("byte accesses changed at partial link")
    left, right = [[h for h in hits if h["action"] == action] for hits in (stock, linked)]
    # Prefer a unique identical instruction location when a function has several reads.
    common = [h for h in left if h in right]
    if len(common) == 1:
        return dict(stock=common[0], compiled=common[0])
    if len(common) > 1 and stock == separate and left == right:
        # Repeated independent address constructions must match as a whole.
        # A reused pointer with multiple accesses is still ambiguous here.
        sites = [h[k] for h in left for k in ("low", "high", "access")]
        if sites == sorted(set(sites)) and all(h["width"] == 1 for h in left):
            return dict(stock=left, compiled=right)
    if len(left) != 1 or len(right) != 1:
        raise ConfigError(f"missing or ambiguous byte {action}")
    return dict(stock=left[0], compiled=right[0])


def verify(specs, records, objects, output, units, spans, data, origin, addresses, linked, separate):
    """Use partial bodies for access widths only. Full comparisons govern all body credit."""
    if not specs:
        return {}, set()
    modules = {}
    entries = {}
    owners = defaultdict(list)
    for src in objects:
        for n in units[src]["functions"]:
            owners[n].append(src)

    def observe(path, func, state, name, local):
        if path not in modules:
            entries[path] = kernel_trial.layout(path)
            modules[path] = Module(path, named_arm_calls=True).bodies()
        body = modules[path].get((".text", func))
        if not body:
            raise ConfigError(f"missing byte access owner {func}")
        if local == "import":
            key = ("external", name, 0)
        else:
            key = (".bss", 0, state["unit_offset" if local == "unit" else "offset"])
            if entries[path].get(key) != (name, 1):
                raise ConfigError(f"wrong byte object {name}")
        hits = traces(body[0], 0, body[1], key)
        return hits + branch_writes(body[0], hits, body[1])

    evidence = {}
    for name, spec in specs.items():
        state = records.get(name)
        if (not state or state["size"] != 1 or not 0 < state["alignment_gap"] < 4
                or addresses.get(name) != {state["address"]} or set(spec) != {"read", "write"}):
            raise ConfigError(f"unverified byte placement {name}")
        proof = {}
        for action, func in spec.items():
            span = spans.get(func, {})
            if ("offset" not in span or "size" not in span or len(owners[func]) != 1
                    or (len(addresses.get(func, ())) != 1 and
                        not units[owners[func][0]]["functions"][func].get("registration"))):
                raise ConfigError(f"unattributed byte access in {func}")
            src, = owners[func]
            pos = span["offset"]
            if origin+pos not in addresses[func] or pos < 0 or pos+span["size"] > len(data):
                raise ConfigError(f"wrong byte access span for {func}")
            code = data[pos:pos+span["size"]]
            stock = traces(code, state["address"])
            stock += branch_writes(code, stock)
            single = observe(objects[src], func, state, name, "unit" if state["source"] == src else "import")
            combined = observe(output, func, state, name, "link")
            try:
                proof[action] = dict(function=func, **paired(stock, single, combined, action))
            except ConfigError as exc:
                raise ConfigError(f"{name} via {func}: {exc}") from exc
        evidence[name] = proof

    approved = set()
    for func, item in linked.items():
        if (item == separate.get(func) and item["comparison"]["status"] == "agree"
                and item["states"] and set(item["states"]) <= evidence.keys()
                and all(any(w["function"] == func and w["stock"] == w["compiled"]
                            for w in evidence[state].values()) for state in item["states"])):
            approved.add(func)
    for func in sorted(approved):
        src, = owners[func]
        row = linked[func]
        units[src]["functions"][func] = dict(**row["comparison"], original=units[src]["functions"][func],
                                             linked_bss=row["states"])
    return evidence, approved

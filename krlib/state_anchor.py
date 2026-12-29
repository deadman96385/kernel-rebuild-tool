"""A32 evidence for BSS objects bounded by another real kernel input."""
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from . import build, builtins, byte_state, kernel_trial, native, state_link
from .config import ConfigError
from .elfmod import Module


def pinned(root, cfg):
    obj = (root/native.relative(cfg["object"])).resolve()
    if not obj.is_relative_to(root.resolve()) or obj.suffix != ".o" or not obj.is_file():
        raise ConfigError("expected Kbuild object under the prepared output tree")
    if build.digest(obj) != cfg["sha256"]:
        raise ConfigError(f"changed Kbuild proof object {obj}")
    return obj


def imports_of(objects):
    references = {}
    for src, path in objects.items():
        for (_, name), body in Module(path, named_arm_calls=True).bodies().items():
            if not body:
                continue
            for key, targets in body[1].items():
                if key[1] in (43, 44) and len(targets) == 1 and targets[0][0] == "external":
                    section, target, addend = targets[0]
                    if section == "external" and addend == 0:
                        references[src, name, key] = target
    return references


def unused_argument(caller, start, positions, address, argument, target, callee):
    """Verify a straight-line address materialization and dead incoming AAPCS argument."""
    import capstone
    from capstone import arm
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    cs.detail = True
    if (type(argument) is not int or argument not in range(4) or len(positions) != 3
            or any(type(p) is not int or p % 4 for p in positions)):
        raise ConfigError("expected one A32 pointer argument")
    low, high, call = positions
    if not 0 <= low < high < call <= len(caller)-4 or call-low > 32:
        raise ConfigError("invalid address instruction bounds")
    reg = arm.ARM_REG_R0+argument
    for ins in cs.disasm(caller, start):
        if (ins.mnemonic.startswith("b") and ins.operands and ins.operands[0].type == arm.ARM_OP_IMM
                and start+low < (ins.operands[0].imm & 0xffffffff) <= start+call):
            raise ConfigError("branch enters pointer trace")
    seq = list(cs.disasm(caller[low:call+4], start+low))
    if len(seq)*4 != call+4-low:
        raise ConfigError("incomplete argument trace")
    for ins in seq:
        off, ops = ins.address-start, ins.operands
        if ins.cc != arm.ARM_CC_AL or ins.writeback or ins.size != 4:
            raise ConfigError("conditional or updating argument trace")
        if off == call:
            if (ins.mnemonic != "bl" or len(ops) != 1 or ops[0].type != arm.ARM_OP_IMM
                    or (ops[0].imm & 0xffffffff) != target):
                raise ConfigError("address delivered to unexpected call")
        elif off in (low, high):
            imm = address & 65535 if off == low else address >> 16
            if (ins.mnemonic != ("movw" if off == low else "movt") or len(ops) != 2
                    or ops[0].type != arm.ARM_OP_REG or ops[0].reg != reg
                    or ops[1].type != arm.ARM_OP_IMM or ops[1].imm != imm):
                raise ConfigError("wrong incoming pointer")
        else:
            read, written = ins.regs_access()
            if (ins.mnemonic not in ("mov", "movw", "movt", "add", "sub", "str")
                    or reg in read or reg in written or arm.ARM_REG_PC in written):
                raise ConfigError("pointer touched before call")
    # No jump, memory access or use of the argument before it is killed.
    for ins in cs.disasm(callee, target):
        ops = ins.operands
        if (ins.mnemonic != "mov" or ins.cc != arm.ARM_CC_AL or len(ops) != 2
                or ops[0].type != arm.ARM_OP_REG or ops[0].reg == arm.ARM_REG_PC
                or ops[1].type != arm.ARM_OP_IMM):
            break
        if ops[0].reg == reg:
            return ins.address-target
    raise ConfigError("callee may consume the incoming address")


def opaque_proof(root, name, spec, records, objects, linked, separate, spans, data, origin, table):
    state = records.get(name)
    caller, callee = spec["caller"], spec["callee"]
    item = linked.get(caller)
    if (not state or not state["alignment_gap"] or state["size"] != 1
            or not item or item != separate.get(caller) or item["states"] != [name]
            or item["comparison"]["status"] != "agree"):
        raise ConfigError(f"no independent body agreement for {name}")
    # Verify that the key has exactly one MOVW/MOVT use in the defining unit.
    obj = Module(objects[state["source"]], named_arm_calls=True)
    key = (".bss", 0, state["unit_offset"])
    refs = [(sec, pos, kind) for sec, (buf, rels) in obj.sections.items() if buf for (pos, kind), targets in rels.items()
            if key in targets]
    location = obj.functions.get((".text", caller), [])
    if len(spec["positions"]) != 3:
        raise ConfigError("expected three pointer instruction positions")
    low, high, call = spec["positions"]
    if len(location) != 1 or sorted(refs) != [(".text", location[0][0]+pos, kind)
                                             for pos, kind in ((low, 43), (high, 44))]:
        raise ConfigError(f"unexpected references to {name}")
    if obj.bodies()[".text", caller][1].get((call, 28)) != (("external", callee, -8),):
        raise ConfigError(f"expected a direct call to {callee}")
    verified = Module(pinned(root, spec), named_arm_calls=True).bodies().get((".text", callee))
    stock = builtins.text_spans(data, [callee], table).get(callee, {})
    if ("offset" not in stock or not verified or verified[1] or not verified[0]
            or verified[0] != data[stock["offset"]:stock["offset"]+stock["size"]]
            or sum(off == stock["offset"] for off, _, _ in table) != 1):
        raise ConfigError(f"callee {callee} must agree byte for byte")
    start = spans[caller]["offset"]
    if sum(off == start for off, _, _ in table) != 1:
        raise ConfigError("aliased address caller")
    offset = unused_argument(data[start:start+spans[caller]["size"]], origin+start, spec["positions"],
                             state["address"], spec["argument"], origin+stock["offset"], verified[0])
    return dict(caller=caller, callee=callee, callee_span=stock, overwritten_at=offset,
                argument=spec["argument"], positions=spec["positions"])


def rodata_proof(objects, linked, data, origin, table, addresses):
    """Account for every byte, symbol boundary and relocation across adjacent .rodata."""
    layout, cursor = [], 0
    for src, path in objects.items():
        module = Module(path, named_arm_calls=True)
        entries = kernel_trial.layout(path)
        start = cursor
        buf, rels = module.sections.get(".rodata", (b"", {}))
        ordered = sorted((pos, n, size) for (sec, _, pos), (n, size) in entries.items() if sec == ".rodata")
        if not buf or not ordered or any(k != 2 or p % 4 for p, k in rels):
            raise ConfigError("expected populated A32 read-only data with aligned ABS32 references")
        for pos, name, size in ordered:
            if pos+start != cursor or size <= 0 or size % 4:
                raise ConfigError(f"unexplained read-only interval at {name}")
            layout.append((cursor, name, size, src))
            cursor += size
        if cursor-start != len(buf):
            raise ConfigError("unaccounted read-only section tail")
    module = Module(linked, named_arm_calls=True)
    entries = kernel_trial.layout(linked)
    actual = sorted((pos, n, size) for (sec, _, pos), (n, size) in entries.items() if sec == ".rodata")
    if (len(layout) < 3 or actual != [row[:3] for row in layout] or
            len(module.sections.get(".rodata", (b"",))[0]) != cursor):
        raise ConfigError("read-only layout changed at partial link")
    names = [n for _, n, _, _ in layout]
    if len(set(names)) != len(names) or names[0].startswith(".L") or names[-1].startswith(".L"):
        raise ConfigError("ambiguous read-only boundaries")
    indexes = [i for i, (_, _, n) in enumerate(table) if n == names[0]]
    if len(indexes) != 1:
        raise ConfigError("expected unique read-only start symbol")
    idx, = indexes
    start = table[idx][0]
    if idx and table[idx-1][0] == start:
        raise ConfigError("aliased read-only start")
    where, sizes = addresses.copy(), {}
    for pos, name, size, _ in layout:
        sizes[name] = size
        if name.startswith(".L"):
            if where.get(name) or idx >= len(table) or table[idx][0] <= start+pos:
                raise ConfigError(f"unexpected stock label inside local constant {name}")
            where[name] = {origin+start+pos}
        else:
            if (idx >= len(table) or table[idx][1] not in "rR" or table[idx][2] != name
                    or table[idx][0] != start+pos or where.get(name) != {origin+start+pos}):
                raise ConfigError(f"stock read-only boundary mismatch at {name}")
            idx += 1
    if idx >= len(table) or table[idx][0] != start+cursor or start+cursor > len(data):
        raise ConfigError("unproven end of stock read-only data")
    combined = kernel_trial.compare_tables(module, entries, dict(tables=sizes, external_callbacks=module.imports),
                                           data, origin, where)
    for src, path in objects.items():
        obj = Module(path, named_arm_calls=True)
        subset = {n: size for _, n, size, owner in layout if owner == src}
        original = kernel_trial.compare_tables(obj, kernel_trial.layout(path),
                                               dict(tables=subset, external_callbacks=obj.imports),
                                               data, origin, where)
        for name, row in original.items():
            if row["status"] != "agree" or combined.get(name) != row:
                raise ConfigError(f"read-only bytes or targets differ for {name}")
            if name.startswith(".L") and not row["checked_targets"]:
                raise ConfigError(f"no checked reference in local constant {name}")
    return dict(start=start, size=cursor, tables=combined,
                offsets={n: pos for pos, n, _, _ in layout},
                owners={n: owner for _, n, _, owner in layout})


def promote_table(name, proof, units):
    """Keep the raw symbol-distance mismatch alongside the exact adjacent data proof."""
    src = proof["owners"].get(name)
    original = units.get(src, {}).get("tables", {}).get(name, {})
    row = proof["tables"].get(name, {})
    if (original.get("status") != "extent-diff" or original.get("section") != ".rodata"
            or row.get("status") != "agree" or original["size"] != row["size"]):
        raise ConfigError(f"expected read-only extent mismatch for {name}")
    pos = proof["offsets"][name]+row["size"]
    stop = proof["offsets"][name]+original["image"][1]
    at = {off: n for n, off in proof["offsets"].items()}
    if pos >= stop or stop not in at or at[stop].startswith(".L"):
        raise ConfigError("expected bounded following constants")
    while pos < stop:
        local = at.get(pos, "")
        if not local.startswith(".L") or proof["tables"][local]["status"] != "agree":
            raise ConfigError("unverified following constant")
        pos += proof["tables"][local]["size"]
    if pos != stop:
        raise ConfigError("inconsistent symbol distance")
    units[src]["tables"][name] = dict(**row, original=original, linked_rodata=True)


def verify(root, cfg, objects, units, spans, data, origin, table, addresses):
    """Only promote independently witnessed addresses. Surface other gaps as open."""
    linker = Path(cfg["linker"])
    sources = cfg["units"]
    if not linker.is_absolute() or not linker.is_file() or build.digest(linker) != cfg["sha256"]:
        raise ConfigError("pin the ARM linker and its digest")
    if len(set(sources)) != len(sources) or not set(sources) <= objects.keys() or len(sources) < 2:
        raise ConfigError("expected distinct built sources in BSS link order")
    adj = pinned(root, cfg["neighbor"])
    neighbor = state_link.section(adj)
    inputs = {src: state_link.section(objects[src]) for src in sources}
    with TemporaryDirectory(dir=objects[sources[0]].parent) as folder:
        outputs = [Path(folder)/name for name in ("one.o", "two.o")]
        for out in outputs:
            subprocess.run([linker, "-r", "-o", out, *(objects[s] for s in sources), adj], check=True)
        if outputs[0].read_bytes() != outputs[1].read_bytes():
            raise ConfigError("neighboring partial link did not reproduce")
        records = state_link.placement(inputs, state_link.section(outputs[0]), table, origin, neighbor=neighbor)
        for _, _, fields in inputs.values():
            for offset, name, _ in fields:
                records[name]["unit_offset"] = offset
        imports = imports_of({s: objects[s] for s in sources})
        args = records, units, spans, data, origin, addresses
        linked = state_link.compare_linked(outputs[0], *args, imports=imports)
        separate = {}
        for src in sources:
            separate.update(state_link.compare_linked(objects[src], *args, source=src, imports=imports))

        proofs = {}
        for name, spec in cfg.get("opaque", {}).items():
            proofs[name] = opaque_proof(root, name, spec, records, objects, linked, separate,
                                        spans, data, origin, table)
        approved = {v["caller"] for v in proofs.values()}
        for name in approved:
            row = linked[name]
            unit = units[records[row["states"][0]]["source"]]
            unit["functions"][name] = dict(**row["comparison"], original=unit["functions"][name],
                                          linked_bss=row["states"])
        widths, exact = byte_state.verify(cfg.get("byte_flags"), records, {s: objects[s] for s in sources},
                                          outputs[0], units, spans, data, origin, addresses, linked, separate)
        approved.update(exact)
        pending = {n: dict(linked=v, separate=separate.get(n)) for n, v in linked.items() if n not in approved}
        readonly = None
        if cfg.get("rodata"):
            parts = {s: objects[s] for s in sources}
            parts[cfg["neighbor"]["object"]] = adj
            readonly = rodata_proof(parts, outputs[0], data, origin, table, addresses)
            for name in cfg["rodata"]:
                promote_table(name, readonly, units)
        return dict(sha256=build.digest(outputs[0]), records=records, neighbor=neighbor[2][0][1], rodata=readonly,
                    opaque=proofs, pending=pending, byte_flags=widths,
                    byte_functions={n: dict(linked=linked[n], separate=separate[n]) for n in sorted(exact)},
                    open_gaps=sorted(n for n, r in records.items()
                                     if r["alignment_gap"] and n not in proofs and n not in widths))

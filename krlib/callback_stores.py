"""Compare straight-line A32 callback assignments, independently of body equality."""
from collections import defaultdict

from .config import ConfigError
from .elfmod import Module


def stores(code, bounds, size, resolve, refs=None):
    """Track only absolute MOVW/MOVT pairs, constant table offsets and simple stores."""
    import capstone
    from capstone import arm

    start, end = bounds
    if not (0 <= start < end <= len(code)) or start % 4 or end % 4:
        raise ConfigError("invalid callback instruction range")
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    cs.detail = True
    regs, pending, written = {}, {}, {}
    rels = {} if refs is None else {k: v for k, v in refs.items() if start <= k[0] < end}

    def base(register):
        kind, off = regs.get(register, (None, None))
        if kind != "base":
            raise ConfigError("unproven callback table address")
        return off

    def emit(reg, offset, pos):
        kind, name = regs.get(reg, (None, None))
        if kind != "function" or not 0 <= offset <= size-4 or offset % 4 or offset in written:
            raise ConfigError(f"invalid or repeated callback assignment at {pos}")
        written[offset] = (name, pos)

    pos = start
    for ins in cs.disasm(code[start:end], start):
        op, mnemonic = ins.operands, ins.mnemonic
        if (ins.address != pos or ins.size != 4 or ins.cc != arm.ARM_CC_AL or ins.writeback
                or not op or op[0].type != arm.ARM_OP_REG
                or any(a.type == arm.ARM_OP_REG and a.reg in (arm.ARM_REG_PC, arm.ARM_REG_SP)
                       or a.shift.type for a in op)):
            raise ConfigError(f"unsupported callback instruction at {pos}")
        dst = op[0].reg
        if (mnemonic in ("movw", "movt") and len(op) == 2 and op[1].type == arm.ARM_OP_IMM):
            low = mnemonic == "movw"
            target = None
            if refs is not None:
                candidates = rels.pop((pos, 43 if low else 44), ())
                if len(candidates) != 1:
                    raise ConfigError(f"missing MOV relocation at {pos}")
                target, = candidates
            if low:
                regs.pop(dst, None)
                pending[dst] = op[1].imm, target
            else:
                imm, lo = pending.pop(dst, (None, None))
                if imm is None or lo != target:
                    raise ConfigError("mismatched MOVW/MOVT callback references")
                regs[dst] = resolve(target if refs is not None else imm | (op[1].imm << 16))
        elif mnemonic == "mov" and len(op) == 2 and op[1].type == arm.ARM_OP_IMM:
            regs.pop(dst, None)
            pending.pop(dst, None)
        elif (mnemonic == "add" and len(op) == 3 and op[1].type == arm.ARM_OP_REG
              and op[2].type == arm.ARM_OP_IMM):
            regs[dst] = ("base", base(op[1].reg)+op[2].imm)
            pending.pop(dst, None)
        elif (mnemonic == "str" and len(op) == 2 and op[1].type == arm.ARM_OP_MEM
              and not op[1].mem.index):
            emit(dst, base(op[1].mem.base)+op[1].mem.disp, pos)
        elif mnemonic in ("stm", "stmib") and all(a.type == arm.ARM_OP_REG for a in op[1:]):
            off = base(dst) + (4 if mnemonic == "stmib" else 0)
            for i, item in enumerate(op[1:]):
                emit(item.reg, off+4*i, pos)
        else:
            raise ConfigError(f"unsupported callback instruction {mnemonic} at {pos}")
        pos += 4
    if pos != end or rels or pending or not written:
        raise ConfigError("incomplete callback instruction analysis")
    return written


def verify(spec, obj, rows, data, origin, table, layout):
    """Return evidence for each slot written within both reviewed instruction ranges."""
    caller, symbol = spec["caller"], spec["symbol"]
    size = layout["size"]
    idx = [i for i, (_, _, name) in enumerate(table) if name == symbol]
    if len(idx) != 1 or idx[0]+1 >= len(table):
        raise ConfigError(f"ambiguous callback table {symbol}")
    base = table[idx[0]][0]
    if table[idx[0]+1][0]-base != size:
        raise ConfigError(f"unexpected stock table span for {symbol}")
    stock = rows[caller]["stock"]
    start = stock["offset"]
    code = data[start:start+stock["size"]]
    targets = defaultdict(set)
    for offset, kind, name in table:
        if kind in "TtWw":
            targets[origin+offset].add(name)

    def resolve(addr):
        if addr == origin+base:
            return "base", 0
        if len(targets[addr]) != 1:
            raise ConfigError(f"ambiguous stock callback at {addr:#x}")
        name, = targets[addr]
        if rows.get(name, {}).get("stock", {}).get("offset") != addr-origin:
            raise ConfigError(f"unverified stock callback name {name}")
        return "function", name

    expected = stores(code, spec["stock"], size, resolve)
    module = Module(obj, named_arm_calls=True)
    body = module.bodies().get((".text", caller))
    if not body:
        raise ConfigError(f"missing callback initializer {caller}")
    local = defaultdict(set)
    for (sec, name), spans in module.functions.items():
        for addr, length in spans:
            if length:
                local[sec, 0, addr].add(name)

    def relocate(target):
        if target == ("external", symbol, 0):
            return "base", 0
        if len(local[target]) != 1:
            raise ConfigError(f"ambiguous candidate callback {target!r}")
        return "function", next(iter(local[target]))

    actual = stores(body[0], spec["trial"], size, relocate, body[1])
    if expected.keys() != actual.keys() or len(expected) != spec["count"]:
        raise ConfigError(f"callback slot set changed in {caller}")
    slots = {}
    for off, (name, pos) in sorted(expected.items()):
        other, at = actual[off]
        fields = [f for f, v in layout["fields"].items() if v == off]
        if other != name or len(fields) != 1:
            raise ConfigError(f"callback {symbol}+{off} expected {name}, got {other}, fields {fields}")
        slots[fields[0]] = dict(offset=off, target=name, stock_instruction=pos, trial_instruction=at,
                                body_status=rows[name]["status"])
    return dict(caller=caller, symbol=symbol, slots=slots)

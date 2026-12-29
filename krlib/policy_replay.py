"""Bounded A32 replay of recovered policy attributes with a modeled sscanf."""
from collections import defaultdict
import json
from pathlib import Path
import shutil
import struct
import tempfile

from . import arm_callbacks, build, builtins, policy_attr, stock, store_replay
from .corpus_profile import require, save
from .elfmod import Module


def cases():
    for governor in (False, True):
        for old in (0, 1):
            yield governor, old, None, 0, b""
            for status, value, raw in [(-1, 0, b""), (0, 0, b"x\n"), (1, 0, b"0\n"),
                                       (1, 1, b"1\n"), (1, 2, b"002\n"), (1, 4294967295, b"4294967295")]:
                yield governor, old, status, value, raw


def expected(bindings, case):
    governor, old, status, value, raw = case
    trace = [["read", bindings["guard"], 4]]
    result = -22
    if status is None:
        trace.append(["read", bindings["flag"], 1])
        if governor:
            result = old
    elif governor:
        trace.append(["sscanf", status])
        if status == 1:
            trace.append(["write", bindings["flag"], 1, int(bool(value))])
            result = len(raw)
    return trace+[["return", result]]


def execute(code, start, symbols, fmt, bindings, case):
    import unicorn as u
    from unicorn import arm_const as a
    governor, old, status, value, raw = case
    cpu = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_ARM)
    stack, obj, buf, end = 0x800000, 0x900000, 0xa00000, 0xb00000
    regs = [a.UC_ARM_REG_R0+i for i in range(13)]
    get, put = cpu.reg_read, cpu.reg_write
    guard, parse = symbols["__stack_chk_guard"], symbols["sscanf"]
    pages, effects = set(), []

    def load(addr, data):
        for page in range(addr & ~4095, addr+len(data), 4096):
            if page not in pages:
                cpu.mem_map(page, 4096)
                pages.add(page)
        cpu.mem_write(addr, data)

    load(start, code)
    load(stack-4096, b"\x5a"*4096)
    load(obj, b"\xa5"*bindings["allocated"])
    load(obj+bindings["guard"], struct.pack("<I", 0xc00000 if governor else 0))
    load(obj+bindings["flag"], bytes([old]))
    load(guard, struct.pack("<I", 0xa512b301))
    load(buf, raw+b"\0")
    for addr in (end, parse):
        load(addr, bytes(4))
    saved = [0x80000000+i for i in range(8)]
    for reg, initial in zip(regs, [obj, buf, len(raw), 0, *saved]):
        put(reg, initial)
    put(a.UC_ARM_REG_SP, stack)
    put(a.UC_ARM_REG_LR, end)

    def access(_, kind, addr, size, number, context):
        if stack-4096 <= addr <= stack-size:
            return
        if addr == guard and size == 4 and kind == u.UC_MEM_READ:
            return
        require(obj <= addr <= obj+bindings["allocated"]-size, "unexpected policy replay access")
        if kind == u.UC_MEM_WRITE:
            effects.append(["write", addr-obj, size, number & ((1 << (8*size))-1)])
        else:
            effects.append(["read", addr-obj, size])

    def step(_, pc, size, context):
        if start <= pc < start+len(code):
            return
        require(pc == parse and status is not None, "execution left policy callback")
        ptr = get(regs[2])
        require(get(regs[0]) == buf and get(regs[1]) == fmt and get(a.UC_ARM_REG_SP) <= ptr <= stack-4
                and ptr % 4 == 0 and cpu.mem_read(ptr, 4) == bytes(4), "unexpected sscanf arguments")
        effects.append(["sscanf", status])
        if status == 1:
            cpu.mem_write(ptr, struct.pack("<I", value))
        for i in (1, 2, 3, 12):
            put(regs[i], 0x51000000+i)
        put(regs[0], status & 0xffffffff)
        put(a.UC_ARM_REG_PC, get(a.UC_ARM_REG_LR))

    cpu.hook_add(u.UC_HOOK_CODE, step)
    cpu.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, access)
    cpu.emu_start(start, end, count=128)
    require(get(a.UC_ARM_REG_PC) == end and get(a.UC_ARM_REG_SP) == stack
            and [get(r) for r in regs[4:12]] == saved, "policy return convention differs")
    value = get(regs[0])
    return effects+[["return", value if value < 2**31 else value-2**32]]


def run(dev, name, check=False):
    import unicorn
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    record = policy_attr.run(dev, name, check=True)
    trial = record["kernel_trial"]
    bindings = trial["bindings"]
    image = stock.kernel_bytes(dev.stock_kernel)
    origin, table = builtins.symbol_table(image)
    addresses = defaultdict(set)
    for offset, _, symbol in table:
        addresses[symbol].add(origin+offset)
    unique = {k: next(iter(v)) for k, v in addresses.items() if len(v) == 1}
    linker = shutil.which("ld.lld")
    require(linker, "replay-policy requires ld.lld")
    with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as tmp:
        obj = Path(tmp)/"candidate.o"
        shutil.copyfile(Path(trial["archive"])/obj.name, obj)
        symbols, spans, base, text, ro, literals = store_replay.link(obj, Module(obj).imports, linker)
    cs = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    cs.detail = True
    traces = []
    for case in cases():
        governor, old, status, value, raw = case
        symbol = ("show_" if status is None else "store_")+bindings["attribute"]
        span = record["functions"][symbol]["stock"]
        pos, size = spans[symbol]
        require(size == span["size"], "linked replay extent differs")
        args = []
        for data, addr, entry, labels, strings, offset in (
                (image, origin, origin+span["offset"], unique, image, origin),
                (text, base, pos, symbols, literals, ro)):
            code = data[entry-addr:entry-addr+size]
            _, constants = arm_callbacks.decode(cs, code, entry, {}, dict(offset=0, size=size))
            fmt = constants.get(60)
            if status is not None:
                require(fmt and fmt >= offset and strings.startswith(b"%u\0", fmt-offset), "invalid replay format")
            args.append((code, entry, labels, fmt))
        stock_trace, candidate = (execute(*a, bindings, case) for a in args)
        require(stock_trace == candidate == expected(bindings, case), f"trace mismatch for {symbol} {case}")
        traces.append(dict(symbol=symbol, governor=governor, old=old, parse=status,
                           value=value, input=raw.decode(), effects=stock_trace))
    result = dict(unicorn=unicorn.__version__, linker_sha256=build.digest(Path(linker)),
                  stock_sha256=record["stock_sha256"], object_sha256=trial["object_sha256"],
                  model="sscanf return and parsed unsigned value supplied by case", traces=traces)
    save(dev.reports/"policy-traces", {name+".json": json.dumps(result, indent=2, sort_keys=True)+"\n"}, check)
    return result

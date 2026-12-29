"""Bounded A32 differential tests for integer sysfs stores. Never promote a verdict."""
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess

from . import build, driver, supply_replay
from .config import ConfigError


def vectors():
    # Model the two kstrtoint errors separately and vary the update predicate.
    yield -22, 0, 123, 0, b"invalid\n"
    yield -34, 0, -1, 1, b"2147483648\n"
    for value in (-2147483648, -1, 0, 1, 2, 3, 4, 77, 2147483647):
        for old, flag in ((value, 0), (~value, 0), (~value, 1)):
            yield 0, value, old, flag, f"{value}\n".encode()


def link(obj, imports, linker):
    from elftools.elf.elffile import ELFFile
    if any(not re.fullmatch("[a-zA-Z_][a-zA-Z_0-9]*", s) for s in imports):
        raise ConfigError("unexpected external name in replay object")
    symbols = {s: 0x2000000+16*i for i, s in enumerate(sorted(imports))}
    output = obj.with_suffix(".elf")
    cmd = [linker, "-m", "armelf_linux_eabi", "-Ttext=0x1000000", "--entry=0",
           *(f"--defsym={s}={addr}" for s, addr in symbols.items()), "-o", output, obj]
    run = subprocess.run(cmd, capture_output=True, text=True)
    if run.returncode:
        raise ConfigError("cannot link isolated trial for replay "+run.stderr[:400])
    with output.open("rb") as file:
        elf = ELFFile(file)
        text = elf.get_section_by_name(".text")
        strings = elf.get_section_by_name(".rodata")
        spans = {s.name: (s["st_value"], s["st_size"]) for s in elf.get_section_by_name(".symtab").iter_symbols()
                 if s["st_info"]["type"] == "STT_FUNC"}
        return symbols, spans, text["sh_addr"], text.data(), strings["sh_addr"] if strings else 0, strings.data() if strings else b""


def execute(code, start, symbols, strings, rodata, row, case):
    """Expose only the selected function, modeled globals, fake stack and one object."""
    import unicorn as u
    from unicorn import arm_const as a
    cpu = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_ARM)
    stack, obj, buf, end = 0x800000, 0x900000, 0xa00000, 0xb00000
    reg = [a.UC_ARM_REG_R0+i for i in range(13)]
    get, put = cpu.reg_read, cpu.reg_write
    status, value, old, flag, raw = case
    guard, pointer = symbols["__stack_chk_guard"], symbols[row["global_name"]]
    parse, log = symbols["kstrtoint"], symbols["printk"]
    pages = set()

    def load(addr, contents):
        for page in range(addr & ~4095, addr+len(contents), 4096):
            if page not in pages:
                cpu.mem_map(page, 4096)
                pages.add(page)
        cpu.mem_write(addr, contents)

    def word(number):
        return struct.pack("<I", number & 0xffffffff)

    load(start, code)
    if rodata:
        load(*strings)
    load(stack-4096, bytes(4096))
    load(buf, raw+b"\0")
    load(obj, b"\x5a"*4096)
    load(obj+row["field_offset"], word(old))
    load(obj+row["flag_offset"], word(flag))
    load(pointer, word(obj))
    load(guard, word(0x7e11113b))
    for addr in (parse, log, end):
        load(addr, bytes(4))
    saved = [0xe1000000+i for i in range(8)]
    for r, initial in zip(reg, [0x100, 0x200, buf, len(raw), *saved]):
        put(r, initial)
    put(a.UC_ARM_REG_SP, stack)
    put(a.UC_ARM_REG_LR, end)
    effects = []

    def access(_, kind, addr, size, number, context):
        if stack-4096 <= addr <= stack-size:
            return
        if obj <= addr <= obj+4096-size:
            if kind == u.UC_MEM_WRITE:
                effects.append(["write", addr-obj, size, number & 0xffffffff])
            else:
                effects.append(["read", addr-obj, size])
            return
        if kind == u.UC_MEM_READ and size == 4 and addr in (pointer, guard):
            return
        if kind == u.UC_MEM_READ and rodata and strings[0] <= addr <= strings[0]+len(strings[1])-size:
            return
        raise ValueError("unexpected data access")

    def step(_, pc, size, context):
        if start <= pc < start+len(code):
            return
        args = [get(r) for r in reg[:3]]
        if pc == parse:
            if args[:2] != [buf, 0] or not get(a.UC_ARM_REG_SP) <= args[2] <= stack-4:
                raise ValueError("unexpected parser arguments")
            effects.append(["kstrtoint", args[1], bytes(cpu.mem_read(args[2], 4)).hex()])
            if not status:
                cpu.mem_write(args[2], word(value))
            result = status
        elif pc == log:
            base, data = strings
            fmt, label = (driver.literal(data, addr-base) for addr in args[:2])
            if not fmt or not label:
                raise ValueError("unknown log strings")
            effects.append(["printk", fmt, label, args[2] if "%d" in fmt else None])
            result = 7
        else:
            raise ValueError("execution left callback")
        for r in (1, 2, 3, 12):
            put(reg[r], 0x31000000+r)
        put(reg[0], result & 0xffffffff)
        put(a.UC_ARM_REG_PC, get(a.UC_ARM_REG_LR))

    cpu.hook_add(u.UC_HOOK_CODE, step)
    cpu.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, access)
    cpu.emu_start(start, end, count=256)
    if (get(a.UC_ARM_REG_PC) != end or get(a.UC_ARM_REG_SP) != stack
            or [get(r) for r in reg[4:12]] != saved):
        raise ValueError("return or callee-saved registers differ")
    return [*effects, ["return", get(reg[0])]]


def compare(stock, trial, row):
    import unicorn
    traces = []
    for case in vectors():
        try:
            observed = execute(*stock, row, case)
            actual = execute(*trial, row, case)
        except (ValueError, unicorn.UcError) as exc:
            return dict(status="inconclusive", passed=len(traces), detail=str(exc))
        if observed != actual:
            return dict(status="different", passed=len(traces), case=list(case[:4]), stock=observed, trial=actual)
        traces.append([*case[:4], observed])
    digest = sha256(json.dumps(traces, separators=(",", ":")).encode()).hexdigest()
    return dict(status="sampled-equal", passed=len(traces), trace_sha256=digest)


def replay(data, origin, addresses, rows, obj, imports):
    try:
        import unicorn
    except ImportError:
        raise ConfigError("recovery.replay_stores requires the unicorn Python package")
    linker = shutil.which("ld.lld")
    if not linker:
        raise ConfigError("recovery.replay_stores requires ld.lld")
    symbols, spans, base, text, ro, strings = link(obj, imports, linker)
    unique = {s: next(iter(items)) for s, items in addresses.items() if len(items) == 1}
    for name, row in rows.items():
        machine = None
        if row.get("rule") == "power-supply-switch":
            machine = supply_replay.Getter
            needed = set(machine.services)
        elif row.get("rule") == "sysfs-integer-write":
            needed = {row["global_name"], "__stack_chk_guard", "kstrtoint", "printk"}
        else:
            continue
        if name not in spans or not needed <= unique.keys() or not needed <= symbols.keys():
            row["replay"] = dict(status="inconclusive", detail="unresolved references")
            continue
        addr, size = spans[name]
        off, n = row["stock"]["offset"], row["stock"]["size"]
        stock = data[off:off+n], origin+off, unique, (origin, data), False
        trial = text[addr-base:addr-base+size], addr, symbols, (ro, strings), True
        row["replay"] = supply_replay.compare(machine, stock, trial, row) if machine else compare(stock, trial, row)
    return dict(unicorn=unicorn.__version__, linker_sha256=build.digest(Path(linker)),
                linked_sha256=build.digest(obj.with_suffix(".elf")), cases=len(list(vectors())))

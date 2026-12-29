"""Source recovery evidence for a selected ARM-state built-in driver."""
from collections import Counter, defaultdict
from fnmatch import fnmatchcase
import json
import re
import struct

from . import build, builtins, stock
from .config import ConfigError
from .workspace import identifier


def literal(data, pos):
    if not 0 <= pos < len(data):
        return None
    end = data.find(b"\0", pos, pos+512)
    if end > pos and re.fullmatch(rb"[\x01\t\n\r -~]{2,}", data[pos:end]):
        return data[pos:end].decode("ascii")


def disassemble(cs, data, origin, labels, span, *, observe=None):
    from capstone import arm
    start, length = span["offset"], span["size"]
    end = start+length
    calls, references, listing, low = set(), set(), [], {}
    # The results are leads only. Inline data, conditional execution and register
    # reuse prevent a linear scan from establishing control flow or types.
    for ins in cs.disasm(data[start:end], origin+start):
        at = ins.address-origin
        raw = int.from_bytes(ins.bytes, "little")
        note = ""
        if ins.id == 0 or start <= raw-origin < end:
            low.clear()
            listing.append(f"  +{at-start:04x}  possible inline data")
            continue
        ops = ins.operands
        # Capstone 5 can report ARM_INS_MOV for the movw mnemonic.
        movw = ins.mnemonic == "movw" or ins.id == arm.ARM_INS_MOVW
        addr = None
        if ins.id in (arm.ARM_INS_BL, arm.ARM_INS_BLX, arm.ARM_INS_B) and ops[0].type == arm.ARM_OP_IMM:
            dest = (ops[0].imm & 0xffffffff)-origin
            if not start <= dest < end:
                if observe:
                    observe(at-start, "call" if ins.id != arm.ARM_INS_B else "tail", dest, None)
                for name in labels.get(dest, []):
                    calls.add(name)
                note = " / ".join(labels.get(dest, []))
            low.clear()
        elif movw and ops[1].type == arm.ARM_OP_IMM:
            low[ops[0].reg] = (ops[1].imm, at)
        elif ins.id == arm.ARM_INS_MOVT and ops[0].reg in low:
            value, begin = low.pop(ops[0].reg)
            if at-begin <= 64:
                addr = (ops[1].imm << 16) | value
        elif ins.id == arm.ARM_INS_LDR and len(ops) == 2 and ops[1].type == arm.ARM_OP_MEM:
            mem = ops[1].mem
            pos = at+8+mem.disp
            if mem.base == arm.ARM_REG_PC and not mem.index and 0 <= pos <= len(data)-4:
                addr, = struct.unpack_from("<I", data, pos)
        if not movw:
            for reg in ins.regs_access()[1]:
                low.pop(reg, None)
        if addr is not None:
            pos = addr-origin
            values = list(labels.get(pos, []))
            text = literal(data, pos)
            if observe:
                observe(at-start, "reference", pos, text)
            if text:
                values.append(json.dumps(text))
            if values:
                note = " / ".join(values)
                references.add(note)
        listing.append(f"  +{at-start:04x}  {ins.mnemonic} {ins.op_str}"+("  @ "+note if note else ""))
    return dict(direct_targets=sorted(calls), references=sorted(references)), listing


def callbacks(data, origin, table, selected):
    """Record aligned pointers in named data spans. These may be registration tables."""
    pointers = defaultdict(list)
    for name, span in selected.items():
        if "offset" in span:
            pointers[origin+span["offset"]].append(name)
    results = defaultdict(list)
    for (start, kind, owner), (end, _, _) in zip(table, table[1:]):
        if kind not in "RrDd" or not 0 <= start < end <= len(data) or end-start > 65536:
            continue
        for pos in range(builtins.align(start, 4), end-3, 4):
            value, = struct.unpack_from("<I", data, pos)
            for name in pointers.get(value, ()):
                results[name].append(dict(symbol=owner, offset=pos-start))
    return results


def collect(dev, name, trial=None, patterns=None):
    cfg = dev.raw.get("drivers", {}).get(identifier(name))
    if not cfg or not cfg.get("symbols") or not dev.stock_kernel:
        raise ConfigError(f"set stock.kernel and drivers.{name}.symbols first")
    config = stock.config_bytes(dev).splitlines()
    if dev.arch != "arm" or b"CONFIG_ARM=y" not in config or b"CONFIG_THUMB2_KERNEL=y" in config:
        raise ConfigError("driver requires an ARM-state 32-bit kernel")
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, table = builtins.symbol_table(data)
    selected = builtins.text_spans(data, cfg["symbols"], table)
    if not selected:
        raise ConfigError(f"no stock text symbols for {name}")
    if trial:
        return compare_object(dev, name, trial, patterns, data, origin, table, selected)
    if patterns:
        raise ConfigError("--only requires --object")
    try:
        import capstone
    except ImportError:
        raise ConfigError("driver needs the capstone Python package")
    labels = defaultdict(list)
    for offset, _, symbol in table:
        labels[offset].append(symbol)
    refs = callbacks(data, origin, table, selected)
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    cs.detail = cs.skipdata = True
    lines = ["ARM text offsets relative to each symbol. Linear decode may include data.", ""]
    for symbol, span in sorted(selected.items()):
        if "reason" in span:
            continue
        evidence, listing = disassemble(cs, data, origin, labels, span)
        span.update(evidence, pointer_hints=refs[symbol])
        lines.extend([symbol, *listing, ""])
    bindings = defaultdict(list)
    root = dev.stock_kernel.parent
    for path in sorted(root.glob("dt*/*.dtb*")):
        raw = path.read_bytes()
        for compatible in cfg.get("compatible", []):
            if compatible.encode()+b"\0" in raw:
                bindings[compatible].append(str(path.relative_to(root)))
    options = {s: next((line.decode() for line in config if line.startswith((s+"=").encode()) or
                        line == f"# {s} is not set".encode()), "unknown") for s in cfg.get("config", [])}
    report = dict(driver=name, stock_sha256=build.digest(dev.stock_kernel), image_base=hex(origin),
                  hardware=dev.raw.get("boot_test", {}).get("result", "never booted"),
                  config=options, compatible_string_hits=bindings, symbols=selected,
                  scope="Static leads only. Verify data, pointer owners and control flow before writing source.")
    folder = dev.reports/"drivers"
    build.put(folder/(name+".asm"), "\n".join(lines))
    build.put(folder/(name+".json"), json.dumps(report, indent=2, sort_keys=True)+"\n")
    print(folder/(name+".json"))


def saved_register_difference(stock, trial, offsets):
    """Describe a recurring A32 difference without treating it as equivalent."""
    if len(offsets) < 2:
        return None
    change = None
    for i, off in enumerate(offsets):
        if off+4 > len(stock):
            return None
        a, b = (struct.unpack_from("<I", buf, off)[0] for buf in (stock, trial))
        # One STMDB sp!, {...,lr} followed by one or more LDMIA sp!, {...,lr/pc}.
        if ((a >> 28) == 15 or (a >> 16) & 0xfff != (0x8bd if i else 0x92d)
                or a & 0xc000 not in ((0x4000, 0x8000) if i else (0x4000,))):
            return None
        removed, added = a & ~b, b & ~a
        if (removed | added) & ~0xff0 or removed.bit_count() != 1 or added.bit_count() != 1:
            return None
        if i and change != (removed, added):
            return None
        change = removed, added
    return dict(stock="r"+str(removed.bit_length()-1), trial="r"+str(added.bit_length()-1),
                save=offsets[0], restores=offsets[1:])


def compare_body(data, origin, span, body, addresses):
    """Check only understood A32 relocations. Never infer a target from size alone."""
    from .elfmod import _arm_addend
    begin, size = span["offset"], span["size"]
    code, refs = body
    if len(code) != size:
        return dict(status="size-diff", stock=size, trial=len(code))
    linked = bytearray(data[begin:begin+size])
    pending, checked = {}, []
    for (pos, kind), targets in sorted(refs.items()):
        if len(targets) != 1 or pos % 4 or pos+4 > size:
            return dict(status="unresolved", offset=pos)
        target = targets[0]
        word, = struct.unpack_from("<I", linked, pos)
        if kind == 2 and target[0] == "in-function":
            dest = target[1]
            if not 0 <= dest < size or dest % 4 or (dest, 2) in refs:
                return dict(status="unresolved", offset=pos)
            if word != origin+begin+dest:
                return dict(status="target-diff", offset=pos, target=f"+{dest:#x}")
            linked[pos:pos+4] = bytes(4)
            checked.append(f"+{dest:#x}")
            continue
        if kind in (28, 29) and target[0] in ("external", "function") and target[2] == -8:
            displacement = _arm_addend("branch", linked, pos)
            address = origin+begin+pos+8+displacement
        elif kind in (43, 44):
            reg = (word >> 12) & 15
            imm = _arm_addend("mov", linked, pos)
            if kind == 43 and reg not in pending:
                pending[reg] = (target, imm)
                continue
            if kind != 44 or reg not in pending or pending[reg][0] != target:
                return dict(status="unresolved", offset=pos)
            address = (imm << 16) | pending.pop(reg)[1]
        else:
            return dict(status="unresolved", offset=pos, relocation=kind)
        if target[0] in ("external", "function"):
            label = target[1]
            if len(addresses.get(label, ())) != 1:
                return dict(status="unresolved", offset=pos, target=label)
            expected = next(iter(addresses[label]))
            if kind in (43, 44) and target[2] != 0:
                return dict(status="unresolved", offset=pos, target=label)
            equal = address == expected
        elif target[0] == "string":
            label = repr(target[1])
            equal = address >= origin and data.startswith(target[1]+b"\0", address-origin)
        else:
            return dict(status="unresolved", offset=pos)
        if not equal:
            return dict(status="target-diff", offset=pos, target=label)
        checked.append(label)
    if pending:
        return dict(status="unresolved", detail="unpaired movw")
    if linked != code:
        offsets = [i for i in range(0, size, 4) if linked[i:i+4] != code[i:i+4]]
        result = dict(status="code-diff", offset=next(i for i in range(size) if linked[i] != code[i]),
                      different_words=len(offsets), word_offsets=offsets[:64], checked_targets=checked)
        change = saved_register_difference(linked, code, offsets)
        if change:
            result["saved_register_difference"] = change
        return result
    return dict(status="agree", size=size, checked_targets=checked)


def compare_object(dev, name, trial, patterns, data, origin, table, selected):
    from elftools.elf.elffile import ELFFile
    from .elfmod import Module
    with trial.open("rb") as stream:
        elf = ELFFile(stream)
        if elf["e_machine"] != "EM_ARM" or elf["e_type"] != "ET_REL" or not elf.little_endian:
            raise ConfigError("expected a little-endian ARM relocatable object")
        symtab = elf.get_section_by_name(".symtab")
        if not symtab or any(s["st_info"]["type"] == "STT_FUNC" and s["st_value"] & 1
                             for s in symtab.iter_symbols()):
            raise ConfigError("expected named ARM functions, Thumb objects are unsupported")
    bodies, addresses = defaultdict(list), defaultdict(set)
    for (section, symbol), body in Module(trial, named_arm_calls=True).bodies().items():
        bodies[symbol].append(body)
    for pos, _, symbol in table:
        addresses[symbol].add(origin+pos)
    rows = {}
    for symbol, span in selected.items():
        if patterns and not any(fnmatchcase(symbol, p) for p in patterns):
            continue
        candidates = bodies.get(symbol, [])
        if not candidates:
            row = dict(status="missing")
        elif len(candidates) != 1 or not candidates[0] or "reason" in span:
            row = dict(status="unresolved")
        else:
            row = compare_body(data, origin, span, candidates[0], addresses)
        rows[symbol] = row
    if not rows:
        raise ConfigError("no selected driver symbols")
    counts = Counter(row["status"] for row in rows.values())
    report = dict(driver=name, stock_sha256=build.digest(dev.stock_kernel), object_sha256=build.digest(trial),
                  hardware=dev.raw.get("boot_test", {}).get("result", "never booted"),
                  functions=rows, counts=counts, selected=len(rows), group_size=len(selected),
                  scope="Isolated ARM code and supported relocation targets only. Full kernel build pending.")
    path = dev.reports/"drivers"/(name+"-trial.json")
    build.put(path, json.dumps(report, sort_keys=True, indent=2)+"\n")
    print(path, dict(counts))
    if counts.keys() != {"agree"}:
        raise SystemExit(1)

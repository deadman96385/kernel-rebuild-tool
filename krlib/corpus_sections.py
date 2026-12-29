"""Check internal A32 calls in a second, independently reproducible function-section build."""
from collections import Counter
from pathlib import Path
import struct
import tempfile

from . import arm_differences, native, source_trial
from .config import ConfigError
from .elfmod import Module


def entry_map(module):
    starts = Counter(start for (sec, name), spans in module.functions.items()
                     if sec == ".text" for start, _ in spans)
    return {name: spans[0] for (sec, name), spans in module.functions.items()
            if sec == ".text" and len(spans) == 1 and starts[spans[0][0]] == 1}


def branches(name, before, after, entries, spans, stock, control):
    """Confirm every original mismatch is an actual local call to the same stock entry."""
    changed = control.get("word_offsets", [])
    if (not changed or len(changed) != control.get("different_words") or name not in entries or name not in spans
            or not before or not after or len(before[0]) != len(after[0])
            or len(after[0]) != spans[name].get("size") or entries[name][1] != len(after[0])):
        return
    start = spans[name]["offset"]
    checks = []
    for off in changed:
        if off < 0 or off % 4 or off+4 > len(after[0]) or any(pos == off for pos, _ in before[1]):
            return
        original, = struct.unpack_from("<I", before[0], off)
        actual, = struct.unpack_from("<I", stock, start+off)
        if (original == actual or original >> 24 != actual >> 24 or original >> 28 == 15
                or after[0][off+3] != original >> 24):
            return
        if (original >> 25) & 7 != 5:
            return
        refs = [(kind, targets) for (pos, kind), targets in after[1].items() if pos == off]
        if len(refs) != 1 or refs[0][0] not in (28, 29) or len(refs[0][1]) != 1:
            return
        ref = refs[0][1][0]
        if len(ref) != 3 or ref[0] != "function" or ref[2] != -8:
            return
        target = ref[1]
        src = arm_differences.destination(original, entries[name][0]+off)
        dst = arm_differences.destination(actual, start+off)
        if target not in entries or entries[target][0] != src or spans.get(target, {}).get("offset") != dst:
            return
        checks.append(dict(offset=off, target=target, object_target=src, stock_target=dst,
                           relocation=refs[0][0]))
    return checks


def joined_low(code, refs, image):
    """Apply a redundant MOVW relocation only when both paths share one MOVT.

    One arm ends with MOVW, MOV immediate and an unconditional B to MOVT.
    The fall-through arm ends with MOVW, MOV immediate. Check all three
    relocations and leave the second complete pair to the full-body comparator.
    """
    updated, resolved, proofs = bytearray(code), dict(refs), []
    for (low, kind), targets in sorted(refs.items()):
        if (kind != 43 or low < 0 or low % 4 or low+12 > len(code) or len(targets) != 1
                or len(targets[0]) != 3 or targets[0][0] != "external" or targets[0][2]):
            continue
        first, move, branch = struct.unpack_from("<III", code, low)
        reg = first >> 12 & 15
        if (first & 0xffff0fff != 0xe3000000 or reg >= 13 or branch >> 24 != 0xea
                or move & 0xffff0000 != 0xe3a00000 or move >> 12 & 15 in (reg, 13, 14, 15)):
            continue
        high = arm_differences.destination(branch, low+8)
        low2 = high-8
        if low2 <= low+8 or high+4 > len(code):
            continue
        second, other, top = struct.unpack_from("<III", code, low2)
        if (first != second or top != first | 0x00400000 or other >> 12 != move >> 12
                or refs.get((low2, 43)) != targets or refs.get((high, 44)) != targets
                or any(pos in (low+4, low+8, low2+4) for pos, _ in refs)):
            continue
        label = targets[0][1]
        addresses = image.addresses.get(label, ())
        if len(addresses) != 1 or label not in image.bases:
            continue
        address, = addresses
        if not 0 <= address <= 0xffffffff:
            continue
        word = first | ((address & 0xf000) << 4) | (address & 0xfff)
        struct.pack_into("<I", updated, low, word)
        del resolved[low, 43]
        proofs.append(dict(symbol=label, address=address, first=low, second=low2, high=high))
    return (bytes(updated), resolved), proofs



def callback_entries(name, mono, split, image, *, extended=False):
    """Prove local MOVW/MOVT targets from two layouts, without crediting the callbacks."""
    if ".text#1" in mono.sections:
        return
    before, after = mono.bodies(), split.bodies()
    entries = entry_map(mono)
    sites = Counter(n for _, n in mono.functions)
    sections = Counter(sec for sec, _ in split.functions)
    names = Counter(n for _, n in split.functions)

    def pair(symbol):
        section = ".text."+symbol
        left, right = before.get((".text", symbol)), after.get((section, symbol))
        if (symbol not in entries or sites[symbol] != 1 or names[symbol] != 1
                or sections[section] != 1 or section+"#1" in split.sections or not left or not right
                or split.functions.get((section, symbol)) != [(0, len(right[0]))]
                or len(right[0]) != len(split.sections[section][0])
                or entries[symbol][1] != len(left[0]) or entries[symbol][0] % 4
                or image.bases.get(symbol, ("",))[0] != "t"):
            return
        return left, right

    caller = pair(name)
    if not caller:
        return
    (code, refs), (rebuilt, other) = caller
    if code != rebuilt or refs.keys() != other.keys() or len({p for p, _ in refs}) != len(refs):
        return
    resolved, pending, checks = {}, {}, []
    for key, targets in sorted(refs.items()):
        at, kind = key
        if targets == other[key]:
            resolved[key] = targets
            continue
        if (extended and kind == 2 and len(targets) == 1 and len(targets[0]) == 2
                and targets[0][0] == "in-function"):
            dest = targets[0][1]
            if (other[key] != ((".text."+name, 0, dest),) or at < 0 or at % 4 or at+4 > len(code)
                    or code[at:at+4] != bytes(4) or dest < 0 or dest % 4 or dest+4 > len(code)
                    or any(p == dest for p, _ in refs)):
                return
            resolved[key] = targets
            continue
        if (kind not in (43, 44) or len(targets) != 1 or len(other[key]) != 1 or at % 4
                or at < 0 or at+4 > len(code)):
            return
        section, index, addend = other[key][0]
        target = section.removeprefix(".text.")
        bodies = pair(target)
        if (not section.startswith(".text.") or index or addend or not bodies or target == name
                or targets[0] != (".text", 0, entries[target][0])):
            return
        # A relocated entry needs both complete target bodies checked independently.
        pos = image.spans.get(target, {}).get("offset")
        if (pos is None or pos % 4 or image.bases[target][1] < 4 or image.bases[target][1] % 4
                or any(len(raw) < 4 or len(raw) % 4 for raw, _ in bodies)):
            return
        if extended:
            if not all(image.compare(target, candidate) == "agree" for candidate in bodies):
                return
        elif any(raw[:4] != image.data[pos:pos+4] or any(p < 4 for p, _ in rels) for raw, rels in bodies):
            return
        word, = struct.unpack_from("<I", code, at)
        reg = (word >> 12) & 15
        if reg >= 13 or word & 0xffff0fff != (0xe3000000 if kind == 43 else 0xe3400000):
            return
        if kind == 43:
            if reg in pending:
                return
            pending[reg] = (target, at)
        else:
            if not pending.get(reg) or pending[reg][0] != target:
                return
            _, lo = pending.pop(reg)
            checks.append(dict(target=target, low=lo, high=at, object_target=entries[target][0],
                               split_section=section, stock_target=pos, stock_size=image.bases[target][1],
                               object_size=entries[target][1]))
        resolved[key] = (("function", target, 0),)
    if checks and not pending:
        body, joins = joined_low(code, resolved, image) if extended else ((code, resolved), [])
        if image.compare(name, body) == "agree":
            if joins:
                checks[0]["joined_external_addresses"] = joins
            return checks


def compare(dev, name, trial, image):
    cfg = dev.raw["source_trial"][name]
    tc = source_trial.toolchain(dev, cfg)
    if cfg != trial["recipe"] or tc != trial["toolchain"] or "-ffunction-sections" in tc["flags"]:
        raise ConfigError(f"stale or already split input {name}")
    archive = Path(trial["archive"])
    files = {f: (archive/native.relative(f)).read_bytes() for f in trial["artifacts"] if f.endswith((".h", ".c"))}
    flags = dict(tc, flags=tc["flags"]+["-ffunction-sections"])
    gains = {}
    with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as tmp:
        left, right = Path(tmp)/"first", Path(tmp)/"second"
        objects, headers, warnings = source_trial.compile_sources(left, files, flags)
        _, repeated, diagnostics = source_trial.compile_sources(right, files, flags)
        digests = source_trial.inventory(left)
        if (headers != trial["headers"] or repeated != headers or diagnostics != warnings
                or source_trial.inventory(right) != digests):
            raise ConfigError(f"function-section build failed to reproduce for {name}")
        for source, path in objects.items():
            obj = Path(source).with_suffix(".o")
            if obj.as_posix() not in trial["artifacts"]:
                raise ConfigError(f"missing original comparison object {obj}")
            mono = Module(archive/obj, named_arm_calls=True)
            split = Module(path, named_arm_calls=True)
            entries, original = entry_map(mono), mono.bodies()
            counts = Counter(n for section, n in split.functions)
            for (section, symbol), body in split.bodies().items():
                row = trial["functions"].get(symbol, {})
                if (row.get("status") == "unresolved" and row["sources"] == [source] and body
                        and section == ".text."+symbol):
                    if proofs := callback_entries(symbol, mono, split, image):
                        gains[symbol] = dict(source=source, section=section, callbacks=proofs,
                                             size=len(body[0]), status="agree")
                    continue
                if (row.get("status") != "code-diff" or row["sources"] != [source] or not body
                        or counts[symbol] != 1 or not section.startswith(".text.")):
                    continue
                control = trial["units"][source]["functions"][symbol]
                checks = branches(symbol, original.get((".text", symbol)), body, entries,
                                  image.spans, image.data, control)
                if not checks or image.compare(symbol, body) != "agree":
                    continue
                gains[symbol] = dict(source=source, section=section, calls=checks,
                                     size=len(body[0]), status="agree")
    return dict(artifacts=digests, flag="-ffunction-sections", repeated_builds=2,
                warnings=warnings, agreements=gains)

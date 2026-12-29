"""Apply pinned C source adaptations and test their ABI against agreeing A32 callers."""
from collections import Counter
from hashlib import sha256
import re

from . import native, source_port
from .config import ConfigError


def graft(base, donor, spec):
    """Bounded replacement by unique line prefixes in two pinned trees."""
    def bounds(text, first, until):
        def at(prefix):
            if not prefix or "\n" in prefix:
                raise ConfigError("expected nonempty single-line anchor")
            positions = list(re.finditer(rb"^"+re.escape(prefix.encode()), text, re.M))
            if len(positions) != 1:
                raise ConfigError(f"missing or ambiguous graft anchor {prefix!r}")
            return positions[0].start()
        start = at(first)
        end = at(until) if until is not None else len(text)
        if start >= end:
            raise ConfigError("empty or reversed graft")
        return start, end
    i, j = bounds(base, spec["first"], spec.get("until"))
    replacement = b""
    if donor is not None:
        a, b = bounds(donor, spec["take_first"], spec.get("take_until"))
        replacement = donor[a:b]
    return base[:i]+replacement+base[j:]


# Preserve offsets in the original, even for comments, quoted strings and chars.
_NONCODE = re.compile(rb'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', re.S)


def arguments(text, pos):
    stack = [41]
    start, args = pos, []
    pairs = {40: 41, 91: 93, 123: 125}
    for i in range(pos, len(text)):
        c = text[i]
        if c in pairs:
            stack.append(pairs[c])
        elif c in (41, 93, 125):
            if c != stack.pop():
                raise ConfigError("unbalanced C call")
            if not stack:
                args.append((start, i))
                return args, i
        elif c == 44 and len(stack) == 1:
            args.append((start, i))
            start = i+1
        elif c in (35, 59):
            raise ConfigError("unsupported directive or statement in call")
    raise ConfigError("unterminated C call")


def migrate(text, rule):
    """Drop a checked trailing constant, optionally permuting the retained arguments."""
    names = [source_port.ident(n) for n in rule["names"]]
    order = rule["order"]
    constants = {s.encode() for s in rule["last"]}
    if (not names or len(set(names)) != len(names) or not order or any(type(i) is not int for i in order)
            or sorted(order) != list(range(len(order))) or not constants
            or not all(re.fullmatch(rb"(?:[0-9]+|[a-zA-Z_]\w*)", s) for s in constants)):
        raise ConfigError("expected a permutation and explicit trailing constants")
    clean = _NONCODE.sub(lambda m: b" "*len(m[0]), text)
    pattern = re.compile(rb"\b(" + b"|".join(names) + rb")\s*\(")
    edits, count = [], Counter()
    for match in pattern.finditer(clean):
        args, end = arguments(clean, match.end())
        parts = [text[a:b].strip() for a, b in args]
        if (len(parts) != len(order)+1 or not all(parts) or parts[-1] not in constants
                or any(not re.sub(rb"/\*.*?\*/|//[^\n]*", b"", p, flags=re.S).strip() for p in parts)
                or (edits and edits[-1][1] > match.start())):
            raise ConfigError(f"unreviewed call shape for {match[1].decode()} at byte {match.start()}")
        count[match[1].decode()] += 1
        edits.append((match.end(), end, b", ".join(parts[i] for i in order)))
    for start, end, body in reversed(edits):
        text = text[:start]+body+text[end:]
    return text, dict(count)


def apply_delta(files, patch):
    """Apply exact unified hunks to existing regular C files only. No shell, fuzz or offsets."""
    lines = patch.splitlines(keepends=True)
    i, changed = 0, []
    while i < len(lines):
        if not lines[i].startswith(b"--- a/") or i+1 >= len(lines):
            raise ConfigError("expected a unified source diff")
        name = lines[i][6:].rstrip(b"\n").decode()
        if name not in files or name in changed or lines[i+1] != b"+++ b/"+name.encode()+b"\n":
            raise ConfigError(f"unexpected patch target {name}")
        previous = files[name].splitlines(keepends=True)
        i += 2
        result, consumed = [], 0
        while i < len(lines) and not lines[i].startswith(b"--- a/"):
            match = re.fullmatch(rb"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@\n", lines[i])
            if not match:
                raise ConfigError("invalid hunk header")
            old, length, new, size = [int(x or 1) for x in match.groups()]
            start = old-1 if length else old
            if start < consumed or start+length > len(previous):
                raise ConfigError("hunk outside file")
            result.extend(previous[consumed:start])
            if len(result) != (new-1 if size else new):
                raise ConfigError("incorrect resulting position")
            i += 1
            removed, inserted = [], []
            while len(removed) < length or len(inserted) < size:
                if i >= len(lines) or lines[i][:1] not in (b" ", b"-", b"+"):
                    raise ConfigError("incomplete source diff")
                line = lines[i]
                if not line.startswith(b"+"):
                    removed.append(line[1:])
                if not line.startswith(b"-"):
                    inserted.append(line[1:])
                i += 1
            if previous[start:start+length] != removed or len(inserted) != size:
                raise ConfigError(f"source diff does not match {name}")
            result.extend(inserted)
            consumed = start+length
        data = b"".join(result+previous[consumed:])
        if data == files[name]:
            raise ConfigError(f"empty adaptation of {name}")
        changed.append(name)
        files[name] = data
    if not changed:
        raise ConfigError("missing source diff")


def adapt(dev, cfg, files, read):
    def grafts(after):
        for block in cfg.get("graft", []):
            if block.get("after_calls", False) != after:
                continue
            name = block["file"]
            if name not in files:
                raise ConfigError(f"unknown graft target {name}")
            donor = read(block["donor"], block["path"]) if "donor" in block else None
            files[name] = graft(files[name], donor, block)
    path = (dev.root/native.relative(cfg["patch"])).resolve()
    if not path.is_relative_to(dev.root) or not path.is_file():
        raise ConfigError("expected local device patch")
    patch = path.read_bytes().replace(b"\r\n", b"\n")
    if sha256(patch).hexdigest() != cfg["sha256"]:
        raise ConfigError("device patch digest mismatch")
    grafts(False)
    calls = {}
    for rule in cfg.get("migrate", []):
        for name, expected in rule["counts"].items():
            if name not in files or not name.endswith(".c"):
                raise ConfigError(f"unknown conversion unit {name}")
            files[name], counted = migrate(files[name], rule)
            if counted != expected:
                raise ConfigError(f"call counts changed in {name}: {counted}")
            calls.setdefault(name, {}).update(counted)
    grafts(True)
    apply_delta(files, patch)
    return calls


def witness(code, pos, kind, offset):
    """Check one A32 field reference, excluding PC, stack, indexed and writeback forms."""
    import capstone
    from capstone import arm
    if pos < 0 or pos % 4 or pos+4 > len(code):
        return False
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    cs.detail = True
    ins = next(cs.disasm(code[pos:pos+4], pos), None)
    if ins is None or ins.mnemonic != kind or ins.writeback:
        return False
    ops = ins.operands
    excluded = (arm.ARM_REG_SP, arm.ARM_REG_PC)
    if kind in ("add", "sub"):
        return (len(ops) == 3 and ops[1].type == arm.ARM_OP_REG and ops[1].reg not in excluded
                and ops[2].type == arm.ARM_OP_IMM and ops[2].imm == offset)
    if kind not in ("ldr", "ldrb", "ldrh", "str", "strb", "strh") or len(ops) != 2:
        return False
    return (ops[1].type == arm.ARM_OP_MEM and ops[1].mem.base not in excluded
            and not ops[1].mem.index and ops[1].mem.disp == offset)


def records(tc, folder, cfg, rows, data):
    results = {}
    for unit, specs in cfg.get("records", {}).items():
        if not unit.endswith(".c") or native.relative(unit) != unit:
            raise ConfigError("expected layout translation unit")
        measured = source_port.measure_records(tc, folder, unit, specs)
        for name, spec in specs.items():
            layout = measured[name]
            if name in results or layout["size"] != spec["size"] or not spec["witness"]:
                raise ConfigError(f"unexpected layout for {name}")
            hits = {}
            for field, (caller, pos, kind) in spec["witness"].items():
                row = rows.get(caller, {})
                if row.get("status") != "agree" or field not in layout["fields"]:
                    raise ConfigError(f"unverified {name}.{field} caller {caller}")
                span = row["stock"]
                off = span["offset"]
                value = layout["fields"][field]
                if not witness(data[off:off+span["size"]], pos, kind, value):
                    raise ConfigError(f"unverified {name}.{field} displacement at {caller}+{pos}")
                hits[field] = dict(caller=caller, instruction=pos, operation=kind, displacement=value)
            results[name] = dict(unit=unit, layout=layout, witnesses=hits)
    return results


def improvements(before, after):
    """Track the same stock selection even if source filenames have changed."""
    if (before["stock_sha256"] != after["stock_sha256"]
            or before["functions"].keys() != after["functions"].keys()):
        raise ConfigError("donor control must cover the same stock selection")
    def agreements(report):
        return {n for n, row in report["functions"].items() if row["status"] == "agree"}
    def tables(report):
        return Counter((n, row["size"], tuple(row.get("checked_targets", ())))
                       for unit in report["units"].values() for n, row in unit["tables"].items()
                       if row["status"] == "agree")
    lost = agreements(before)-agreements(after)
    if lost or tables(before)-tables(after):
        raise ConfigError(f"donor change loses a prior function or data comparison: {sorted(lost)}")
    return sorted(agreements(after)-agreements(before))

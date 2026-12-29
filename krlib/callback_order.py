"""Replay ordered callback assignments without treating slot matches as whole bodies."""
from collections import defaultdict
import re

from . import callback_stores
from .config import ConfigError
from .elfmod import Module


def moves(text, symbol, slots):
    """Enumerate single insertions within uninterrupted, simple assignment runs.

    Nothing crosses an ifdef, comment, expression or even a blank line. These are
    compilation hypotheses only. An instruction schedule need not be source order.
    """
    regex = re.compile(r"[ \t]*"+re.escape(symbol)+r"\.(\w+)[ \t]*=[ \t]*(\w+);[ \t]*\n")
    lines = text.splitlines(keepends=True)
    seen = set()
    start = 0
    fields = []
    for end, line in enumerate(lines+[""]):
        match = regex.fullmatch(line)
        if (match and match[1] in slots and match[2] == slots[match[1]]["target"]
                and match[1] not in fields):
            fields.append(match[1])
            continue
        for i, field in enumerate(fields):
            for j, near in enumerate(fields):
                if i == j:
                    continue
                variant = lines[start:end]
                variant.insert(j, variant.pop(i))
                key = start, tuple(variant)
                if key not in seen:
                    seen.add(key)
                    yield dict(field=field, relative_to=near, direction="before" if j < i else "after",
                               first_line=start+1, last_line=end), "".join(lines[:start]+variant+lines[end:])
        fields = []
        start = end+1


def split_slots(obj, spec, size):
    """Bind relocated entries by exact function section, rejecting local aliases."""
    m = Module(obj, named_arm_calls=True)
    section = ".text."+spec["caller"]
    functions = defaultdict(list)
    for (sec, label), spans in m.functions.items():
        for offset, length in spans:
            functions[sec].append((label, offset, length))

    def resolve(target):
        if target == ("external", spec["symbol"], 0):
            return "base", 0
        sec, base, offset = target
        if (base != 0 or offset != 0 or len(functions[sec]) != 1
                or not sec.startswith(".text.")):
            raise ConfigError("ambiguous split callback")
        (label, pos, length), = functions[sec]
        if sec != ".text."+label or pos or not length:
            raise ConfigError("wrong split callback entry")
        return "function", label

    body = m.bodies().get((section, spec["caller"]))
    if (not body or functions[section] != [(spec["caller"], 0, len(body[0]))]):
        raise ConfigError("ambiguous split initializer")
    return callback_stores.stores(body[0], spec["trial"], size, resolve, body[1])


def check_slots(actual, original, split):
    """Require every slot, target and store position in the verified range."""
    def keys(rows):
        return {field: (row["offset"], row["target"], row["stock_instruction"])
                for field, row in rows.items()}

    expected = {r["offset"]: (r["target"], r["stock_instruction"]) for r in original.values()}
    if (not expected or len(expected) != len(original) or keys(actual) != keys(original)
            or any(r["trial_instruction"] != r["stock_instruction"] for r in actual.values())
            or split != expected):
        raise ConfigError("callback order or identity changed")


def verify(parent, cfg, record, report, data, table, normal, split):
    """Only refine an already agreeing caller. The layout is a pinned field index."""
    layout = parent["records"][record]["layout"]
    previous = parent["bindings"][record]
    spec = cfg["adapt"]["bindings"][record]
    caller = spec["caller"]
    row = report["functions"][caller]
    if (row["status"] != "agree" or len(row["sources"]) != 1
            or previous["caller"] != caller or previous["symbol"] != spec["symbol"]):
        raise ConfigError("need verified callback initializer")
    unit, = row["sources"]
    spec = dict(spec, trial=spec["stock"])
    evidence = callback_stores.verify(spec, normal[unit], report["functions"], data,
                                      *table, layout)
    separate = split_slots(split[unit], spec, layout["size"])
    check_slots(evidence["slots"], previous["slots"], separate)
    evidence.update(record=record, bounds=spec["stock"], split_checked=len(separate))
    return evidence

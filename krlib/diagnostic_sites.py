"""Screen diagnostic source-line hypotheses. Only a separate full rebuild can verify a body."""
from bisect import bisect_right
from collections import defaultdict
from pathlib import Path
import re
import struct

from . import arm_differences, donor_functions, scout_constants
from .config import ConfigError


_WARNINGS = {"WARN", "WARN_ON", "WARN_ON_ONCE", "WARN_ONCE"}
_LOG = re.compile(rb"(?:printk|(?:pr|dev)_(?:debug|info|warn|err|notice|crit|alert|emerg)(?:_ratelimited)?)")
_PREAMBLE = re.compile(
    rb'#ifdef __GENKSYMS__\n#define KR_DIAGNOSTIC_UNIT __BASE_FILE__\n#else\n'
    rb'#define KR_DIAGNOSTIC_UNIT "[^"\r\n]+"\n#endif\n#line 1 KR_DIAGNOSTIC_UNIT\n')


def _clean(data):
    if isinstance(data, str):
        data = data.encode()
    data = data.replace(b"\r\n", b"\n")
    preamble = _PREAMBLE.match(data)
    clean = donor_functions.mask(data[preamble.end():] if preamble else data)
    if re.search(rb"(?m)^[ \t]*#[ \t]*(?:line\b|\d)", clean):
        raise ConfigError("unexpected diagnostic line mapping")
    return clean


def _macros(clean, definitions):
    """Extract complete function-like definitions and blank all directives before scanning calls."""
    lines = clean.splitlines(keepends=True)
    i = 0
    disabled = 0
    while i < len(lines):
        if not lines[i].lstrip().startswith(b"#"):
            if disabled:
                lines[i] = b"\n"
            i += 1
            continue
        begin = i
        while i+1 < len(lines) and lines[i].endswith(b"\\\n"):
            i += 1
        text = b"".join(lines[begin:i+1]).replace(b"\\\n", b" ")
        m = re.match(rb"[ \t]*#[ \t]*(define|undef)[ \t]+([A-Za-z_]\w*)\b(.*)", text)
        # Do not derive evidence from explicit disabled source or its alternate arms.
        directive = re.match(rb"[ \t]*#[ \t]*(if|ifdef|ifndef|endif)\b(.*)", text)
        if directive:
            if directive[1] == b"endif":
                disabled = max(0, disabled-1)
            elif disabled or directive[1] == b"if" and directive[2].strip() in (b"0", b"(0)"):
                disabled += 1
        if m and not disabled:
            kind, name, body = m.groups()
            args = re.match(rb"\([^)]*\)(.*)", body)
            definitions[name.decode()].append(bool(kind == b"define" and args
                                                   and re.search(rb"\b__LINE__\b", args[1])))
        for j in range(begin, i+1):
            lines[j] = b"\n"
        i += 1
    return b"".join(lines)


def _close(text, pos):
    depth = 1
    for match in re.finditer(rb"[(){};]", text[pos:pos+8192]):
        token = match[0]
        if token in (b"{", b"}", b";"):
            return
        depth += 1 if token == b"(" else -1
        if not depth:
            return pos+match.start()


def source_sites(source, headers=()):
    """Index logical source lines and unambiguous diagnostic calls, retaining invocation extents."""
    definitions = defaultdict(list)
    clean = _macros(_clean(source), definitions)
    if isinstance(headers, dict):
        headers = headers.values()
    elif isinstance(headers, (str, bytes)):
        headers = (headers,)
    for data in headers:
        _macros(_clean(data), definitions)
    macros = (_WARNINGS-definitions.keys()) | {n for n, matches in definitions.items() if matches == [True]}
    lines = [m.start() for m in re.finditer(b"\n", clean)]
    evidence = defaultdict(list)
    for match in re.finditer(rb"\b([A-Za-z_]\w*)\s*\(", clean):
        name = match[1].decode()
        if name not in macros and not _LOG.fullmatch(match[1]):
            continue
        last = _close(clean, match.end())
        if last is None:
            continue
        start, end = (bisect_right(lines, pos)+1 for pos in (match.start(), last))
        if name in macros:
            # Clang can locate an expanded macro at the opening or closing line.
            positions = {start, end}
        else:
            positions = {bisect_right(lines, match.end()+token.start())+1
                         for token in re.finditer(rb"\b__LINE__\b", clean[match.end():last])}
        for line in positions:
            evidence[line].append(dict(macro=name, line=line, start=start, end=end+1))
    return {line: matches[0] for line, matches in sorted(evidence.items()) if len(matches) == 1}


def arm_marks(path):
    return arm_differences.arm_ranges(Path(path))


def _move(word):
    """A32 immediate MOV or MOVW. Preserve condition, destination register and all flags."""
    decoded = scout_constants.decode(word)
    if not decoded or decoded[1] not in ("mov", "movw") or word & (1 << 20):
        return
    return word >> 28, (word >> 12) & 15, decoded[1], decoded[2]


def inspect(module, symbol, stock_body_bytes, word_offsets, sites, *, marks=None, holdout=False, split=False):
    """Read original .text with the byte offsets from a caller's completed relocation comparison."""
    result = dict(status="rejected", symbol=symbol, holdout=holdout, changed=[], unchanged=[], rejected=[])

    def reject(reason):
        result["reason"] = reason
        return result

    section = ".text."+symbol if split else ".text"
    spans = module.functions.get((section, symbol), [])
    if (module.machine != "EM_ARM" or len(spans) != 1 or section+"#1" in module.sections
            or section not in module.sections or split and not marks):
        return reject("ambiguous or unsupported text")
    start, size = spans[0]
    text, relocations = module.sections[section]
    if (start < 0 or start % 4 or size <= 0 or size % 4 or start+size > len(text)
            or len(stock_body_bytes) != size):
        return reject("unmatched body extent")
    offsets = list(word_offsets)
    if (any(type(pos) is not int or pos < 0 or pos % 4 or pos >= size for pos in offsets)
            or sorted(set(offsets)) != offsets):
        return reject("invalid word offsets")
    occupied = {pos-start for pos, _ in relocations if start-4 < pos < start+size}
    if any(pos % 4 for pos in occupied) or occupied.intersection(offsets):
        return reject("overlapping relocation")
    starts, regions = marks if marks is not None else arm_marks(module.path)
    differences = []
    for pos in range(0, size, 4):
        if pos in occupied:
            continue
        donor, = struct.unpack_from("<I", text, start+pos)
        stock, = struct.unpack_from("<I", stock_body_bytes, pos)
        different = stock != donor
        if different:
            differences.append(pos)
        a, b = _move(donor), _move(stock)
        i = bisect_right(starts, start+pos)-1
        if (i < 0 or regions[starts[i]] != {"$a"} or starts[i] % 4
                or i+1 < len(starts) and starts[i+1] < start+pos+4
                or not a or not b or a[:2] != b[:2] or a[3] not in sites
                or not 0 < b[3] < 2**31 or different and a[3] == b[3]):
            if different:
                result["rejected"].append(pos)
            continue
        item = dict(**sites[a[3]], offset=pos, donor=a[3], stock=b[3], delta=b[3]-a[3],
                    operation=a[2], stock_operation=b[2], register=a[1], predicate=a[0])
        result["changed" if different else "unchanged"].append(item)
    if differences != offsets:
        return reject("incomplete difference list")
    if result["rejected"]:
        return reject("unsupported instruction or diagnostic site")
    result["status"] = "candidate" if offsets else "unchanged"
    return result


def assess(results, start, end, delta):
    """Keep held-out sites out of inference. Never count repeated code emission as new source lines."""
    if (not all(type(n) is int for n in (start, end, delta)) or not 0 < start < end <= 2**31
            or not delta or start+delta < 1 or end+delta > 2**31):
        raise ConfigError("expected a valid half-open source line range and nonzero delta")
    report = dict(support=[], holdouts=[], conflicts=[])
    for row in results:
        for site in row["changed"] + row["unchanged"]:
            if not start <= site["donor"] < end:
                continue
            if (site["delta"] != delta or site["start"] < start or site["end"] > end
                    or row["status"] != "candidate"):
                group = "conflicts"
            else:
                group = "holdouts" if row["holdout"] else "support"
            report[group].append(dict(symbol=row["symbol"], **site))
    for group in report.values():
        group.sort(key=lambda site: (site["symbol"], site["offset"], site["donor"], site["stock"]))
    count = len({s["donor"] for s in report["support"]})
    report["distinct_lines"] = count
    report["status"] = ("conflict" if report["conflicts"] else "unsupported" if not count
                        else "single-site" if count == 1 else "supported")
    return report

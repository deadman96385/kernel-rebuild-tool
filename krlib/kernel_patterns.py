"""Name the likely reason behind open differences: shifted numbers, moved fields, changed text and missing calls.

Everything here is a lead for reading source. Nothing here decides whether a function matches.
"""
from ast import literal_eval
from collections import Counter, defaultdict
from difflib import SequenceMatcher
import re
import subprocess

from .kernel_image import TEXT

NEAR = 0x10000                                             # functions of one driver are linked together
LINES = 30000
WORD = re.compile(r"%[-+ #0]*[\d.*]*[hlzL]*(?:p[A-Za-z]*|[a-zA-Z%])|\\x01.|\\?\w+|.")
QUOTED = re.compile(r"text ('(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\")")
RODATA_END = ("__init_begin", "__inittext_begin", "_sinittext")


def _number(text):
    try:
        return int(text.removeprefix("pair "), 0)
    except ValueError:
        return None


def edit(old, new):
    """The parts of a text that changed, such as (('%lx', '%pK'),)."""
    a, b = WORD.findall(old), WORD.findall(new)
    return tuple(dict.fromkeys(("".join(a[i:j]), "".join(b[k:m]))
                               for op, i, j, k, m in SequenceMatcher(None, a, b, False).get_opcodes() if op != "equal"))


def type_ids(rows):
    """Offsets of numbers that build one changed 64-bit constant. CFI compares such a hash of the callback's type."""
    result, run = set(), []
    for at, kind, x, y in [*sorted(r for r in rows if r[1] == "value"), (1 << 40, "value", "", "")]:
        if run and at-run[-1][0] > 4:
            # Unrelated numbers next to each other, such as shifted lines, have a common or a small distance.
            if len(run) >= 3 and sum(abs(_number(n)-_number(m)) > 255 for _, m, n in run) >= 3 and \
                    len({_number(n)-_number(m) for _, m, n in run}) > 1:
                result.update(r[0] for r in run)
            run = []
        run.append((at, x, y))
    return result


def _row(kind, change, part, names, sources):
    pairs = sorted({p for n in part for p in names[n]})
    low, high = pairs[0], pairs[-1]
    row = dict(functions=len(part), places=sum(len(names[n]) for n in part), names=" ".join(part),
               files=" ".join(f"{f}({n})" for f, n in Counter(sources.get(n, "?") for n in part).most_common(3)))
    if kind == "text":
        return dict(row, pattern="text", detail=f"stock {low[0]}",
                    change="; ".join(f"{x or 'nothing'} -> {y or 'nothing'}" for x, y in change[:4]))
    if kind == "type":
        return dict(row, pattern="type", change="callback type", detail="likely another CFI type: compare the prototype of the callback")
    detail = f"stock {low[0]:#x}, built {low[1]:#x}"
    if kind == "flag":
        return dict(row, pattern="flag", change=f"bit {change[0]:#x} only in {'built' if change[1] else 'stock'}", detail=detail)
    if kind == "value" and len(pairs) > 1 and min(low) > 0 and max(high) < LINES:
        # Different numbers with one distance are __LINE__ in practice.
        return dict(row, pattern="lines", change=f"{change:+}",
                    detail=f"likely line numbers, built {low[1]} to {high[1]}: {abs(change)} "
                           f"{'too many' if change > 0 else 'missing'} above built line {low[1]}")
    if kind == "field" and len(pairs) > 1:
        detail = "lowest shifted offset: "+detail
    return dict(row, pattern={"field": "fields"}.get(kind, "number"), change=f"{change:+}", detail=detail)


def patterns(found, offsets, sources):
    """Group differences that have the same change, not only the same two values.

    `found` is {function: [(offset, kind, stock, built)]}. Numbers and fields that all shift by one distance must
    also be close together in the kernel, because small distances repeat by chance.
    """
    groups = defaultdict(lambda: defaultdict(list))
    for name, rows in found.items():
        # The address of a field is an addition, so it looks like a plain number.
        fields = {_number(y)-_number(x) for _, kind, x, y in rows if kind == "field"}
        ids = type_ids(rows)
        for at, kind, x, y in rows:
            if at in ids and kind == "value":
                groups["type", 0][name].append((_number(x), _number(y)))
            elif kind == "string":
                groups["text", edit(x, y)][name].append((x, y))
            elif kind in ("value", "field"):
                old, new = _number(x), _number(y)
                bit = old ^ new
                if kind == "value" and new-old in fields:
                    kind = "field"
                if x.startswith("pair"):
                    kind = "pair"                          # counted in registers, not bytes
                if kind == "value" and bit & bit-1 == 0 and bit >= 0x100:
                    groups["flag", (bit, new > old)][name].append((old, new))
                else:
                    groups[kind, new-old][name].append((old, new))
    result = []
    for (kind, change), names in groups.items():
        parts, last = [], None
        for name in sorted(names, key=lambda n: offsets.get(n, 0)):
            at = offsets.get(name, 0)
            if last is None or kind in ("field", "value", "pair", "type") and at-last > NEAR:
                parts.append([])
            parts[-1].append(name)
            last = at
        result.extend(_row(kind, change, part, names, sources) for part in parts)
    return sorted(result, key=lambda r: (-r["functions"], -r["places"], r["pattern"], r["names"]))


def name_of(image, off):
    """A name that stays equal when addresses move. Unnamed data is named by its contents."""
    names, away = image.locate(off)
    text = image.string(off) if away else None
    if text and len(text) > 1:
        return "text "+repr(text.decode("ascii"))
    if names and not away:
        return min(names).removesuffix(".cfi")
    if names and away < 0x1000 and off < len(image.data) and image.data[off:off+8].strip(b"\0") == b"":
        return f"{min(names)}+{away:#x}"
    return "unnamed "+image.data[off:off+8].hex() if 0 <= off < len(image.data) else "unnamed"


def explain(a, b, x, size, y, other, ra, rb):
    """Calls, texts and data that only one of two functions uses, as (only stock, only built)."""
    sides = []
    for image, reader, off, length in ((a, ra, x, size), (b, rb, y, other)):
        _, refs = reader.read(off, length)
        sides.append(Counter(("call " if kind in ("call", "jump") else "")+name_of(image, target)
                             for target, kind in refs.values() if kind != "page"))
    return sides[0]-sides[1], sides[1]-sides[0]


def named(counter):
    return "; ".join(k+(f" x{n}" if n > 1 else "") for k, n in sorted(counter.items()))


def texts(image):
    """Every text of the read-only data."""
    at = {name: off for off, _, name in image.table if name in RODATA_END+("_etext",)}
    start = at.get("_etext")
    ends = [at[n] for n in RODATA_END if n in at and start is not None and at[n] > start]
    if not ends:
        return set()
    return {t for t in image.data[start:min(ends)].split(b"\0") if len(t) > 5 and TEXT.match(t)}


def missing(a, b, rows=(), found=None):
    """Texts of only one kernel. A close partner on the other side makes it a changed text."""
    s, t = texts(a), texts(b)
    if not s or not t:
        return []
    old, new = sorted(s-t), sorted(t-s)
    users = defaultdict(set)
    for row in rows:
        for side in ("only_stock", "only_built"):
            for quoted in QUOTED.findall(row.get(side) or ""):
                users[literal_eval(quoted).encode("latin1", "replace")].add(row["symbol"])
    for name, places in (found or {}).items():
        for quoted in (q for p in places if p[1] == "string" for q in p[2:]):
            if QUOTED.fullmatch("text "+quoted):           # a long text is cut off and has no closing quote
                users[literal_eval(quoted).encode("latin1", "replace")].add(name)
    # Only a small number of texts differs, except between unrelated kernels.
    pairs = [(x, y) for x in old for y in new if min(len(x), len(y))/max(len(x), len(y)) > .5] if len(old)*len(new) < 40000 else []
    matchers = (SequenceMatcher(None, x, y, False) for x, y in pairs)
    # The quick ratio is an upper limit, so nothing close is lost.
    scores = sorted(((m.ratio(), m.a, m.b) for m in matchers if m.quick_ratio() >= .8), reverse=True)
    partner, used = {}, set()
    for score, x, y in scores:
        if score >= .8 and x not in partner and y not in used:
            partner[x] = y
            used.add(y)

    def row(status, x, y=None):
        return dict(status=status, text=repr(x.decode("ascii")), built=repr(y.decode("ascii")) if y else "",
                    functions=" ".join(sorted(users[x] | users[y] if y else users[x])))
    return [*(row("changed", x, partner[x]) for x in sorted(partner)),
            # A text that ends another one shares its bytes, so look in the whole image before calling it missing.
            *(row("stock only", x) for x in old if x not in partner and x+b"\0" not in b.data),
            *(row("built only", y) for y in new if y not in used and y+b"\0" not in a.data)]


def literal(text):
    """How a text is written in C, without the log level that a KERN_ macro adds."""
    text = re.sub("^\x01.", "", text)
    for x, y in (("\\", "\\\\"), ("\n", "\\n"), ("\t", "\\t"), ("\r", "\\r"), ('"', '\\"')):
        text = text.replace(x, y)
    return text


def search(repo, rev, rows):
    """Add the first place of each stock text in a source revision, and return how many were found.

    Texts that are split over lines or built by macros are missed, so not found means nothing.
    """
    wanted = defaultdict(list)
    for row in rows:
        if row["status"] != "built only" and len(text := literal(literal_eval(row["text"]))) > 5:
            wanted[text].append(row)
    if not wanted:
        return 0
    done = subprocess.run(["git", "-C", str(repo), "grep", "-n", "-I", "-F", "-f", "-", rev, "--", "*.c", "*.h"],
                          input="".join(t+"\n" for t in wanted), capture_output=True, text=True, encoding="utf-8", errors="replace")
    if done.returncode > 1:
        raise RuntimeError(done.stderr.strip()[-300:])
    seen = set()
    for line in done.stdout.splitlines():
        place, number, code = line.removeprefix(rev+":").split(":", 2)
        for text in wanted.keys()-seen:
            if text in code:
                seen.add(text)
                for row in wanted[text]:
                    row["found"] = f"{row.get('found', '')} {rev[:12]}:{place}:{number}".strip()
    return len(seen)

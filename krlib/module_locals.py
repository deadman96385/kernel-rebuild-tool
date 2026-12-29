"""Pair repeated ELF locals using independent names either side of a symbol run."""
from collections import Counter, defaultdict
from copy import copy
from dataclasses import dataclass
from pathlib import Path
import re


@dataclass(frozen=True)
class Local:
    name: str
    section: str
    start: int
    size: int
    function: bool
    unit: str

    @property
    def spelling(self):
        return self.name.replace(".L__const.", ".L", 1) if self.name.startswith(".L__const.") else self.name

    @property
    def token(self):
        # A matching entry does not establish the extent of a function body.
        return self.spelling, self.section, self.function, None if self.function else self.size


class Locals:
    def __init__(self, sections, symbols):
        self.names = Counter(sym.name for sym in symbols if sym.name)
        self.files = Counter()
        self.rows = []
        self.starts = Counter()
        self.intervals = defaultdict(list)
        self.siblings = defaultdict(list)
        self.variants = defaultdict(set)
        self.uses = {}
        self.at = defaultdict(list)
        strings = {}
        owner = ""
        for sym in symbols:
            kind = sym["st_info"]["type"]
            if kind == "STT_FILE":
                owner = sym.name
                self.files[owner] += 1
                continue
            idx = sym["st_shndx"]
            if not isinstance(idx, int) or not idx or kind not in ("STT_FUNC", "STT_OBJECT"):
                continue
            section, start, size = sections[idx].name, sym["st_value"], sym["st_size"]
            self.starts[section, start] += 1
            if size:
                self.intervals[section].append((start, start+size))
            if (sym["st_info"]["bind"] != "STB_LOCAL" or not sym.name or not size
                    or start+size > sections[idx]["sh_size"]):
                continue
            # Ordinary string and numeric literal labels can be renumbered by Clang.
            if sym.name.startswith(".L__func__."):
                if not section.startswith(".rodata.str") or kind != "STT_OBJECT":
                    continue
                if idx not in strings:
                    strings[idx] = sections[idx].data()
                if strings[idx][start:start+size] != sym.name.removeprefix(".L__func__.").encode()+b"\0":
                    continue
            elif sym.name.startswith(".L"):
                if (not section.startswith(".rodata") or sections[idx]["sh_flags"] & 1
                        or kind != "STT_OBJECT" or not re.fullmatch(
                            r"\.L(?:__const\.)?[A-Za-z_]\w*\.[A-Za-z_]\w*", sym.name, re.ASCII)):
                    continue
            item = Local(sym.name, section, start, size, kind == "STT_FUNC", owner)
            self.rows.append(item)
            self.siblings[item.spelling].append(start)
            self.variants[item.spelling].add((item.name, item.section, item.function))
        for positions in self.siblings.values():
            positions.sort()

    def isolated(self, item):
        return (self.starts[item.section, item.start] == 1
                and sum(lo < item.start+item.size and item.start < hi
                        for lo, hi in self.intervals[item.section]) == 1)

    def object(self, section, pos):
        for label, item in self.at.get(section, ()):
            if item.start <= pos < item.start+item.size:
                return label, item.size, pos-item.start


def pairs(stock, trial):
    """Find identical runs between two globally unique locals in the two symbol tables."""
    yield from runs(stock, trial, stock.locals.rows, trial.locals.rows)
    # ELF symbol order mixes sections. Independently check physical order within
    # each section, keeping global name, owner and occurrence constraints.
    def sections(index):
        result = defaultdict(list)
        for row in index.locals.rows:
            result[row.section].append(row)
        return {k: sorted(v, key=lambda r: r.start) for k, v in result.items()}
    left, right = sections(stock), sections(trial)
    for key in sorted(left.keys() & right.keys()):
        yield from runs(stock, trial, left[key], right[key], physical=True)


def runs(stock, trial, first, second, physical=False):
    a, b = stock.locals, trial.locals
    anchors = {item.name: i for i, item in enumerate(first)
               if a.names[item.name] == b.names[item.name] == 1
               and (not item.name.startswith(".L") or item.name.startswith(".L__func__."))}
    prior = None
    for j, current in enumerate(second):
        if current.name not in anchors:
            continue
        i = anchors[current.name]
        if prior is not None:
            lo, start = prior
            if j-start == i-lo and i-lo > 1:
                left, right = first[lo:i+1], second[start:j+1]
                if all(x.token == y.token for x, y in zip(left, right)):
                    if not physical or all(index.isolated(row) for index, rows in ((a, left), (b, right))
                                           for row in (rows[0], rows[-1])):
                        for x, y, proof in bounded(stock, trial, left, right):
                            if physical:
                                proof["order"] = "section"
                            yield x, y, proof
        prior = i, j


def bounded(stock, trial, left, right):
    a, b = stock.locals, trial.locals
    for x, y in zip(left[1:-1], right[1:-1]):
        name, unit = y.name, y.unit
        positions, other = a.siblings[x.spelling], b.siblings[y.spelling]
        if (a.names[x.name] < 2 or a.names[x.name] != b.names[name]
                or len(positions) != len(other) or len(positions) != a.names[x.name]
                or len(a.variants[x.spelling]) != 1 or len(b.variants[y.spelling]) != 1
                or positions.index(x.start) != other.index(y.start)
                or not re.fullmatch(r"(?:\.L)?[A-Za-z_][A-Za-z_0-9.]*", name)
                or name.startswith(".L__func__.")
                or not re.fullmatch(r"[A-Za-z_0-9.+-]+\.c", unit) or b.files[unit] != 1
                or unit not in (right[0].unit, right[-1].unit)
                or a.files and (x.unit != unit or a.files[unit] != 1)
                or not a.isolated(x) or not b.isolated(y)):
            continue
        if x.function:
            if any(item.section not in index.exec or item.start % 4 or item.size % 4
                   for index, item in ((stock, x), (trial, y))):
                continue
        elif (x.section not in stock.data_sections or
              stock.data_sections[x.section] != trial.data_sections.get(y.section)):
            continue
        yield x, y, dict(before=left[0].name, after=left[-1].name,
                         occurrence=positions.index(x.start)+1, siblings=len(positions),
                         interval=[list(r.token) for r in left])


def extend(index, mapped):
    """Add qualified lookups only. Keep ambiguous bare symbols and original REL operands."""
    functions = {}
    for label, item in mapped.items():
        section, pos = item.section, item.start
        if item.function:
            functions[section, label] = [(pos, item.size)]
            index.entries[section, 0, pos] = label, item.size
        else:
            index.locals.at[section].append((label, item))
    sites = {(v.section, v.start, v.name, v.size) for v in mapped.values()}
    for site, target in index.locals.uses.items():
        if target in sites:
            index.addresses[site] = (target[0], 0, target[1])
    if functions:
        for module, bodies in ((index.module, index.bodies), (index.named_module, index.named)):
            view = copy(module)
            view.functions = functions
            bodies.update(view.bodies())
            module.functions.update(functions)


def bind(stock, trial):
    """Require one occurrence in the donor unit and one stock interval for each binding."""
    counts = Counter((r.unit, r.name) for r in trial.locals.rows)
    old, new, records = {}, {}, {}
    conflicts = set()
    for x, y, proof in pairs(stock, trial):
        label = f"{y.name}@{y.unit}"
        if (counts[y.unit, y.name] != 1 or label in stock.locals.names
                or label in trial.locals.names):
            continue
        if label in old:
            if (old[label], new[label]) != (x, y):
                conflicts.add(label)
            continue
        old[label], new[label] = x, y
        records[label] = dict(symbol=y.name, stock_symbol=x.name, source=y.unit, section=y.section,
                              kind="function" if y.function else "object",
                              stock=x.start, trial=y.start, stock_size=x.size, trial_size=y.size, **proof)
    for label in conflicts:
        for mapping in (old, new, records):
            del mapping[label]
    if records:
        extend(stock, old)
        extend(trial, new)
    return records


def owned_functions(records, owners):
    """Only a unique input path from the independent Kbuild object inventory qualifies."""
    result = {}
    for label, entry in records.items():
        if entry["kind"] != "function":
            continue
        sec, name = entry["section"], entry["symbol"]
        sources = [s for s in owners.get((sec, name), ()) if Path(s).name == entry["source"]]
        if len(sources) == 1:
            result[sec, name, entry["stock"], entry["stock_size"]] = label, sources
    return result

"""Compare stock with one linked ARM kernel by aligned symbol tables. Covers assembly, repeated names and boot tables."""
from bisect import bisect_right
from collections import Counter, defaultdict
import re
import struct

from . import builtins
from .config import ConfigError

NUMBERED = re.compile(r"(.+)\.\d+")


def signed(value, bits):
    return value-(1 << bits) if value >> (bits-1) & 1 else value


class Side:
    """Named addresses of one image, in address order. Several names can share an address."""
    def __init__(self, data):
        self.data = data
        self.origin, table = builtins.symbol_table(data)
        names = defaultdict(set)
        for offset, _, name in table:
            names[offset].add(name)
            # The compiler numbers private names, so one changed variable renumbers the rest of the file.
            if short := NUMBERED.fullmatch(name):
                names[offset].add(short[1]+".*")
        self.offsets = sorted(names)
        self.names = [names[o] for o in self.offsets]
        self.index = {o: i for i, o in enumerate(self.offsets)}
        # Absolute symbols far outside the image are not kernel addresses.
        self.end = max(o for o in self.offsets if o < len(data)+(64 << 20))

    def size(self, i):
        return self.offsets[i+1]-self.offsets[i] if i+1 < len(self.offsets) else 0

    def floor(self, offset):
        return bisect_right(self.offsets, offset)-1

    def inside(self, address):
        return self.origin <= address <= self.origin+self.end


def text(value):
    """Byte 1 starts a printk level."""
    return bool(value) and all(c == 1 or 9 <= c < 127 for c in value)


def increasing(pairs):
    """Longest run of pairs that rises on both sides."""
    tails, links, last = [], [], []
    for n, (_, y) in enumerate(pairs):
        k = bisect_right(tails, y)
        if k == len(tails):
            tails.append(y)
            last.append(n)
        else:
            tails[k], last[k] = y, n
        links.append(last[k-1] if k else None)
    result, n = [], last[-1] if last else None
    while n is not None:
        result.append(pairs[n])
        n = links[n]
    return result[::-1]


def align(left, right):
    """Pair addresses by name. Repeated names pair only when both sides have as many between the same anchors."""
    where = []
    for side in (left, right):
        found = defaultdict(list)
        for i, names in enumerate(side.names):
            for name in names:
                found[name].append(i)
        where.append(found)
    unique = sorted({(v[0], where[1][n][0]) for n, v in where[0].items() if len(v) == 1 == len(where[1].get(n, ()))})
    counts = [Counter(p[k] for p in unique) for k in (0, 1)]
    anchors = increasing([p for p in unique if counts[0][p[0]] == counts[1][p[1]] == 1])
    paired = dict(anchors)
    edges = [(-1, -1), *anchors, (len(left.names), len(right.names))]
    for (a, x), (b, y) in zip(edges, edges[1:]):
        groups = [defaultdict(list), defaultdict(list)]
        for side, group, span in ((left, groups[0], range(a+1, b)), (right, groups[1], range(x+1, y))):
            for i in span:
                for name in side.names[i]:
                    group[name].append(i)
        votes = defaultdict(set)
        for name, items in groups[0].items():
            if len(items) == len(groups[1].get(name, ())):
                for i, j in zip(items, groups[1][name]):
                    votes[i].add(j)
        matched = increasing(sorted((i, next(iter(js))) for i, js in votes.items() if len(js) == 1))
        if len({j for _, j in matched}) == len(matched):
            paired.update(matched)
    return paired


class Alignment:
    """rodata holds the (start, end) addresses of read-only data in stock and in the build."""
    def __init__(self, stock, linked, rodata):
        self.stock, self.linked, self.rodata = stock, linked, rodata
        self.pairs = align(stock, linked)

    def string(self, a, b):
        """Equal text at both read-only addresses. The compiler may place it anywhere."""
        values, pools = [], []
        for side, address, (low, high) in zip((self.stock, self.linked), (a, b), self.rodata):
            if not low < address < high:
                return False
            start = address-side.origin
            values.append(side.data[start:side.data.find(b"\0", start, start+4096)+1])
            pools.append(side.data[start-8:start+24])
        if values[0] != values[1]:
            return False
        if values[0] == b"\0":
            # An empty string is the tail of another string. Require the same neighbours.
            return pools[0] == pools[1] and text(pools[0][4:8]) and text(pools[0][9:13])
        return text(values[0][:-1])

    def same(self, a, b, nested=False):
        """Both addresses name the same thing: the same place in the same symbol, or the same string."""
        if not (self.stock.inside(a) and self.linked.inside(b)):
            return False
        i, j = self.stock.floor(a-self.stock.origin), self.linked.floor(b-self.linked.origin)
        first, second = a-self.stock.origin-self.stock.offsets[i], b-self.linked.origin-self.linked.offsets[j]
        # A place inside a symbol means the same only when the symbols are equally long.
        if first == second and self.pairs.get(i) == j and (not first or self.stock.size(i) == self.linked.size(j)):
            if not first or not any(low <= x < high for x, (low, high) in zip((a, b), self.rodata)):
                return True
            # Unnamed constants follow the last named one, so position alone does not identify them.
            x, y = (side.data[p-side.origin:p-side.origin+64] for side, p in ((self.stock, a), (self.linked, b)))
            if x == y:
                return True
            if not nested and not a % 4 and not b % 4 and len(x) == len(y) == 64:
                pairs = list(zip(struct.unpack("<16I", x), struct.unpack("<16I", y)))
                if all(p == q or self.same(p, q, True) for p, q in pairs):
                    return True
        return self.string(a, b)

    def words(self, i, j):
        size = self.stock.size(i)
        if not size or size != self.linked.size(j):
            return "size-diff", None
        if size % 4 or self.stock.offsets[i] % 4 or self.linked.offsets[j] % 4:
            return "unaligned", None
        spans = []
        for side, k in ((self.stock, i), (self.linked, j)):
            data = side.data[side.offsets[k]:side.offsets[k]+size]
            if len(data) != size:
                return "outside-image", None
            spans.append(struct.unpack(f"<{size//4}I", data))
        return None, spans

    def table(self, i):
        """Boot tables and other data: every word is equal or an address of the same thing."""
        j = self.pairs.get(i)
        if j is None:
            return "unpaired", 0
        problem, spans = self.words(i, j)
        if problem == "unaligned":
            size = self.stock.size(i)                        # text, which holds no addresses
            a, b = (side.data[side.offsets[k]:side.offsets[k]+size] for side, k in ((self.stock, i), (self.linked, j)))
            return ("agree" if a == b else "data-diff"), 0
        if problem:
            return problem, 0
        checked = 0
        for a, b in zip(*spans):
            if self.stock.inside(a) or self.linked.inside(b):
                if not self.same(a, b):
                    return "target-diff", 0
                checked += 1
            elif a != b:
                return "data-diff", 0
        return "agree", checked

    def code(self, i):
        """Every word is equal, or a branch, address pair or literal that names the same thing."""
        j = self.pairs.get(i)
        if j is None:
            return "unpaired", 0
        problem, spans = self.words(i, j)
        if problem:
            return problem, 0
        starts = self.stock.origin+self.stock.offsets[i], self.linked.origin+self.linked.offsets[j]
        size, checked, low, explained, literals = 4*len(spans[0]), 0, {}, set(), set()
        for n, pair in enumerate(zip(*spans)):
            a, b = pair
            cond, group = a >> 28, a >> 25 & 7
            if cond == 15 or a >> 28 != b >> 28:
                continue
            if group == 5 and (a ^ b) >> 24 == 0:
                targets = [(s+4*n+8+4*signed(w & 0xFFFFFF, 24)) & 0xFFFFFFFF for s, w in zip(starts, pair)]
                local = [0 <= t-s < size for s, t in zip(starts, targets)]
                if all(local):
                    continue                                 # equal words are required below
                if any(local) or not self.same(*targets):
                    return "target-diff", 0
                explained.add(n)
                checked += 1
            elif (a >> 16 & 0xF7F) == 0x51F and a >> 12 == b >> 12:
                offset = (a & 0xFFF)*(1 if a >> 23 & 1 else -1)
                if 0 <= 4*n+8+offset < size:
                    literals.add((4*n+8+offset)//4)
                else:
                    targets = [s+4*n+8+(w & 0xFFF)*(1 if w >> 23 & 1 else -1) for s, w in zip(starts, pair)]
                    if not self.same(*targets):
                        return "target-diff", 0
                    explained.add(n)
                    checked += 1
            elif a >> 20 & 0xFF in (0x30, 0x34) and (a ^ b) & 0xFFF0F000 == 0:
                register = a >> 12 & 15
                values = [(w >> 4 & 0xF000) | (w & 0xFFF) for w in pair]
                if a >> 20 & 0xFF == 0x30:
                    low[register] = n, values
                    continue
                if register not in low:
                    if a != b or self.stock.inside(values[0] << 16) or self.stock.inside((values[0] << 16) | 0xFFFF):
                        return "unpaired-address", 0
                    continue
                first, lows = low[register]
                full = [(h << 16) | l for h, l in zip(values, lows)]
                if self.stock.inside(full[0]) or self.linked.inside(full[1]):
                    if not self.same(*full):
                        return "target-diff", 0
                    explained.update((first, n))
                    checked += 1
        for n, (a, b) in enumerate(zip(*spans)):
            address = self.stock.inside(a) and self.linked.inside(b)
            if n in explained:
                continue
            if a != b or n in literals and address:
                if not address or not self.same(a, b):
                    return "code-diff", 0
                checked += 1
        return "agree", checked


def compare(blob, data, rodata, wanted):
    """Check stock offsets against one build. wanted maps an offset to True when it holds data."""
    alignment = Alignment(Side(blob), Side(data), rodata)
    results = {}
    for offset, is_data in wanted.items():
        i = alignment.stock.index.get(offset)
        if i is None:
            raise ConfigError(f"no stock symbol at {offset:#x}")
        results[offset] = (alignment.table if is_data else alignment.code)(i)
    return results, alignment

"""Which page loads (ADRP) can reach each use of an address, following every branch of one ARM64 function."""
from collections import defaultdict
from functools import lru_cache

OTHER = -1                                                 # a value that is not a page load of this function
ARGUMENTS, CLOBBERED = tuple(range(8)), tuple(range(19))+(30,)
SAVED = frozenset({OTHER})
ADDRESS = 32                                               # register number plus this holds a finished address


def signed(value, bits):
    return (value ^ (1 << bits-1))-(1 << bits-1)


@lru_cache(1 << 18)
def effects(w):
    """(kind, value, registers read, registers written) of one instruction. Kinds:

    page, low (12-bit offset of the first register read), copy, spill and fill (stack slots), jump, branch, call, stop, plain.
    Reading too much only leaves a function undecided. Reading too little would hide a use, so unknown forms read every field.
    """
    d, n, a, m = w & 31, w >> 5 & 31, w >> 10 & 31, w >> 16 & 31
    group = w >> 25 & 15
    if group in (8, 9):
        form = w >> 23 & 7
        if form < 2:
            return ("page", 0, (), (d,)) if w >> 31 else ("plain", 0, (), (d,))
        if form == 5:                                      # movn, movz, movk
            return "plain", 0, (d,) if w >> 29 & 3 == 3 else (), (d,)
        if form == 6:
            return "plain", 0, (n, d) if w >> 29 & 3 == 1 else (n,), (d,)
        if form == 7:
            return "plain", 0, (n, m), (d,)
        if w & 0xffc00000 == 0x91000000:
            return "low", w >> 10 & 4095, (n,), (d,)
        return "plain", 0, (n,), (d,)
    if group in (10, 11):
        if w & 0x7c000000 == 0x14000000:
            return "call" if w >> 31 else "jump", signed(w & 0x3ffffff, 26), ARGUMENTS, CLOBBERED if w >> 31 else ()
        if w & 0xff000010 == 0x54000000:
            return "branch", signed(w >> 5 & 0x7ffff, 19), (), ()
        if w & 0x7e000000 == 0x34000000:
            return "branch", signed(w >> 5 & 0x7ffff, 19), (d,), ()
        if w & 0x7e000000 == 0x36000000:
            return "branch", signed(w >> 5 & 0x3fff, 14), (d,), ()
        if w & 0xfffffc1f == 0xd63f0000:
            return "call", None, (n, *ARGUMENTS), CLOBBERED
        if w & 0xfe000000 == 0xd6000000:                   # br, ret, eret
            return ("stop" if w & 0xfffffc1f != 0xd61f0000 else "jump"), None, (n, *ARGUMENTS), ()
        if w & 0xffe0001f == 0xd4200000:                   # brk 1 is the trap of clang, control never returns
            return "stop" if w >> 5 & 0xffff == 1 else "plain", 0, (), ()
        if w & 0xfff00000 == 0xd5300000 or w & 0xfff80000 == 0xd5280000:
            return "plain", 0, (), (d,)
        if w & 0xff000000 == 0xd5000000:
            return "plain", 0, () if d == 31 else (d,), ()
        return "plain", 0, ARGUMENTS, CLOBBERED            # svc, hvc, smc
    if group in (4, 6, 12, 14):
        return memory(w, d, n, a, m)
    if group in (5, 13):
        if w & 0xffe0ffe0 == 0xaa0003e0:
            return "copy", 0, (m,), (d,)
        if w & 0x1fe00000 == 0x1a400000:                   # conditional compare writes flags only
            return "plain", 0, (n, m), ()
        return "plain", 0, (n, m, a) if w & 0x1f000000 == 0x1b000000 else (n, m), (d,)
    if group in (7, 15):                                   # floating point and vectors touch few general registers
        if w & 0x5f20fc00 == 0x1e200000 or w & 0x5f200000 == 0x1e000000:
            return ("plain", 0, (n,), ()) if w >> 16 & 7 in (2, 3, 7) else ("plain", 0, (), (d,))
        if w & 0x9fe0f400 == 0x0e002400 or w & 0x9fe0fc00 == 0x0e003c00:    # smov, umov
            return "plain", 0, (), (d,)
        if w & 0x9fe0ec00 == 0x0e000c00:                   # dup and ins from a general register
            return "plain", 0, (n,), ()
        return "plain", 0, (), ()
    return "plain", 0, (d, n, a, m), (d,)


def bits(w):
    """Width of a value that a mask, a bit field or a shift leaves with at most 8 bits, else 0."""
    low, high = w >> 16 & 63, w >> 10 & 63
    width = 0
    if w & 0x7f800000 == 0x12000000 and not low:           # and with 2^n - 1
        width = high+1 if w >> 22 & 1 or not w >> 31 and high < 31 else 0
    elif w & 0x7f800000 == 0x53000000 and high >= low:     # ubfx, lsr
        width = high-low+1
    return width if width <= 8 else 0


def memory(w, d, n, a, m):
    vector, load = w >> 26 & 1, w >> 22 & 1
    data = () if vector else (d,)
    if w & 0x3f000000 == 0x08000000:                       # exclusive, ordered, compare and swap
        return "plain", 0, (n, d, a, m), (d, a, m) if load else (m,)
    if w & 0x3b000000 == 0x18000000:                       # literal
        return "plain", 0, (), data if w >> 30 != 3 else ()
    if w & 0x3a000000 == 0x28000000:                       # pairs
        pair = () if vector else (d, a)
        moved = (n,) if w >> 23 & 1 else ()
        if w & 0xffc00000 in (0xa9000000, 0xa9400000) and n in (29, 31):
            return "fill" if load else "spill", (n, 8*signed(w >> 15 & 127, 7)), pair, pair
        return "plain", 0, (n,)+(() if load else pair), moved+(pair if load else ())
    if w & 0x3a000000 == 0x38000000:
        op = w >> 22 & 3
        prefetch = not vector and op == 2 and w >> 30 == 3
        reads, writes = ((n,)+data, ()) if not op or vector else ((n,), () if prefetch else data)
        if w >> 24 & 1:
            scale = 4 if vector and w >> 23 & 1 else w >> 30
            offset = (w >> 10 & 4095) << scale
            if not vector and w >> 30 == 3 and op < 2 and n in (29, 31):
                return "fill" if op else "spill", (n, offset), (d,), (d,)
            return "low", offset, reads, writes
        if w >> 21 & 1:                                    # register offset, or an atomic operation
            return ("plain", 0, reads+(m,), writes) if a & 3 == 2 else ("plain", 0, (n, m, d), (d,))
        if a & 3 == 0 and not vector and w >> 30 == 3 and op < 2 and n in (29, 31):
            return "fill" if op else "spill", (n, signed(w >> 12 & 511, 9)), (d,), (d,)
        return "plain", 0, reads, writes+((n,) if a & 1 else ())
    if w & 0xbe000000 == 0x0c000000:                       # vector structures
        return "plain", 0, (n, m), (n,) if w >> 23 & 1 else ()
    return "plain", 0, (d, n, a, m), (d,)


def recoveries(fixups, start, count):
    """{instruction: where it continues after a fault}, both within the function."""
    if not fixups:
        return {}
    found = ((i, fixups.get(start+4*i, -1)-start) for i in range(count))
    return {i: target//4 for i, target in found if 0 <= target < 4*count}


class Flow:
    """`uses` lists what each page load reaches: {index: {(instruction, kind)}}, where kind is low, argument or other.
    `lows` gives every page load that can supply the base of an offset instruction, with OTHER for anything else.
    `tables` holds the case targets of each switch.
    `complete` is False when a switch cannot be read or some code has no known way in, so an unseen branch could exist."""
    def __init__(self, words, start=0, data=b"", fixups=None):
        self.words, self.start, self.data, self.tables, count = words, start, data, {}, len(words)
        self.info = [effects(w) for w in words]
        starts, targets = {0}, {}
        for i, (kind, value, _, _) in enumerate(self.info):
            if kind in ("branch", "jump", "stop"):
                if i+1 < count:
                    starts.add(i+1)
                if kind != "stop" and value is not None and 0 <= i+value < count:
                    targets[i] = i+value
                    starts.add(i+value)
        frames = [w >> 10 & 4095 for w in words if w & 0xffc003ff == 0x910003fd]    # add x29, sp, #size
        self.frame = frames[0] if len(frames) == 1 else None
        self.recover = recover = recoveries(fixups, start, count)
        for i, target in recover.items():
            starts |= {target, i+1} if i+1 < count else {target}
        self.targets = targets
        while not (before := self.solve(starts, recover)):
            pass
        order, ends = self.order, self.ends
        for at, guard in self.sparse.items():
            if not self.guarded(at, *guard):
                self.tables[at] = ()
        self.uses, self.lows = defaultdict(set), {}
        for block, state in before.items():
            self.walk(block, ends[block], dict(state), record=True)
        self.dead = [b for b in order if b not in before and not self.idle(b, ends[b])]
        self.complete = all(self.tables.values()) and not self.dead

    def moved(self, words, start, fixups):
        """The flow of a copy whose addresses alone differ, or None when the words may flow differently."""
        if self.tables or len(words) != len(self.words) or recoveries(fixups, start, len(words)) != self.recover:
            return None
        info = self.info
        for i, (old, new) in enumerate(zip(self.words, words)):
            if old == new:
                continue
            kind, value, reads, writes = self.info[i]
            other = effects(new)
            if other[0] != kind or other[2:] != (reads, writes):
                return None
            if kind in ("jump", "branch", "call"):
                if value is None or 0 <= i+value < len(words) or 0 <= i+other[1] < len(words):
                    return None
            elif kind != "page" and i not in self.lows:
                return None
            info = list(info) if info is self.info else info
            info[i] = other
        copy = object.__new__(Flow)
        copy.__dict__.update(self.__dict__, words=words, info=info, start=start)
        return copy

    def solve(self, starts, recover):
        """State before each reachable block, or None after a switch showed that a block has another way in."""
        order = self.order = sorted(starts)
        ends = self.ends = dict(zip(order, order[1:]+[len(self.words)]))
        before, self.formed, self.tables, todo = {0: {}}, {}, {}, [0]
        self.sparse = {}
        while todo:
            block = todo.pop()
            state = self.walk(block, ends[block], dict(before[block]))
            last = ends[block]-1
            following = [self.targets[last]] if last in self.targets else []
            if last in recover:
                following.append(recover[last])
            if self.words[last] & 0xfffffc1f == 0xd61f0000 and (shape := self.shape(last)):
                self.tables[last] = self.switch(shape)
                following += sorted(set(self.tables[last]))
                if not starts.issuperset(following):
                    starts.update(following)
                    return None
            if self.info[last][0] not in ("jump", "stop") and last+1 < len(self.words):
                following.append(last+1)
            for target in following:
                old = before.get(target)
                if old is None:
                    before[target] = dict(state)
                else:
                    # A place that only one side knows holds something else on the other.
                    new = {k: old.get(k, SAVED) | state.get(k, SAVED) for k in old.keys() | state.keys()}
                    if new == old:
                        continue
                    before[target] = new
                if target not in todo:
                    todo.append(target)
        return before

    def idle(self, start, end):
        """Padding, or a lone jump to another function such as a CFI jump table entry."""
        return (all(w in (0, 0xd503201f) for w in self.words[start:end]) or
                end == start+1 and self.info[start][0] == "jump" and start not in self.targets)

    @staticmethod
    def forget(state):
        for slot in [k for k in state if type(k) is tuple]:
            del state[slot]

    def writer(self, at, reg):
        """The closest earlier instruction that writes a register, without leaving straight code."""
        for i in range(at-1, max(at-24, -1), -1):
            if reg in self.info[i][3]:
                return i
            if self.info[i][0] in ("branch", "jump", "stop"):
                break
        return None

    def origin(self, path, k, reg):
        """Where a value comes from, looking through copies and masks: (register, instruction or None)."""
        for i in path[k:]:
            if reg in self.info[i][3]:
                word = self.words[i]
                if word & 0x7fe0ffe0 == 0x2a0003e0:        # mov
                    reg = word >> 16 & 31
                elif word & 0x7f800000 == 0x12000000:      # and with a mask, where the check used the same mask or a wider one
                    reg = word >> 5 & 31
                else:
                    return reg, i
        return reg, None

    def sparse_guard(self, block, load):
        """A five-bit index with the interval [1,28] dispatched by straight code."""
        if block == 0 or self.info[block-1][0] not in ("jump", "stop"):
            return
        ways = [i for i, target in self.targets.items() if target == block]
        if len(ways) != 1:
            return
        branch = ways[0]
        if branch < 2 or self.words[branch] & 0xff00001f != 0x54000002:  # b.hs to the table
            return
        sub, cmp = self.words[branch-2:branch]
        index = self.words[load] >> 16 & 31
        if (index == 31 or sub & 0xfffffc00 != 0x51000400 or sub >> 5 & 31 != index
                or sub & 31 in (31, index) or cmp != 0x7100701f | (sub & 31) << 5):
            return
        if any(index in self.info[i][3] for i in range(block, load)):
            return
        return branch, index

    def guarded(self, at, block, branch, index):
        """Check the final graph, including edges discovered through other tables."""
        incoming = defaultdict(set)
        for i, info in enumerate(self.info):
            if info[0] not in ("jump", "stop") and i+1 < len(self.words):
                incoming[i+1].add(i)
            if i in self.targets:
                incoming[self.targets[i]].add(i)
            for target in self.tables.get(i, ()):
                incoming[target].add(i)
        # A fault recovery is an unknown definition. It can also bypass a guard.
        for target in self.recover.values():
            incoming[target].add(-1)
        if incoming[block] != {branch} or any(incoming[i] != {i-1}
                for i in (*range(block+1, at+1), branch-1, branch)):
            return False
        # Follow every reaching definition of the actual index register. Loops
        # can preserve a checked value, but paths starting at entry cannot.
        work, seen, masked = [branch-2], set(), False
        while work:
            i = work.pop()
            if i in seen:
                continue
            seen.add(i)
            if i == 0 or not incoming[i]:
                return False
            for prev in incoming[i]:
                if prev < 0:
                    return False
                if index in self.info[prev][3]:
                    if self.words[prev] & 0xfffffc00 != 0x12001000:  # and wD,wN,#31
                        return False
                    masked = True
                else:
                    work.append(prev)
        return masked

    def labels(self, at):
        """The index of each case in `tables`. A sparse switch skips the indices that never reach its table."""
        return (0, 29, 30, 31) if at in self.sparse else range(len(self.tables.get(at, ())))

    def shape(self, at):
        """(instruction that forms the table address or None, case base, entry size, entries) of a switch, None for a tail call.

        Clang emits: adr BASE, ldrb or ldrh ENTRY from [TABLE, INDEX], add TARGET = BASE + 4*ENTRY, br TARGET.
        """
        words = self.words
        add = self.writer(at, words[at] >> 5 & 31)
        if add is None or words[add] & 0xffe0fc00 != 0x8b000800:
            return None
        base, load = self.writer(add, words[add] >> 5 & 31), self.writer(add, words[add] >> 16 & 31)
        if base is None or load is None or words[base] & 0x9f000000 != 0x10000000:
            return -1, 0, 1, 0
        size = {0x38606800: 1, 0x38604800: 1, 0x78607800: 2, 0x78605800: 2}.get(words[load] & 0xffe0fc00)
        block = max((b for b in self.ends if b <= at), default=0)
        limit = block-1
        if limit < 0 or words[limit] & 0xff00001f != 0x54000008:             # not b.hi, so look for b.ls to this block
            ways = [i for i, target in self.targets.items() if target == block]
            falls = limit >= 0 and self.info[limit][0] not in ("jump", "stop")
            limit = ways[0] if len(ways) == 1 and not falls and words[ways[0]] & 0xff00001f == 0x54000009 else None
        if not size:
            return -1, 0, 1, 0
        case = base+signed((words[base] >> 29 & 3) | (words[base] >> 3 & 0x1ffffc), 21)//4
        if (guard := self.sparse_guard(block, load)) is not None:
            self.sparse[at] = (block, *guard)
            return load, case, size, 32, self.labels(at)
        path = [*range(load-1, block-1, -1), *(range(limit-1, max(limit-40, -1), -1) if limit is not None else ())]
        check = next((k for k, i in enumerate(path) if limit is not None and i in range(limit) and i not in range(block, load)
                      and words[i] & 0x7fc0001f == 0x7100001f), None)
        # The limit counts only if the checked value is the index.
        if check is None or self.origin(path, 0, words[load] >> 16 & 31) != self.origin(path, check, words[path[check]] >> 5 & 31):
            made = next((i for i in path if words[load] >> 16 & 31 in self.info[i][3]), None)
            if made is not None and (width := bits(words[made])):
                return load, case, size, 1 << width        # too few bits to need a check
            return -1, 0, 1, 0
        check = path[check]
        return load, case, size, (words[check] >> 10 & 4095)+1

    def cases(self, case, size, count, table, labels=None):
        """Target of every case, or nothing when one falls outside the function."""
        raw = self.data[table:table+size*count] if table >= 0 else b""
        if len(raw) != size*count:
            return ()
        labels = range(count) if labels is None else labels
        found = tuple(case+int.from_bytes(raw[k*size:(k+1)*size], "little") for k in labels)
        return found if len(raw) == size*count and all(0 <= t < len(self.words) for t in found) else ()

    def address(self, page, low):
        word = self.words[page]
        pages = signed((word >> 29 & 3) | (word >> 3 & 0x1ffffc), 21)
        return (self.start+4*page & ~4095)+(pages << 12)+self.info[low][1]

    def switch(self, shape):
        """Case targets when exactly one table can reach this switch, or nothing."""
        load, case, size, count, *labels = shape
        if load < 0:
            return ()
        known = self.formed.get(load, SAVED)
        if not known or OTHER in known:
            return ()
        tables = {self.address(page, low) for page, low in known}
        if len(tables) != 1:
            return ()
        return self.cases(case, size, count, next(iter(tables)), *labels)

    def walk(self, start, end, state, record=False):
        """State after a block. It maps registers and stack slots to page loads, and omits all others."""
        for i in range(start, end):
            kind, value, reads, writes = self.info[i]
            if kind == "page":
                state[writes[0]] = frozenset({i})
                state.pop(writes[0]+ADDRESS, None)
                continue
            word = self.words[i]
            if word & 0xbfe00c00 == 0x38600800:            # may read a table
                self.formed[i] = state.get((word >> 5 & 31)+ADDRESS, SAVED)
            formed = None
            if word & 0xffc00000 == 0x91000000 and (pages := state.get(reads[0])):
                formed = frozenset((k, i) if k != OTHER else OTHER for k in pages)
            moved = state.get(reads[0]) if kind == "copy" else None
            if kind == "copy":
                formed = state.get(reads[0]+ADDRESS)
            if kind == "spill" or kind == "fill":
                base, at = value
                if base == 29 and self.frame is not None:
                    base, at = 31, at+self.frame
                for k, reg in enumerate(reads):
                    for extra in (0, ADDRESS):
                        slot = base, at+8*k, extra
                        source, target = (reg+extra, slot) if kind == "spill" else (slot, reg+extra)
                        state.pop(target, None)
                        if source in state and reg != 31:
                            state[target] = state[source]
                continue
            if self.words[i] >> 25 & 5 == 4 and self.words[i] >> 5 & 31 in (29, 31):
                self.forget(state)                         # may overwrite part of a slot
            if record and state and kind != "copy":
                for position, reg in enumerate(reads):
                    if reg == 31 or reg not in state:
                        continue
                    if kind == "low" and not position:
                        self.lows[i] = state[reg]
                        how = "low"
                    elif reads[-8:] == ARGUMENTS and position >= len(reads)-8:
                        how = "argument"                   # possibly only a leftover
                    else:
                        how = "other"
                    for load in state[reg]:
                        if load != OTHER:
                            self.uses[load].add((i, how))
            for reg in writes:
                state.pop(reg, None)
                state.pop(reg+ADDRESS, None)
                if self.words[i] & 0x1f000000 == 0x11000000 and reg == 31 or reg == 29 and self.frame is None:
                    self.forget(state)                     # the stack moved, so its slots have other names now
            if formed and writes[0] != 31:
                state[writes[0]+ADDRESS] = formed
            if moved and writes[0] != 31:
                state[writes[0]] = moved
        return state

"""Full A32 relocatable function comparisons with independent local target checks."""
from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import sha256
import struct

from elftools.elf.elffile import ELFFile

from . import arm_differences, elfmod, kernel_trial
from .config import ConfigError
from .module_locals import Locals
from .module_tables import Tables, table_identities


class Index:
    def __init__(self, path, stem):
        self.module = elfmod.Module(path)
        if self.module.field("name") != [stem] or self.module.problems:
            raise ConfigError(f"unbound module name {stem} in {path}")
        self.entries = kernel_trial.layout(path)
        self.bodies = self.module.bodies()
        self.named_module = elfmod.Module(path, named_arm_calls=True)
        self.named = self.named_module.bodies()
        self.marks = defaultdict(lambda: defaultdict(set))
        self.exec = set()
        self.addresses = {}
        self.data_ranges = defaultdict(list)
        with path.open("rb") as f:
            elf = ELFFile(f)
            sections = list(elf.iter_sections())
            names = Counter(s.name for s in sections)
            self.exec.update(s.name for s in sections if names[s.name] == 1 and s["sh_flags"] & 6 == 6)
            self.data_sections = {s.name: (s["sh_type"], s["sh_flags"], s["sh_addralign"])
                                  for s in sections if names[s.name] == 1 and s["sh_flags"] & 6 == 2
                                  and s.name in self.module.sections and s["sh_type"] in ("SHT_NOBITS", "SHT_PROGBITS")}
            symbols = list(elf.get_section_by_name(".symtab").iter_symbols())
            self.locals = Locals(sections, symbols)
            for sym in symbols:
                section, kind = sym["st_shndx"], sym.name.split(".")[0]
                if isinstance(section, int) and kind in ("$a", "$d", "$t"):
                    self.marks[sections[section].name][sym["st_value"]].add(kind)
                if isinstance(section, int) and sym["st_size"] and sym["st_info"]["type"] == "STT_OBJECT":
                    start = sym["st_value"]
                    self.data_ranges[sections[section].name].append((start, start+sym["st_size"]))
            # A zero-addend MOVW/MOVT names one specific ELF symbol. A
            # section offset alone cannot establish which object was meant.
            for rel in sections:
                if rel["sh_type"] != "SHT_REL" or sections[rel["sh_link"]].name != ".symtab":
                    continue
                sec = sections[rel["sh_info"]]
                if sec.name not in self.exec:
                    continue
                raw = sec.data()
                for pos, info in struct.iter_unpack("<II", rel.data()):
                    kind = info & 255
                    if kind not in (43, 44) or pos % 4 or pos+4 > len(raw):
                        continue
                    word, = struct.unpack_from("<I", raw, pos)
                    if word >> 28 == 15 or word & 0x0fff0fff != {43: 0x03000000, 44: 0x03400000}[kind]:
                        continue
                    sym = symbols[info >> 8]
                    idx = sym["st_shndx"]
                    if isinstance(idx, int) and sym["st_info"]["type"] in ("STT_OBJECT", "STT_FUNC"):
                        entry = sections[idx].name, 0, sym["st_value"]
                        if self.entries.get(entry) == (sym.name, sym["st_size"]):
                            self.addresses[sec.name, pos, kind] = entry
                        elif sym["st_info"]["bind"] == "STB_LOCAL":
                            self.locals.uses[sec.name, pos, kind] = (entry[0], entry[2], sym.name, sym["st_size"])
        self.positions = {section: sorted(self.marks[section]) for section in self.exec}
        self.objects = defaultdict(list)
        for (section, _, start), (name, size) in self.entries.items():
            self.objects[section].append((start, size, name))
        self.children, self.constants = table_identities(self, sections, symbols)

    def identity(self, section, pos):
        """Require a single sized symbol and preserve its interior displacement."""
        options = [(name, size, pos-start) for start, size, name in self.objects[section]
                   if start <= pos < start+size]
        return options[0] if len(options) == 1 else None

    def branch(self, section, pos):
        name, size = self.entries.get((section, 0, pos), (None, None))
        if section in self.exec and self.module.functions.get((section, name)) == [(pos, size)]:
            return name

    def instructions(self, key):
        """Label resolved in-section branches, including those with no ELF relocation."""
        section, symbol = key
        code, refs = self.bodies[key]
        start, size = self.module.functions[key][0]
        if (section not in self.exec or start % 4 or size % 4 or size != len(code)
                or self.branch(section, start) != symbol):
            return
        marks = self.positions[section]
        if any(start <= p < start+size and p % 4 for p in marks):
            return
        reloc = {p for p, _ in refs}
        if len(reloc) != len(refs) or any(p % 4 or p+4 > size for p in reloc):
            return
        result = []
        for off in range(0, size, 4):
            pos = start+off
            i = bisect_right(marks, pos)-1
            if i < 0:
                return
            tag = self.marks[section][marks[i]]
            if tag == {"$d"}:
                result.append((off, "data"))
                continue
            if tag != {"$a"}:
                return
            word, = struct.unpack_from("<I", code, off)
            if off in reloc or (word >> 25) & 7 != 5:
                continue
            if word >> 28 == 15:
                return
            dst = arm_differences.destination(word, pos)
            if not start <= dst < start+size:
                name = self.branch(section, dst)
                if not name:
                    return
                result.append((off, name))
        return result


def local_object(a, b, section, at):
    """Check the referenced object, its relative address and each initialized pointer."""
    item = a.identity(section, at)
    if not item or item != b.identity(section, at):
        return
    name, size, delta = item
    start = at-delta
    if section not in a.module.sections or section not in b.module.sections:
        return
    left, lrefs = a.module.sections[section]
    right, rrefs = b.module.sections[section]
    end = start+size
    if not left and not right:
        if end <= min(t.get(("size", 0), 0) for t in (lrefs, rrefs)):
            return name
        return
    if end > min(len(left), len(right)) or left[start:end] != right[start:end]:
        return

    def within(table):
        return {(p, kind): t for (p, kind), t in table.items() if p < end and p+4 > start}

    refs = within(lrefs)
    if refs != within(rrefs):
        return
    for (pos, kind), targets in refs.items():
        if kind != 2 or len(targets) != 1 or pos % 4 or pos < start or pos+4 > end:
            return
        t = targets[0]
        if t[0] == "string" or t[0] == "external" and t[2] == 0:
            continue
        if t == ("module", "__this_module", 0):
            continue
        if t[1] != 0:
            return
        if t[0] in a.exec:
            caller = a.branch(t[0], t[2])
            if not caller or caller != b.branch(t[0], t[2]):
                return
        else:
            owner = a.identity(t[0], t[2])
            if not owner or owner != b.identity(t[0], t[2]):
                return
    return name


def target_name(a, b, kind, target):
    if kind not in (2, 28, 29, 43, 44):
        return
    if target[0] == "external":
        if target[2] == (-8 if kind in (28, 29) else 0):
            return target[1]
        return
    if target[0] == "string":
        if kind not in (28, 29):
            return "string:"+sha256(target[1]+b"\0").hexdigest()
        return
    if target == ("module", "__this_module", 0) and kind in (2, 43, 44):
        return "__this_module"
    section, which, pos = target
    if which != 0 or section == "module":
        return
    if section in a.exec:
        if kind in (28, 29):
            pos += 8
        label = a.branch(section, pos)
        if label and b.branch(section, pos) == label:
            return label
        if kind == 2:
            owner = a.identity(section, pos)
            if owner and owner == b.identity(section, pos):
                return f"{owner[0]}+{owner[2]}"
        return
    if kind not in (28, 29):
        return local_object(a, b, section, pos)


def moved_address(a, b, key, offset, kind, left, right, tables=None, roots=None):
    """Prove each half of a relocated named address from its original REL entry."""
    if left[0] != right[0] or left[1] or right[1]:
        return
    section = left[0]
    for index, entry in ((a, left), (b, right)):
        start, _ = index.module.functions[key][0]
        site = start+offset
        marks = index.positions[key[0]]
        i = bisect_right(marks, site)-1
        if (index.addresses.get((key[0], site, kind)) != entry or i < 0 or
                index.marks[key[0]][marks[i]] != {"$a"}):
            return
    if section in a.exec or section in b.exec:
        label = a.branch(section, left[2])
        return label if label and label == b.branch(section, right[2]) else None
    if tables is not None:
        label = tables.prove(left, right, caller=key[1])
        if label:
            roots.add(label)
        return label
    identity = a.identity(section, left[2])
    if not identity or identity[2] or identity != b.identity(section, right[2]):
        return
    name, size, _ = identity
    values = []
    for index, start in ((a, left[2]), (b, right[2])):
        if section not in index.module.sections:
            return
        data, refs = index.module.sections[section]
        end = start+size
        if not data and end <= refs.get(("size", 0), 0):
            values.append(None)
        elif data and end <= len(data) and not any(start < p+4 and p < end for p, _ in refs):
            values.append(data[start:end])
        else:
            return
    return name if values[0] == values[1] else None


def landing_relocation(index, key, dest):
    """Classify an A32 case entry. Its operand must still pass verify() independently."""
    code, refs = index.bodies[key]
    kinds = [kind for pos, kind in refs if pos == dest]
    if not kinds:
        return "plain"
    if len(kinds) != 1 or dest+4 > len(code):
        return
    kind, = kinds
    word, = struct.unpack_from("<I", code, dest)
    if kind == 43 and word & 0xffff0fff == 0xe3000000 and (word >> 12) & 15 != 15:
        return "movw"
    if (kind, word) in ((28, 0xeb000000), (29, 0xea000000)):
        targets = index.named[key][1][dest, kind]
        if (len(targets) == 1 and targets[0][0] in ("function", "external")
                and targets[0][1] and targets[0][2] == -8):
            return "bl" if kind == 28 else "b"


def moved_targets(a, b, key, tables=None, roots=None):
    """Compare original ARM relocation semantics independent of section layout.

    Require the original symbol and bias for calls and address loads.
    Intra-function pointers must stay in this caller at the same offset.
    """
    left, right = a.named[key], b.named[key]
    if not left or not right:
        return
    old, new = a.bodies[key][1], b.bodies[key][1]
    moved = {}
    if not (old.keys() == new.keys() == left[1].keys() == right[1].keys()):
        return
    for loc in old:
        if old[loc] == new[loc]:
            continue
        off, kind = loc
        if any(len(table[loc]) != 1 for table in (old, new, left[1], right[1])):
            return
        t = left[1][loc][0]
        landing = None
        if kind in (43, 44):
            label = moved_address(a, b, key, off, kind, old[loc][0], new[loc][0])
            if not label and tables is not None:
                label = moved_address(a, b, key, off, kind, old[loc][0], new[loc][0], tables, roots)
            if not label:
                return
        elif left[1][loc] != right[1][loc]:
            return
        elif kind in (28, 29) and t[0] == "function" and t[2] == -8:
            label = t[1]
            if off < 0 or off % 4 or off+4 > len(left[0]) or old[loc][0][0] != new[loc][0][0]:
                return
            word, = struct.unpack_from("<I", left[0], off)
            if word >> 28 == 15 or (word >> 25) & 7 != 5:
                return
            for index, source in ((a, old), (b, new)):
                start, _ = index.module.functions[key][0]
                marks = index.positions[key[0]]
                i = bisect_right(marks, start+off)-1
                if i < 0 or index.marks[key[0]][marks[i]] != {"$a"}:
                    return
                section, which, pos = source[loc][0]
                if which or index.branch(section, pos+8) != label:
                    return
        elif kind == 2 and t[0] == "in-function":
            dest = t[1]
            label = f"+{dest}"
            for index, source in ((a, old), (b, new)):
                start, size = index.module.functions[key][0]
                if (key[0] != ".text" or dest % 4 or not 0 <= dest < size or
                        source[loc] != ((".text", 0, start+dest),)):
                    return
                marks = index.positions[".text"]
                for relative, required in [(off, "$d"), (dest, "$a")]:
                    i = bisect_right(marks, start+relative)-1
                    if i < 0 or index.marks[".text"][marks[i]] != {required}:
                        return
            landing = landing_relocation(a, key, dest)
            if not landing or landing != landing_relocation(b, key, dest):
                return
            if landing in ("b", "bl"):
                operand = dest, 28 if landing == "bl" else 29
                if left[1][operand] != right[1][operand]:
                    return
        else:
            return
        moved[loc] = dict(offset=off, target=label, kind=kind, stock=old[loc][0], trial=new[loc][0])
        if landing and landing != "plain":
            moved[loc]["landing"] = dict(offset=dest, instruction=landing)
    return moved


def reencode_calls(a, b, key):
    """Rebuild the exact stock A32 B/BL words from independently resolved entries."""
    left, refs = a.bodies[key]
    trial, new_refs = b.bodies[key]
    if len(left) % 4 or refs.keys() != new_refs.keys():
        return
    stock_start, _ = a.module.functions[key][0]
    trial_start, _ = b.module.functions[key][0]
    relocated = {p for p, _ in refs}
    changes = []
    for off in range(0, len(left), 4):
        word, = struct.unpack_from("<I", trial, off)
        original, = struct.unpack_from("<I", left, off)
        if original == word:
            continue
        if off in relocated or word >> 28 == 15 or (word >> 25) & 7 != 5:
            return
        dest = arm_differences.destination(word, trial_start+off)
        label = b.branch(key[0], dest)
        if not label or label == key[1]:
            return
        spans = a.module.functions.get((key[0], label), [])
        if len(spans) != 1 or a.branch(key[0], spans[0][0]) != label:
            return
        target = spans[0][0]
        for index, start, at in ((a, stock_start, target), (b, trial_start, dest)):
            if start <= at < start+len(left):
                return
            marks = index.positions[key[0]]
            for address in (start+off, at):
                i = bisect_right(marks, address)-1
                if i < 0 or index.marks[key[0]][marks[i]] != {"$a"}:
                    return
        delta = target-(stock_start+off+8)
        if delta % 4 or not -(1 << 25) <= delta < (1 << 25):
            return
        encoded = (word & 0xff000000) | ((delta//4) & 0xffffff)
        if encoded != original:
            return
        changes.append(dict(offset=off, target=label, stock=target, trial=dest,
                            stock_word=original, trial_word=word))
    return changes


def private_jump_table(a, b, key):
    """Prove one bounded A32 switch inside identically placed, privately bound functions."""
    section, label = key
    if (section != ".text" or "@" not in label or a.bodies[key] != b.bodies[key]
            or not a.named.get(key) or a.named[key] != b.named.get(key)):
        return
    code, refs = a.bodies[key]
    named_code, named_refs = a.named[key]
    places = sorted(pos for pos, kind in refs if kind == 2)
    if (len(places) < 2 or named_code != code or refs.keys() != named_refs.keys()
            or len(refs) != len({pos for pos, _ in refs})):
        return
    first, end = places[0], places[-1]+4
    if (first < 16 or first % 4 or end >= len(code) or places != list(range(first, end, 4))
            or any(first-16 <= pos < first for pos, _ in refs) or any(code[first:end])):
        return
    # CMP index, #last_slot / BHI default / ADD base, pc, #0 / LDR pc, [base, index, LSL #2]
    cmp_word, branch, add, load = struct.unpack_from("<4I", code, first-16)
    index_reg, base = (cmp_word >> 16) & 15, (add >> 12) & 15
    if (index_reg >= 13 or base >= 13 or index_reg == base
            or cmp_word & 0xfff0ff00 != 0xe3500000 or (cmp_word & 255)+1 != len(places)
            or branch >> 24 != 0x8a or add & 0xffff0fff != 0xe28f0000
            or load != (0xe790f100 | base << 16 | index_reg)):
        return
    default = arm_differences.destination(branch, first-12)
    spans = a.module.functions.get(key, [])
    if len(spans) != 1 or spans != b.module.functions.get(key):
        return
    start, size = spans[0]
    if start % 4 or size % 4 or size != len(code) or not 0 <= default < size:
        return
    targets = []
    for pos in places:
        operands = named_refs[pos, 2]
        if len(operands) != 1 or len(operands[0]) != 2 or operands[0][0] != "in-function":
            return
        dest = operands[0][1]
        if (dest % 4 or not 0 < dest < size or refs[pos, 2] != ((section, 0, start+dest),)
                or any(landing_relocation(idx, key, dest) != "plain" for idx in (a, b))):
            return
        targets.append(dest)
    for idx in (a, b):
        if idx.branch(section, start) != label:
            return
        marks = idx.positions[section]
        for offsets, tag in ((places, "$d"), ([*range(first-16, first, 4), default, end, *targets], "$a")):
            for pos in offsets:
                i = bisect_right(marks, start+pos)-1
                if i < 0 or idx.marks[section][marks[i]] != {tag}:
                    return
    return dict(offset=first, default=default, targets=targets, index_register=index_reg, base_register=base)


def verify(a, b, key, tables=None, *, private_jumps=False):
    left, right = a.bodies.get(key), b.bodies.get(key)
    if not left or not right:
        return dict(status="ambiguous" if key in b.bodies else "missing-source")
    if len(left[0]) != len(right[0]):
        return dict(status="size-diff")
    calls = [] if left[0] == right[0] else reencode_calls(a, b, key)
    if calls is None:
        return dict(status="code-diff")
    moved, roots = {}, set()
    if tables is None:
        tables = Tables(a, b)
    if left[1] != right[1]:
        moved = moved_targets(a, b, key, tables, roots)
        if not moved:
            return dict(status="relocation-diff")
    branches = a.instructions(key)
    if branches is None or branches != b.instructions(key):
        return dict(status="unresolved-branch")
    checked = []
    jump = None
    for (pos, kind), targets in sorted(left[1].items()):
        if (pos, kind) in moved:
            label = moved[pos, kind]["target"]
        else:
            label = target_name(a, b, kind, targets[0]) if len(targets) == 1 else None
            if not label and len(targets) == 1 and kind in (43, 44) and targets[0][0] in a.data_sections:
                label = moved_address(a, b, key, pos, kind, targets[0], targets[0], tables, roots)
            if not label and private_jumps and kind == 2:
                jump = jump or private_jump_table(a, b, key)
                if jump:
                    label = "+"+str(jump["targets"][(pos-jump["offset"])//4])
        if not label:
            return dict(status="unresolved", offset=pos, relocation=kind)
        checked.append((pos, kind, label))
    return dict(status="agree", size=len(left[0]), code_sha256=sha256(left[0]).hexdigest(),
                **({"tables": sorted(roots)} if roots else {}),
                **({"private_jump_table": jump} if jump else {}),
                calls=[pair for pair in branches if pair[1] != "data"], relocations=checked,
                reencoded=calls, trial_code_sha256=sha256(right[0]).hexdigest(),
                moved=[moved[k] for k in sorted(moved)])

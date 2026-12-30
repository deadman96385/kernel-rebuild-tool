"""Compare two kernel modules by content, with link addresses factored out.

Every allocated section takes part unless SKIP names a reason to leave it out.
An allow-list silently misses new kinds of code (pKVM's .hyp.text did exactly
that), so an unknown section must show up as a difference first.
"""
from bisect import bisect_left
from collections import Counter, defaultdict
import difflib
from pathlib import Path
import re
import struct

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

SKIP = {
    ".modinfo": "compared as key/value metadata",
    "__versions": "compared as version records",
    "__version_ext_names": "compared as version records",
    "__version_ext_crcs": "compared as version records",
    "__ksymtab": "compared as exports", "__ksymtab_gpl": "compared as exports",
    "__kcrctab": "compared as exports", "__kcrctab_gpl": "compared as exports",
    "__ksymtab_strings": "compared as exports",
    ".gnu.linkonce.this_module": "module header, filled in by modpost",
    ".codetag.alloc_tags": "source line numbers for allocation profiling",
    ".BTF": "type debug data", ".BTF_ids": "type debug data", ".BTF.base": "type debug data",
}
# Order inside merged string sections is a linker detail. References to them
# are resolved to the string itself.
SKIP_PREFIX = (".rodata.str", ".note.")

# type -> (field kind) for REL targets, where the addend sits in the code.
ARM_REL = {2: "abs", 3: "abs", 38: "abs", 42: "prel31", 28: "branch", 29: "branch", 1: "branch",
           43: "mov", 44: "mov", 10: "tbranch", 30: "tbranch", 47: "tmov", 48: "tmov"}


def _arm_addend(kind, buf, pos):
    if kind == "tmov":
        a, b = struct.unpack_from("<HH", buf, pos)
        value = (a & 15) << 12 | (a >> 10 & 1) << 11 | (b >> 12 & 7) << 8 | b & 255
        struct.pack_into("<HH", buf, pos, a & 0xfbf0, b & 0x8f00)
        return value
    if kind == "tbranch":
        # Only calls through an undefined symbol matter. Keep the halfwords.
        return bytes(buf[pos:pos+4]).hex()
    word, = struct.unpack_from("<I", buf, pos)
    mask = {"abs": 0xffffffff, "prel31": 0x7fffffff, "branch": 0xffffff, "mov": 0xf0fff}[kind]
    value = word & mask
    struct.pack_into("<I", buf, pos, word & ~mask & 0xffffffff)
    if kind == "mov":
        return (value >> 16) << 12 | value & 0xfff
    if kind == "branch":
        return ((value ^ 0x800000) - 0x800000) * 4
    return value


def legacy_name(elf):
    """Before modinfo name=, struct module began with state, list_head, name.

    Require the whole NUL-padded MODULE_NAME_LEN field. Unknown layouts fall
    back to the packaged name instead of searching arbitrary module strings.
    """
    section = elf.get_section_by_name(".gnu.linkonce.this_module")
    if section is None or elf["e_machine"] not in ("EM_ARM", "EM_AARCH64"):
        return None
    word = elf.elfclass // 8
    offset, length = 3*word, 64-word
    field = section.data()[offset:offset+length]
    if len(field) == length and re.fullmatch(rb"[A-Za-z0-9_][A-Za-z0-9_.-]*\0+", field):
        return field.rstrip(b"\0").decode("ascii")


class Module:
    def __init__(self, path, *, named_arm_calls=False):
        self.named_arm_calls = named_arm_calls
        self.path = Path(path)
        self.sections, self.functions, self.objects = {}, defaultdict(list), defaultdict(list)
        self.imports, self.exports, self.export_info = set(), {}, {}
        self.versions, self.info, self.problems = {}, Counter(), []
        self.legacy_name = None
        with self.path.open("rb") as f:
            self._read(ELFFile(f), named_arm_calls)

    def _read(self, elf, named_arm_calls):
        self.machine = elf["e_machine"]
        if self.machine not in ("EM_AARCH64", "EM_ARM") or not elf.little_endian:
            raise ValueError(f"unsupported machine {self.machine}")
        wide = elf.elfclass == 64
        order = "<IBBHQQ" if wide else "<IIIBBH"
        secs = list(elf.iter_sections())
        cache = {}

        def data(i):
            if i not in cache:
                cache[i] = secs[i].data()
            return cache[i]

        named, relocs, symtab = defaultdict(list), defaultdict(list), None
        for i, s in enumerate(secs):
            named[s.name].append(i)
            if s["sh_type"] in ("SHT_RELA", "SHT_REL"):
                relocs[s["sh_info"]].append(i)
            elif s["sh_type"] == "SHT_SYMTAB":
                symtab = i
        if symtab is None:
            raise ValueError("no symbol table")
        names = data(secs[symtab]["sh_link"])
        syms = []
        for rec in struct.iter_unpack(order, data(symtab)):
            off, info, _, shndx, value, size = rec if wide else (rec[0], rec[3], 0, rec[5], rec[1], rec[2])
            name = names[off:names.index(0, off)].decode("utf-8", "replace")
            syms.append((name, shndx, value))
            sec = secs[shndx].name if 0 < shndx < len(secs) else None
            if info & 15 == 2 and size and sec:
                # Bit 0 marks Thumb on ARM and is not part of the address.
                self.functions[sec, name].append((value & ~1 if not wide else value, size))
            elif info & 15 == 1 and size and sec and name:
                self.objects[sec, name].append((value, size))
            if shndx == 0 and info >> 4 == 1 and name:
                self.imports.add(name)
            if name.startswith("__crc_"):
                if shndx == 0xfff1:                      # absolute, older kernels
                    self.exports[name[6:]] = value & 0xffffffff
                elif sec and sec.startswith("__kcrctab"):
                    self.exports[name[6:]] = struct.unpack_from("<I", data(shndx), value)[0]
            elif name.startswith("__ksymtab_") and sec and sec.startswith("__ksymtab"):
                self.export_info.setdefault(name.removeprefix("__ksymtab_"), ["EXPORT_SYMBOL", ""])[0] = (
                    "EXPORT_SYMBOL_GPL" if "_gpl" in sec else "EXPORT_SYMBOL")
            elif name.startswith("__kstrtabns_") and sec == "__ksymtab_strings":
                buf = data(shndx)
                end = buf.find(0, value)
                if 0 <= value < len(buf):
                    raw_ns = buf[value:end] if end >= 0 else buf[value:]
                    self.export_info.setdefault(name.removeprefix("__kstrtabns_"), ["EXPORT_SYMBOL", ""])[1] = (
                        raw_ns.decode("utf-8", "replace"))
        for name in self.export_info:
            self.exports.setdefault(name, 0)             # CONFIG_MODVERSIONS=n

        def target(index, addend):
            name, shndx, value = syms[index]
            if shndx == 0:
                return "external", name, addend
            if name == "__this_module" or not 0 < shndx < len(secs):
                return "module", name, addend
            dest = secs[shndx].name
            if dest == ".gnu.linkonce.this_module":
                return "module", "", value
            if isinstance(addend, str):
                return dest, value, addend
            at = value + addend
            if dest.startswith(".rodata.str"):
                buf = data(shndx)
                if 0 <= at < len(buf):
                    end = buf.find(0, at)
                    return "string", buf[at:end] if end >= 0 else buf[at:]
            # Old and split ELF files can hold several same-name sections.
            which = named[dest].index(shndx) if len(named[dest]) > 1 else 0
            return dest, which, at

        entries, function_names = Counter(), Counter()
        if named_arm_calls and not wide:
            for (section, name), spans in self.functions.items():
                for start, _ in spans:
                    entries[section, start] += 1
                    function_names[name] += 1
        seen = Counter()
        for i, s in enumerate(secs):
            if not s["sh_flags"] & 2 or s.name in SKIP or s.name.startswith(SKIP_PREFIX):
                continue
            if not s["sh_size"]:
                continue                                  # linker script placeholder
            key = s.name if not seen[s.name] else f"{s.name}#{seen[s.name]}"
            seen[s.name] += 1
            if s["sh_type"] == "SHT_NOBITS":
                self.sections[key] = (b"", {("size", 0): s["sh_size"]})
                continue
            buf, refs = bytearray(data(i)), {}
            for ri in relocs[i]:
                rela = secs[ri]["sh_type"] == "SHT_RELA"
                fmt = ("<QQq" if rela else "<QQ") if wide else ("<IIi" if rela else "<II")
                for rec in struct.iter_unpack(fmt, data(ri)):
                    pos, info = rec[:2]
                    sym, kind = (info >> 32, info & 0xffffffff) if wide else (info >> 8, info & 255)
                    if not rela and kind == 40:            # R_ARM_V4BX, a marker
                        continue
                    if rela:
                        addend = rec[2]
                    elif kind in ARM_REL:
                        addend = _arm_addend(ARM_REL[kind], buf, pos)
                    else:
                        addend = 0
                    # Several relocations may legally share one offset.
                    refs.setdefault((pos, kind), ())
                    ref = target(sym, addend)
                    if named_arm_calls and not wide and kind in (28, 29) and addend == -8:
                        label, section, entry = syms[sym]
                        if 0 < section < len(secs):
                            dest = secs[section].name
                            if (label and len(named[dest]) == 1 and entries[dest, entry] == 1
                                    and function_names[label] == 1 and (dest, label) in self.functions
                                    and self.functions[dest, label][0][0] == entry):
                                ref = "function", label, addend
                    refs[pos, kind] += (ref,)
            self.sections[key] = (bytes(buf), refs)

        if len(named[".modinfo"]) == 1:
            raw = data(named[".modinfo"][0]).decode("utf-8", "replace")
            self.info = Counter(filter(None, raw.split("\0")))
            if not self.field("name"):
                self.legacy_name = legacy_name(elf)
                if self.legacy_name:
                    self.info["name="+self.legacy_name] += 1
        else:
            self.problems.append("missing or duplicate .modinfo")
        if named["__version_ext_names"] and named["__version_ext_crcs"]:
            n = data(named["__version_ext_names"][0]).rstrip(b"\0").split(b"\0")
            c = struct.iter_unpack("<I", data(named["__version_ext_crcs"][0]))
            self.versions = {k.decode("utf-8", "replace"): v for k, (v,) in zip(n, c)}
        elif named["__versions"]:
            fmt = "<Q56s" if wide else "<I60s"
            self.versions = {n.rstrip(b"\0").decode("utf-8", "replace"): c & 0xffffffff
                             for c, n in struct.iter_unpack(fmt, data(named["__versions"][0]))}

    def field(self, key):
        return [v[len(key)+1:] for v in self.info if v.startswith(key+"=")]

    def bodies(self):
        """(section, function) -> (bytes, relative references), None if ambiguous."""
        index = {}
        for k, (buf, refs) in self.sections.items():
            if buf:
                order = sorted(refs, key=lambda x: x[0])
                index[k] = buf, refs, order, [p for p, _ in order]
        out = {}
        for (sec, name), spans in self.functions.items():
            if len(spans) != 1 or sec not in index:
                out[sec, name] = None
                continue
            buf, refs, order, places = index[sec]
            start, size = spans[0]
            part = order[bisect_left(places, start):bisect_left(places, start+size)]
            relative = {(p-start, k): refs[p, k] for p, k in part}
            if self.named_arm_calls and self.machine == "EM_ARM" and sec == ".text" and ".text#1" not in index:
                for key, targets in relative.items():
                    if key[1] == 2 and len(targets) == 1 and targets[0][:2] == (sec, 0):
                        offset = targets[0][2]-start
                        if 0 <= offset < size and offset % 4 == 0:
                            relative[key] = (("in-function", offset),)
            out[sec, name] = buf[start:start+size], relative
        return out

    def data_bodies(self):
        """(section, object_name) -> (bytes, relative references) for non-text data symbols."""
        index = {}
        for k, (buf, refs) in self.sections.items():
            order = sorted(refs, key=lambda x: x[0] if isinstance(x[0], int) else -1)
            int_order = [(p, kind) for p, kind in order if isinstance(p, int)]
            index[k] = buf, refs, int_order, [p for p, _ in int_order]
        out = {}
        for (sec, name), spans in self.objects.items():
            if len(spans) != 1 or sec not in index:
                continue
            buf, refs, order, places = index[sec]
            start, size = spans[0]
            if not buf:
                out[sec, name] = (size, {})
                continue
            part = order[bisect_left(places, start):bisect_left(places, start+size)]
            relative = {(p-start, k): refs[p, k] for p, k in part}
            out[sec, name] = buf[start:start+size], relative
        return out


def delta(a, b):
    return sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))


# modinfo keys expected to differ between a certified and a local build.
LOCAL_INFO = ("vermagic", "scmversion", "built_with", "intree", "sig_id", "signer", "sig_key", "sig_hashalgo")


def _arm_imm_value(w):
    """Decode the immediate value of an A32 MOVW or rotated MOV immediate instruction."""
    if (w & 0x0ff00000) == 0x03000000:                     # movw
        return ((w >> 4) & 0xf000) | (w & 0xfff)
    if (w & 0x0fe00000) == 0x03a00000:                     # mov #imm (rotated 8-bit)
        rot = ((w >> 8) & 0xf) * 2
        val = w & 0xff
        return ((val >> rot) | (val << (32 - rot))) & 0xffffffff if rot else val
    return None


def immediate_only(a, b, machine="EM_AARCH64"):
    """Classify equal-length AArch64 or A32 bodies whose words differ only in constants."""
    if len(a) != len(b) or len(a) % 4:
        return None
    if machine == "EM_ARM":
        patterns = (
            ("mov", 0x0ff00000, 0x03000000, 0x000f0fff),   # movw
            ("mov", 0x0fe00000, 0x03a00000, 0x00000fff),   # mov #imm
            ("addsub", 0x0f600000, 0x02400000, 0x00000fff),  # add/sub #imm
            ("ldst", 0x0c000000, 0x04000000, 0x00000fff),  # ldr/str #imm12
            ("ldst", 0x0e400090, 0x00400090, 0x00000f0f),  # ldrh/strh/ldrsb/ldrsh #imm8
        )
    else:
        patterns = (
            ("mov", 0x1f800000, 0x12800000, 0x1fffe0),
            ("addsub", 0x1f800000, 0x11000000, 0x3ffc00),
            ("ldst", 0x3b000000, 0x39000000, 0x3ffc00),
            ("ldst", 0x3b200000, 0x38000000, 0x1ff000),
            ("ldst", 0x3a000000, 0x28000000, 0x3f8000),
        )
    kinds = set()
    for (x,), (y,) in zip(struct.iter_unpack("<I", a), struct.iter_unpack("<I", b)):
        if x == y:
            continue
        for kind, mask, want, field in patterns:
            if x & mask == want == y & mask and x & ~field == y & ~field:
                kinds.add(kind)
                break
        else:
            return None
    return kinds


def warning_text_only(a, b):
    """True if two __bug_table sections differ only in line numbers and file names.

    Each 12-byte entry is address, file, u16 line, u16 flags. Only the text of a
    WARN or BUG message depends on file and line.
    """
    if not a or not b or len(a[0]) != len(b[0]) or len(a[0]) % 12 or a[1].keys() != b[1].keys():
        return False
    blank = lambda buf: [(buf[i:i+8], buf[i+10:i+12]) for i in range(0, len(buf), 12)]
    return blank(a[0]) == blank(b[0]) and all(
        k[0] % 12 == 4 and all(t[0] == "string" for t in a[1][k]+b[1][k]) for k in delta(a[1], b[1]))


def moved_constants(name, a, b, machine="EM_AARCH64"):
    """Constants that differ if nothing else in this code section does, else None."""
    if not a or not b or a[1] != b[1] or immediate_only(a[0], b[0], machine) != {"mov"}:
        return None
    pairs = zip(struct.iter_unpack("<I", a[0]), struct.iter_unpack("<I", b[0]))
    if machine == "EM_ARM":
        out = []
        for i, ((x,), (y,)) in enumerate(pairs):
            if x != y:
                vx, vy = _arm_imm_value(x), _arm_imm_value(y)
                if vx is None or vy is None:
                    return None
                out.append(f"{name}+{4*i:#x} {vx}->{vy}")
        return out
    return [f"{name}+{4*i:#x} {x >> 5 & 0xffff}->{y >> 5 & 0xffff}" for i, ((x,), (y,)) in enumerate(pairs) if x != y]


def debug_text(old, new, differing, abi, meta):
    """Describe a difference that can only be debug text. Empty if anything else differs.

    Warning lines and the source hash are certain. A constant in code may be a
    __LINE__ or a real value, so each is listed for someone to check.
    """
    if abi or set(meta)-{"srcversion"}:
        return ""
    found = ["srcversion"] if meta else []
    for name in differing:
        a, b = old.sections.get(name), new.sections.get(name)
        if name == "__bug_table" and warning_text_only(a, b):
            found.append("warning text")
        elif old.machine in ("EM_AARCH64", "EM_ARM") and "text" in name and (moved := moved_constants(name, a, b, old.machine)):
            found += moved
        else:
            return ""
    return ", ".join(found)


def compare(stock, trial):
    """Status plus the facts needed to pick a next step. Never raises on bad ELF."""
    row = dict(status="code-diff", sections=0, total=0, imports=0, exports=0, versions=0,
               text_delta=0, changed=0, functions=0, detail="", hint="", debug="")
    try:
        old, new = Module(stock), Module(trial)
    except (ELFError, ValueError, IndexError, KeyError, struct.error) as exc:
        return dict(row, status="invalid-elf", detail=str(exc)[:200])
    if old.machine != new.machine:
        return dict(row, status="invalid-elf", detail=f"{old.machine} vs {new.machine}")

    diffs, differing = [], []
    for name in sorted(old.sections.keys() | new.sections.keys()):
        row["total"] += 1
        a, b = old.sections.get(name), new.sections.get(name)
        if a == b:
            row["sections"] += 1
            continue
        differing.append(name)
        if not a or not b:
            diffs.append(f"{name} {'stock' if a else 'trial'}-only")
        else:
            diffs.append(f"{name} {len(a[0])}/{len(b[0])}B refs {len(delta(a[1], b[1]))}")
    row["text_delta"] = len(new.sections.get(".text", (b"",))[0]) - len(old.sections.get(".text", (b"",))[0])

    lost, extra = sorted(old.imports-new.imports), sorted(new.imports-old.imports)
    exports = [k for k in delta(old.exports, new.exports)]
    kinds = delta({k: tuple(v) for k, v in old.export_info.items()},
                  {k: tuple(v) for k, v in new.export_info.items()})
    # module_layout is checked against the base kernel once, not per module.
    versions = delta(old.versions, new.versions)
    row.update(imports=len(lost)+len(extra), exports=len(set(exports) | set(kinds)), versions=len(versions))
    abi = [f"{k} {row[k]}" for k in ("imports", "exports", "versions") if row[k]] + old.problems + new.problems

    def info(m):
        return Counter({k: n for k, n in m.info.items() if k.partition("=")[0] not in LOCAL_INFO})
    changed = (info(old)-info(new)) + (info(new)-info(old))
    meta = sorted({k.partition("=")[0] for k in changed})

    row["debug"] = debug_text(old, new, differing, abi, meta)
    functions = []
    if diffs:
        a, b = old.bodies(), new.bodies()
        row["functions"] = len(a.keys() | b.keys())
        for key in sorted(a.keys() | b.keys()):
            x, y = a.get(key), b.get(key)
            if key not in b or key not in a:
                why = "trial-only" if key not in a else "stock-only"
            elif x is None or y is None:
                why = "ambiguous"
            elif x[0] != y[0]:
                why = "bytes"
            elif x[1] != y[1]:
                why = "refs"
            else:
                continue
            functions.append(dict(section=key[0], function=key[1], reason=why,
                                  stock=len(x[0]) if x else "", trial=len(y[0]) if y else "",
                                  imm=sorted(immediate_only(x[0], y[0], old.machine) or ()) if why == "bytes" and
                                  old.machine in ("EM_AARCH64", "EM_ARM") else []))
    data_rows = []
    if diffs:
        da, db = old.data_bodies(), new.data_bodies()
        diff_set = set(differing)
        for key in sorted(da.keys() | db.keys()):
            if key[0] not in diff_set:
                continue
            x, y = da.get(key), db.get(key)
            if x == y:
                continue
            sz = lambda v: v[0] if isinstance(v[0], int) else len(v[0])
            why = ("trial-only" if key not in da else "stock-only" if key not in db
                   else "bytes" if x[0] != y[0] else "refs")
            data_rows.append(dict(section=key[0], symbol=key[1], reason=why,
                                  stock=sz(x) if x else "", trial=sz(y) if y else ""))
    row["changed"] = sum(f["reason"] != "refs" for f in functions)
    warn = len(diffs) == 1 and diffs[0].startswith("__bug_table") and warning_text_only(
        old.sections.get("__bug_table"), new.sections.get("__bug_table"))
    if warn:
        diffs = ["__bug_table warning text"]
    row["status"] = ("code-diff" if diffs and not warn else "abi-diff" if abi else "meta-diff" if meta or warn else "match")
    row["detail"] = " | ".join(diffs + abi + (["modinfo "+",".join(meta)] if meta else []))[:400]
    row["hint"] = hint(old, new, row, functions, lost, extra, exports, versions, meta)
    row["function_rows"] = functions
    row["data_rows"] = data_rows
    row["lost_imports"] = lost
    return row


def _format_ref(targets):
    parts = []
    for t in targets:
        if t[0] == "external":
            parts.append(f"{t[1]}{t[2]:+d}" if t[2] else t[1])
        elif t[0] == "string":
            s = t[1].decode("utf-8", "replace")
            parts.append(repr(s[:60]))
        elif t[0] == "module":
            parts.append(f"__this_module+{t[2]:#x}" if isinstance(t[2], int) else f"__this_module:{t[1]}")
        else:
            parts.append(f"{t[0]}+{t[2]:#x}" if isinstance(t[2], int) else f"{t[0]}:{t[2]}")
    return ", ".join(parts)


def diff_function(stock_path, trial_path, func_name):
    """Return a relocation-annotated unified disassembly diff for one function across two .ko files."""
    try:
        import capstone
    except ImportError as exc:
        raise RuntimeError("capstone is required for --show disassembly diffs") from exc
    old, new = Module(stock_path), Module(trial_path)
    if old.machine != new.machine:
        raise ValueError(f"architecture mismatch: {old.machine} vs {new.machine}")
    cs = capstone.Cs(capstone.CS_ARCH_ARM64 if old.machine == "EM_AARCH64" else capstone.CS_ARCH_ARM,
                     capstone.CS_MODE_ARM)
    cs.skipdata = True

    def disasm(mod):
        bodies = mod.bodies()
        matches = [(k, v) for k, v in bodies.items() if k[1] == func_name and v is not None]
        if not matches:
            return []
        (_, _), (code, refs) = matches[0]
        by_off = defaultdict(list)
        for (off, _), targets in refs.items():
            by_off[off].append(_format_ref(targets))
        lines = []
        for ins in cs.disasm(code, 0):
            ann = f"  ; {' | '.join(by_off[ins.address])}" if ins.address in by_off else ""
            lines.append(f"{ins.address:04x}: {ins.mnemonic:<8} {ins.op_str}{ann}".rstrip())
        return lines

    a, b = disasm(old), disasm(new)
    if not a and not b:
        raise ValueError(f"function {func_name!r} not found in either module")
    return "\n".join(difflib.unified_diff(a, b, fromfile=f"stock:{func_name}", tofile=f"trial:{func_name}", lineterm=""))


def hint(old, new, row, functions, lost, extra, exports, versions, meta):
    """Name the likely cause. See references/mismatch-causes.md for the fixes."""
    if row["status"] == "match":
        return ""
    if row["status"] == "meta-diff" and "__bug_table" in row["detail"]:
        return "WARN-LINES"
    if row["status"] == "meta-diff":
        return {("srcversion",): "SRCVERSION", ("depends",): "PROVIDER-NAME"}.get(tuple(meta), "METADATA")
    if "module_layout" in versions:
        return "BASE-MISMATCH"
    if row["status"] == "abi-diff":
        if exports and not lost and not extra:
            return "TYPE-CRC"
        return "PROVIDER-CRC" if versions and not (lost or extra) else "IMPORTS"
    direct = [f for f in functions if f["reason"] != "refs"]
    if not direct:
        def layout(m):
            return [k for k, _ in sorted(((k, v[0][0]) for k, v in m.functions.items() if len(v) == 1),
                                         key=lambda x: (x[0][0], x[1]))]
        if old.functions.keys() == new.functions.keys() and layout(old) != layout(new):
            return "LINK-ORDER"
        return "DATA-ONLY"
    if lost and not extra:
        return "CONFIG-STUB"
    if all(f["imm"] for f in direct):
        kinds = {k for f in direct for k in f["imm"]}
        return "LINE-NUMBER" if row["debug"] else "CONSTANT" if kinds == {"mov"} else "STRUCT-LAYOUT"
    if all(f["reason"] == "stock-only" for f in direct):
        return "MISSING-SOURCE"
    return "SMALL-CODE" if len(direct) <= 6 else "CODE"

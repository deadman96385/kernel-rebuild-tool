"""Small A32 source hypotheses. Only full recompilation can establish agreement."""
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

from . import build, builtins, driver, kernel_trial, state_link, stock
from .config import ConfigError
from .elfmod import Module


def require(condition, message):
    if not condition:
        raise ConfigError(message)


def unique(table, name, kinds):
    hits = [i for i, (_, _, label) in enumerate(table) if name == label]
    require(len(hits) == 1, f"missing or ambiguous stock symbol {name}")
    i, = hits
    off, kind, _ = table[i]
    require(kind in kinds and (not i or table[i-1][0] < off)
            and i+1 < len(table) and off < table[i+1][0], f"aliased or misplaced {name}")
    return off, table[i+1][0]


def words(data, first, last):
    require(0 <= first < last <= len(data) and (first | last) % 4 == 0, "invalid stock A32 interval")
    return [w for w, in struct.iter_unpack("<I", data[first:last])]


def pairs(code, register):
    """Adjacent MOVW/MOVT, allowing one intervening compare or move to another register."""
    for i, low in enumerate(code):
        if low & 0xfff0f000 != 0xe3000000 | register << 12:
            continue
        for j in range(i+1, min(i+3, len(code))):
            high = code[j]
            if high & 0xfff0f000 == 0xe3400000 | register << 12:
                yield i, j, state_link.mov_imm(low) | state_link.mov_imm(high) << 16
                break
            if not (high >> 20 == 0xe35 or (high >> 20 in (0xe30, 0xe3a, 0xe34)
                                            and (high >> 12 & 15) != register)):
                break


def branch(code, base, index):
    word = code[index]
    require(word >> 24 == 0xeb, "expected direct A32 call")
    return base+4*index+8+(((word & 0xffffff) ^ 0x800000)-0x800000)*4


def selector(data, origin, table, name):
    """Infer ordered two-way boot command line selection with -1 fallback."""
    require(re.fullmatch(r"[a-zA-Z_]\w*", name, re.ASCII), "invalid selector name")
    first, last = unique(table, name, "T")
    code = words(data, first, last)
    # Kallsyms can classify the entire init section (including initdata) as T.
    command, _ = unique(table, "boot_command_line", "dDbBT")
    target, _ = unique(table, "strstr", "tT")
    left, right = [list(pairs(code, r)) for r in (0, 1)]
    require(len(left) == len(right) == 2, "expected two complete string searches")
    literals, values = [], []
    for (lo, hi, source), (start, stop, addr) in zip(left, right):
        require(source == origin+command and (start, hi, stop) == (lo+1, lo+2, lo+3)
                and stop+4 < len(code) and branch(code, first, stop+1) == target
                and code[stop+2] == 0xe1a01000 and code[stop+3] >> 8 == 0xe3a000
                and code[stop+4] == 0xe3510000, "unsupported substring selector")
        token = driver.literal(data, addr-origin)
        require(token and re.fullmatch(r"[-a-zA-Z0-9_=.,/]+", token), "unsupported selector token")
        literals.append(token)
        values.append(code[stop+3] & 255)
    require(len(set(literals)) == len(set(values)) == 2 and code[-2] == 0x03e00000,
            "ambiguous selection or unknown fallback")
    source = f"""#include <linux/init.h>
#include <linux/string.h>

int {name}(void)
{{
    if (strstr(boot_command_line, "{literals[0]}"))
        return {values[0]};
    if (strstr(boot_command_line, "{literals[1]}"))
        return {values[1]};
    return -1;
}}
"""
    return source.encode(), dict(function=name, tokens=literals, results=values, fallback=-1)


def descriptor(data, origin, table, name, model):
    """Recover an in-cell test dispatch record with two non-null callbacks."""
    require(re.fullmatch(r"ft[0-9]+[a-z]?", model), "invalid test chip name")
    parameter, start = "param_init_"+model, "start_test_"+model
    symbol = "test_func_"+model
    p, end = unique(table, symbol, "D")
    entries = words(data, p, end)
    index, stop = unique(table, name, "D")
    require(words(data, index, stop) == [origin+p], "expected single selected test descriptor")
    addr, limit = unique(table, parameter, "t")
    run, _ = unique(table, start, "tT")
    require(len(entries) == 11 and entries[2:] == [1, 0, 0, 0, 0, origin+addr, 0, origin+run, 0],
            "unexpected test callbacks or options")
    ids = list(struct.unpack_from("<4H", data, p))
    require(len(set(ids)) == 4 and ids[-1] == 0 and all(ids[:-1]), "unsupported test chip list")
    code = words(data, addr, limit)
    # Require one register read and the stock integer operations. Validate the
    # structure fields, strings and all control flow by recompiling the result.
    read, _ = unique(table, "fts_test_read_reg", "Tt")
    calls = [i for i, op in enumerate(code) if op >> 24 == 0xeb and branch(code, addr, i) == read]
    require(len(calls) == 1 and 0 < calls[0] < len(code)-4, "expected one test register read")
    i, = calls
    require(code[i-1] >> 8 == 0xe3a000 and code[i+4] >> 8 == 0xe35200, "unknown target bounds")
    reg, sentinel = code[i-1] & 255, code[i+4] & 255
    scales = [code[j-2] & 255 for j, op in enumerate(code) if j >= 2 and op == 0xe0020091
              and code[j-2] >> 8 == 0xe3a000]
    require(len(scales) == 1 and scales[0], "unknown target multiplier")
    source = f"""#include "focaltech_test.h"

static int {parameter}(void)
{{
    struct incell_threshold_b *basic = &fts_ftest->ic.incell.thr.basic;
    int down = 0, up = 0, target = 0;

    /* The controller supplies the low byte of a little-endian target. */
    if (fts_test_read_reg({reg:#x}, (u8 *)&target) < 0 || target == {sentinel:#x}) {{
        printk("[FTS_TS][TEST]%s:not support rawdata to target(%x)\\n",
               __func__, target);
        return 0;
    }}

    get_keyword_value("Basic_Threshold", "RawDataTest_DownOffset", &down);
    get_keyword_value("Basic_Threshold", "RawDataTest_UpOffset", &up);
    target *= {scales[0]};
    basic->rawdata_min = target - down;
    basic->rawdata_max = target + up;
    printk("[FTS_TS][TEST]%s:rawdata after target min:%d, max:%d\\n",
           __func__, basic->rawdata_min, basic->rawdata_max);
    return 0;
}}

/* Pending implementation. Stock defines this callback locally. */
extern int {start}(void);

struct test_funcs {symbol} = {{
    .ctype = {{ {', '.join(hex(x) for x in ids[:-1])} }},
    .hwtype = IC_HW_INCELL,
    .param_init = {parameter},
    .start_test = {start},
}};
"""
    return source.encode(), dict(symbol=symbol, ids=ids[:-1], parameter=parameter, run=start,
                                 register=reg, sentinel=sentinel, multiplier=scales[0])


def copies(code):
    """Identify the load and store of the final halfword and first two words."""
    for i, j, address in pairs(code, 0):
        for k in (j+1, j+2):
            if k+5 > len(code):
                continue
            if k == j+2 and not (code[j+1] >> 20 == 0xe3a and code[j+1] >> 12 & 15 in (2, 3)):
                continue
            tail, store, head, a, b = code[k:k+5]
            reg = a >> 16 & 15
            off = a & 0xfff
            if (tail == 0xe1d010b8 and head == 0xe1c000d0 and 2 <= reg < 13 and off <= 247
                    and a == 0xe5800000 | reg << 16 | off and b == a+0x1004
                    and store == 0xe1c010b0 | reg << 16 | ((off+8) & 240) << 4 | ((off+8) & 15)):
                yield dict(low=i*4, high=j*4, address=address, field=off)


def replace_macro(data, key, pattern, replacement):
    matches = list(re.finditer(rb"^#define[ \t]+"+key+rb"\b(.*)$", data, re.M))
    require(len(matches) == 1 and re.fullmatch(pattern, matches[0][1].strip()), "unexpected "+key.decode())
    match, = matches
    return data[:match.start()]+replacement+data[match.end():]


def chip(files, model, record, ids):
    """Bind the decoded stock fields to a chip declared by the pinned headers."""
    header = "focaltech_config.h"
    cfg = files[header]
    name = b"_"+model.upper().encode()
    values = re.findall(rb"^#define[ \t]+"+name+rb"[ \t]+(0x[\da-fA-F]{8})[ \t]*$", cfg, re.M)
    require(len(values) == 1, "unknown FocalTech chip")
    value = int(values[0], 16)
    fields = struct.unpack("<H8B", record)
    require(fields[0] == value & 255 and fields[0] in ids and value >> 16 == fields[1]*256+fields[2],
            "test list, chip record and donor header disagree")
    common = files["focaltech_common.h"]
    declaration = b"struct ft_chip_t { u16 type; u8 chip_idh; u8 chip_idl; u8 rom_idh; u8 rom_idl; " \
                  b"u8 pb_idh; u8 pb_idl; u8 bl_idh; u8 bl_idl; };"
    require(b" ".join(common.split()).count(declaration) == 1, "unknown chip record layout")
    common = replace_macro(common, b"FTS_CHIP_TYPE_MAPPING", rb"\{\{[\da-fA-Fx, ]+\}\}",
                           b"#define FTS_CHIP_TYPE_MAPPING {{"+b", ".join(b"0x%02X" % x for x in fields)+b"}}")
    files["focaltech_common.h"] = replace_macro(common, b"FTS_CHIP_ID_MAPPING", rb"\{\{[^\\\n]+\}\}", b"")
    files[header] = replace_macro(cfg, b"FTS_CHIP_TYPE", rb"_FT[0-9A-Z]+", b"#define FTS_CHIP_TYPE   "+name)
    return list(fields)


def stock_chip(data, origin, table, spec):
    before, match, after = spec["anchors"]
    bounds = [unique(table, name, "rR") for name in (before, match, after)]
    (_, end), (first, last), (stop, _) = bounds
    require(end == first and last == stop and last <= len(data), "non-adjacent chip anchors")
    start, limit = unique(table, spec["probe"], "tT")
    hits = [x for x in copies(words(data, start, limit)) if origin+first < x["address"] < origin+last]
    require(hits and len({(x["address"], x["field"]) for x in hits}) == 1, "ambiguous chip copy")
    pos = hits[0]["address"]-origin
    require((pos+origin) % 8 == 0 and pos+10 <= stop, "invalid chip record address")
    return bounds, hits, data[pos:pos+10]


def version_literal(data, origin, table, files, spec):
    """Recover a header string from a bounded A32 snprintf(dst, n, "%s\n", value)."""
    from . import notifier
    first, last = unique(table, spec["caller"], "tT")
    target, _ = unique(table, "snprintf", "tT")
    code = words(data, first, last)
    hits = []
    for i in range(6, len(code)):
        if code[i] >> 24 != 0xeb or branch(code, first, i) != target:
            continue
        fmt, low, add, sub, end, high = code[i-6:i]
        if ([w & 0xfff0f000 for w in (fmt, low, end, high)] !=
                [0xe3002000, 0xe3003000, 0xe3402000, 0xe3403000]
                or add & 0xfff0fff0 != 0xe0800000 or sub & 0xfff0fff0 != 0xe0401000
                or not notifier.straight_line(code, i-6, i)):
            continue
        string = (state_link.mov_imm(fmt) | state_link.mov_imm(end) << 16)-origin
        value = (state_link.mov_imm(low) | state_link.mov_imm(high) << 16)-origin
        if string < 0 or not data.startswith(b"%s\n\0", string) or not 0 <= value < len(data):
            continue
        match = re.match(rb"([0-9]+(?:\.[0-9]+){1,4}[-a-zA-Z0-9_.]*)\0", data[value:value+96])
        if match:
            hits.append((i*4, value, match[1]))
    require(len(hits) == 1, "missing or ambiguous formatted version")
    pos, offset, value = hits[0]
    header, macro = spec["header"], spec["macro"].encode()
    require(header in files and header.endswith(".h") and re.fullmatch(rb"[a-zA-Z_]\w*", macro),
            "invalid version header")
    prefix = rb"^[ \t]*#[ \t]*define[ \t]+"+macro+rb"\b"
    raw = files[header]
    old = re.search(prefix+rb'[ \t]+"([-a-zA-Z0-9_.]+)"[ \t]*$', raw, re.M)
    require(old and len(re.findall(prefix, raw, re.M)) == 1, "ambiguous version definition")
    files[header] = raw[:old.start(1)]+value+raw[old.end(1):]
    return dict(caller=spec["caller"], macro=spec["macro"], original=old[1].decode(),
                value=value.decode(), call=pos, offset=offset)


def default_stores(code, address, count):
    """Recognize A32 loads followed by a sentinel test and a same-field EQ store."""
    require(count > 0 and len(code) >= 3+4*count, "short default initializer")
    base = (code[0] >> 12) & 15
    require(base < 13 and (0, 1, address) in pairs(code[:2], base)
            and code[2] == 0xe5900000 | base << 16 | base << 12,
            "initializer must load the named global pointer")
    result = []
    end = 0
    for i in range(3, 3+4*count, 4):
        load, test, move, store = code[i:i+4]
        reg = (load >> 12) & 15
        offset = load & 0xfff
        byte = bool(load & (1 << 22))
        width = 1 if byte else 4
        # LDR[B], CMP #255 or CMN #1, MOVEQ unrotated immediate, STR[B]EQ.
        require(reg < 13 and reg != base and offset >= end and offset % width == 0
                and load >> 16 == (0xe5d0 if byte else 0xe590) | base
                and test == (0xe35000ff if byte else 0xe3700001) | reg << 16
                and move & ~255 == 0x03a00000 | reg << 12
                and store == load ^ 0xe0100000, "unsupported conditional field assignment")
        end = offset+width
        result.append(dict(offset=offset, width=width, value=move & 255))
    return result


def conditional_defaults(data, origin, table, files, spec):
    """Bind the complete fixed-settings branch to stock, checking layout at compile time."""
    from .donor_functions import closing, ident, mask
    path, caller, state = spec["file"], spec["caller"], spec["state"]
    src = files[path]
    clean = mask(src)
    matches = list(re.finditer(rb"^(?:static\s+)?void\s+"+ident(caller)+rb"\s*\(void\)\s*{", clean, re.M))
    require(len(matches) == 1, "expected one default initializer")
    start = matches[0].end()
    body = clean[start:closing(clean, start-1)]
    guard = ident(spec["guard"])
    branch = re.match(rb"\s*#if !defined\("+guard+rb"\)\s*\n[^#]*?^#else\n([^#]+)^#endif\b", body, re.M)
    require(branch, "ambiguous fixed-settings branch")
    ptr = ident(state)
    fields = []
    for line in branch[1].splitlines():
        assignment = re.fullmatch(rb"[ \t]+"+ptr+rb"->(\w+) = "+ident(spec["prefix"])+rb"\1;[ \t]*", line)
        require(assignment and assignment[1] not in fields, "unexpected donor default")
        fields.append(assignment[1])
    first, last = unique(table, caller, "tT")
    addr, stop = unique(table, state, "bBdD")
    require(stop == addr+4, "expected a single global pointer")
    stores = default_stores(words(data, first, last), origin+addr, len(fields))
    checks, lines = [], []
    for field, item in zip(fields, stores):
        item["field"] = name = field.decode()
        target = f"{state}->{name}"
        bits = item["width"]*8
        checks.extend([f"\tBUILD_BUG_ON(offsetof(typeof(*{state}), {name}) != {item['offset']});",
                       f"\tBUILD_BUG_ON(!__same_type({target}, (u{bits})0));"])
        lines.extend([f"\tif ({target} == U{bits}_MAX)", f"\t\t{target} = {item['value']};"])
    a, b = (start+i for i in branch.span(1))
    files[path] = src[:a]+"\n".join(checks+[""]+lines+[""]).encode()+src[b:]
    return dict(caller=caller, state=state, stores=stores)


def infer(dev, options, files, read):
    from . import adapters
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, table = builtins.symbol_table(data)
    evidence = {}
    if spec := options.get("defaults"):
        evidence["defaults"] = conditional_defaults(data, origin, table, files, spec)
    if spec := options.get("version"):
        evidence["version"] = version_literal(data, origin, table, files, spec)
    if name := options.get("selector"):
        require("panel_selector.c" not in files, "selector source already present")
        files["panel_selector.c"], evidence["selector"] = selector(data, origin, table, name)
    if spec := options.get("focaltech"):
        model = spec["model"]
        src = "focaltech_test/chip_test.c"
        require(src not in files, "test source already present")
        files[src], record = descriptor(data, origin, table, "test_func_list", model)
        evidence["test"] = record
        old = spec["donor_descriptor"].encode()
        require(re.fullmatch(rb"test_func_ft[\da-z]+", old), "invalid donor descriptor")
        for ext in ("c", "h"):
            path = "focaltech_test/focaltech_test."+ext
            require(files[path].count(old) == 1, "expected one test descriptor reference")
            files[path] = files[path].replace(old, record["symbol"].encode())
        _, refs, raw = stock_chip(data, origin, table, spec)
        evidence["chip"] = dict(stock_copies=refs, fields=chip(files, model, raw, record["ids"]))
        ft = adapters.load("focaltech")
        if factory := spec.get("factory"):
            evidence["factory"] = ft.diagnostics(files, read, factory, data, origin, table)
        if flash := spec.get("flash"):
            require("selector" in evidence, "missing firmware selector")
            evidence["flash"] = ft.firmware(files, read, flash, options["selector"], data, origin, table)
    return evidence


def readonly(path):
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        indexes = [i for i, s in enumerate(elf.iter_sections()) if s.name == ".rodata"]
        require(len(indexes) == 1, "expected one read-only section")
        idx, = indexes
        section = elf.get_section(idx)
        require(section["sh_type"] == "SHT_PROGBITS" and section["sh_flags"] == 2,
                "unexpected read-only section type")
        layout = []
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_shndx"] != idx or sym["st_info"]["type"] == "STT_SECTION":
                continue
            if (sym.name == "$d" and sym["st_info"]["type"] == "STT_NOTYPE"
                    and sym["st_info"]["bind"] == "STB_LOCAL" and not sym["st_size"]):
                continue  # ARM data mapping symbol
            require(sym["st_info"]["type"] == "STT_OBJECT" and sym["st_size"], "unknown read-only symbol")
            layout.append((sym["st_value"], sym.name, sym["st_size"]))
        return section["sh_addralign"], sorted(layout)


def chip_literal(entries, addresses):
    """Identify one private chip constant across Clang's two naming conventions."""
    names = {".L__const.fts_get_chip_types.ctype", ".Lfts_get_chip_types.ctype"}
    found = [(label, size) for _, label, size in entries if label in names]
    require(len(found) == 1 and found[0][1] == 10 and not any(addresses.get(n) for n in names),
            "missing or ambiguous chip literal")
    return found[0][0]


def verify_chip(cfg, spec, objects, units, data, origin, table, addresses):
    """Prove the table and local constant in separate objects and a real partial link."""
    left, right = "focaltech_core.c", "focaltech_ex_fun.c"
    before, match, after = spec["anchors"]
    bounds, hits, raw = stock_chip(data, origin, table, spec)
    (start, first), (_, stop), (_, end) = bounds
    previous = units[left]["tables"][before]
    original = units[left]["tables"][match]
    following = units[right]["tables"][after]
    require(previous["status"] == following["status"] == "agree" and original["status"] == "extent-diff"
            and original["section"] == ".rodata" and tuple(original["image"]) == ("r", stop-first),
            "missing read-only table anchors")
    offsets = [start, first, hits[0]["address"]-origin, stop]
    pos = offsets[2]
    align, entries = readonly(objects[left])
    local = chip_literal(entries, addresses)
    next_align, neighbor = readonly(objects[right])
    require(align == 8 and next_align == 4 and len(entries) == 3 and neighbor
            and neighbor[0] == (0, after, end-stop), "unexpected chip section layout")
    base = start-entries[0][0]
    sizes = {before: first-start, match: original["size"], local: 10, after: end-stop}
    expected = [(at-base, n, size) for at, (n, size) in zip(offsets, sizes.items())]
    require(entries == expected[:-1] and (origin+base) % align == 0
            and pos-base == builtins.align(first-base+sizes[match], align)
            and stop-base == builtins.align(pos-base+10, next_align)
            and not addresses.get(local), "unexplained read-only extent or alignment")
    obj = Module(objects[left], named_arm_calls=True)
    buf, rels = obj.sections[".rodata"]
    require(not rels and len(buf) == pos-base+10 and buf[start-base:] == data[start:pos+10],
            "unlinked chip data mismatch")
    body, refs = obj.bodies()[".text", spec["probe"]]
    target = ((".rodata", 0, pos-base),)
    accesses = [x for x in copies(words(body, 0, len(body)))
                if x["address"] == 0 and x["field"] == hits[0]["field"]
                and refs.get((x["low"], 43)) == refs.get((x["high"], 44)) == target]
    require(accesses and {(x[key], kind) for x in accesses for key, kind in (("low", 43), ("high", 44))}
            == {k for k, v in refs.items() if v == target}, "unverified compiled chip access")
    linker = Path(cfg["linker"])
    require(linker.is_absolute() and build.digest(linker) == cfg["sha256"], "unverified linker")
    where = dict(addresses, **{local: {origin+pos}})
    with tempfile.TemporaryDirectory(dir=objects[left].parent) as tmp:
        linked = Path(tmp)/"chip.o"
        subprocess.run([linker, "-r", "-o", linked, objects[left], objects[right]], check=True)
        alignment, layout = readonly(linked)
        require(alignment == align and layout == entries+[(off+stop-base, n, length)
                                                        for off, n, length in neighbor],
                "linked chip layout changed")
        module = Module(linked, named_arm_calls=True)
        block, refs = module.sections[".rodata"]
        require(block[start-base:stop-base] == data[start:stop] and block[pos-base:pos-base+10] == raw
                and all(off >= stop-base and kind == 2 and off % 4 == 0 for off, kind in refs),
                "linked chip data mismatch")
        proof = kernel_trial.compare_tables(module, kernel_trial.layout(linked),
                                            dict(tables=sizes, external_callbacks=module.imports), data, origin, where)
        require(all(row["status"] == "agree" for row in proof.values())
                and proof[before] == previous and proof[after] == following, "linked chip anchors changed")
        units[left]["tables"][match] = dict(**proof[match], original=original, linked_rodata=True)
        return dict(start=first, size=stop-first, offsets=dict(zip(sizes, offsets)), tables=proof,
                    alignments=[align, next_align], compiled_copies=accesses, sha256=build.digest(linked))

"""Reproducible adaptations of pinned donor C and measurements of A32 layout drift."""
from collections import Counter, defaultdict
import os
from pathlib import Path
import re
import struct
import subprocess

from . import build
from .config import ConfigError


def ident(name):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_]\w*", name, re.ASCII):
        raise ConfigError(f"expected C identifier {name!r}")
    return name.encode()


def port_cases(left, right, start, stops):
    """Move complete case groups across matching API variants. Require explicit boundaries."""
    first = ident(start)
    ends = [ident(s) for s in stops]
    if not ends or first in ends:
        raise ConfigError("invalid switch bounds")

    def ranges(data):
        labels = re.compile(rb"^([ \t]*)case[ \t]+(\w+):[ \t]*$", re.M)
        found, pending = [], None
        for match in labels.finditer(data):
            if match[2] == first:
                if pending:
                    raise ConfigError("overlapping switch groups")
                pending = match
            elif pending and match[2] in ends:
                if pending[1] != match[1]:
                    raise ConfigError("inconsistent case nesting")
                block = data[pending.start():match.start()]
                if re.search(rb"^[ \t]*(?:#|default:)", block, re.M) or re.search(
                        rb"^"+pending[1]+rb"}", block, re.M) or block.count(b"{") != block.count(b"}"):
                    raise ConfigError("switch group crosses control boundaries")
                found.append((pending.start(), match.start(), match[2]))
                pending = None
        if pending or [n for _, _, n in found] != ends:
            raise ConfigError("case groups differ from configured sequence")
        return found

    for (a, b, _), (c, d, _) in reversed(list(zip(ranges(left), ranges(right)))):
        left = left[:a]+right[c:d]+left[b:]
    return left


def prototype(left, right, name, before):
    def matches(data, symbol):
        return list(re.finditer(rb"^[\w \t*]+[ \t*]"+ident(symbol)+rb"\([^;{}\n]*\);[ \t]*\n", data, re.M))
    src, dst = matches(right, name), matches(left, before)
    if len(src) != 1 or len(dst) != 1 or matches(left, name):
        raise ConfigError(f"expected a unique new prototype for {name}")
    pos = dst[0].start()
    return left[:pos]+src[0][0]+left[pos:]


def assignment_tail(left, right, anchor):
    """Import a matching initializer suffix together with the following cleanup code."""
    if not re.fullmatch(r"[ \t]+\w+->\w+ = \w+;", anchor, re.ASCII):
        raise ConfigError("invalid initializer anchor")
    pattern = re.compile(rb"^"+re.escape(anchor.encode())+rb"$", re.M)
    matches = [list(pattern.finditer(data)) for data in (left, right)]
    if any(len(m) != 1 for m in matches):
        raise ConfigError("initializer anchor is missing or ambiguous")
    return left[:matches[0][0].start()]+right[matches[1][0].start():]


def trim_fields(data, record, fields):
    """Remove only a reviewed contiguous set of plain int declarations in a named record."""
    begin = list(re.finditer(rb"^struct[ \t]+"+ident(record)+rb"[ \t]*\{[ \t]*\n", data, re.M))
    if len(begin) != 1 or not fields or len(fields) != len(set(fields)):
        raise ConfigError(f"invalid record selection {record}")
    start = begin[0].end()
    end = data.find(b"\n};", start)
    if end < 0:
        raise ConfigError("unbounded record")
    body = data[start:end+1]
    pattern = b"".join(rb"^[ \t]+int[ \t]+"+ident(n)+rb";[ \t]*\n" for n in fields)
    matches = list(re.finditer(pattern, body, re.M))
    if len(matches) != 1 or any(len(re.findall(rb"\b"+ident(n)+rb"\b", body)) != 1 for n in fields):
        raise ConfigError(f"missing or ambiguous int declarations in {record}")
    pos = matches[0].start()
    if body[:pos].count(b"{") != body[:pos].count(b"}") or b"#" in body[pos:matches[0].end()]:
        raise ConfigError("nested declarations are unsupported")
    return data[:start+pos]+data[start+matches[0].end():]


def offset_changes(verdict, stock, code, refs):
    """Collect displacement evidence only after the existing comparison checked all references."""
    if verdict["status"] != "code-diff" or len(code) != len(stock) or len(code) % 4:
        return []
    skip = {pos for pos, _ in refs}
    changed, hits = 0, []
    for offset in range(0, len(code), 4):
        if offset in skip:
            continue
        a, b = [struct.unpack_from("<I", data, offset)[0] for data in (stock, code)]
        if a == b:
            continue
        changed += 1
        # AL LDR/STR word, positive immediate offset, no indexing, PC or stack reference.
        if (a ^ b) >> 12 or b & 0xffe00000 != 0xe5800000 or (b >> 16) & 15 in (13, 15):
            continue
        hits.append(dict(offset=offset, base=(b >> 16) & 15, kind="load" if b & (1 << 20) else "store",
                         stock=a & 4095, trial=b & 4095))
    if changed != verdict["different_words"]:
        return []
    return hits


def offset_clusters(units):
    groups = defaultdict(list)
    for src, unit in units.items():
        for name, row in sorted(unit["functions"].items()):
            for hit in row.get("offset_changes", []):
                delta = hit["stock"]-hit["trial"]
                groups[delta].append((src, name, hit["trial"]))
    return [dict(delta=d, instructions=len(hits), functions=sorted({n for _, n, _ in hits}),
                 units=sorted({src for src, _, _ in hits}), trial_offsets=sorted({v for _, _, v in hits}))
            for d, hits in sorted(groups.items()) if len(hits) > 1]


def parse_layout(dump, name):
    """Only top-level named declarations are usable as independent offset witnesses."""
    record = re.compile(r"^ *0 \| struct "+re.escape(name)+r"\n(.*?)^ *\| \[sizeof=(\d+), align=(\d+)\]$", re.S | re.M)
    matches = record.findall(dump)
    if len(matches) != 1:
        raise ConfigError(f"expected exactly one compiler layout for {name}")
    text, size, align = matches[0]
    entries = re.findall(r"^ *(\d+) \|   (\S[^\n]*?) (\w+)$", text, re.M)
    if not entries or len(set(n for _, _, n in entries)) != len(entries):
        raise ConfigError(f"ambiguous record fields for {name}")
    return dict(size=int(size), alignment=int(align), fields={n: int(o) for o, _, n in entries},
                all_int=all(t == "int" for _, t, _ in entries) and len(entries)*4 == int(size))


def layouts(tc, folder, cfg):
    return measure_records(tc, folder, cfg["unit"], [cfg["container"], *cfg["alternatives"]])


def measure_records(tc, folder, source, names):
    obj = folder/Path(source).with_suffix(".o")
    if not obj.is_file() or not source.endswith(".c"):
        raise ConfigError(f"layout unit not built: {source}")
    output = obj.with_suffix(".layout.o")
    command = [tc["compiler"], *tc["flags"], "-Xclang", "-fdump-record-layouts", "-c", source, "-o", str(output)]
    check = subprocess.run(command, cwd=folder, capture_output=True, env=dict(os.environ, TMPDIR=str(folder)))
    if check.returncode or build.digest(output) != build.digest(obj):
        raise ConfigError("layout diagnostics changed build")
    output.unlink()
    return {n: parse_layout(check.stdout.decode(errors="replace"), n) for n in names}


def count_stores(code, count_offset, union_offset):
    """Find short A32 blocks storing a constant count beside an address of a union."""
    import capstone as cs
    from capstone import arm
    dis = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_ARM)
    dis.detail = True
    recent, stores = [], []
    for ins in dis.disasm(code, 0):
        op = ins.operands
        if (ins.id == arm.ARM_INS_STR and len(op) == 2 and op[1].type == arm.ARM_OP_MEM
                and not ins.writeback and op[1].mem.disp == count_offset and not op[1].mem.index
                and ins.cc == arm.ARM_CC_AL):
            base, val = op[1].mem.base, op[0].reg
            if base != val and base not in (arm.ARM_REG_SP, arm.ARM_REG_PC):
                address, literal = None, None
                for prev in reversed(recent):
                    args = prev.operands
                    writes = prev.regs_access()[1]
                    if val in writes and literal is None:
                        if (prev.id != arm.ARM_INS_MOV or args[0].reg != val or len(args) != 2
                                or args[1].type != arm.ARM_OP_IMM):
                            break
                        literal = prev
                    if (prev.id == arm.ARM_INS_ADD and len(args) == 3 and args[1].type == arm.ARM_OP_REG
                            and args[1].reg == base and args[2].type == arm.ARM_OP_IMM
                            and args[2].imm == union_offset and args[0].reg not in (base, val)):
                        address = prev
                    if literal and address:
                        stores.append(dict(store=ins.address, address=address.address, mov=literal.address,
                                           count=literal.operands[1].imm))
                        break
                    if base in writes and address is None:
                        break
        if (ins.cc != arm.ARM_CC_AL or ins.group(cs.CS_GRP_JUMP) or ins.group(cs.CS_GRP_CALL)
                or arm.ARM_REG_PC in ins.regs_access()[1]):
            recent.clear()
        else:
            recent = recent[-7:]+[ins]
    return stores


def verify_layout(cfg, before, after, data, rows):
    owner = cfg["container"]
    variants = cfg["alternatives"]
    if not variants or len(set(variants)) != len(variants) or not all(after[n]["all_int"] for n in variants):
        raise ConfigError("expected separate int threshold records")
    field = cfg["count_field"]
    previous, current = (r[owner]["fields"] for r in (before, after))
    if field not in previous or previous[field] != current.get(field) or cfg["union"] not in current:
        raise ConfigError("unverified count location")
    span = rows.get(cfg["initializer"], {}).get("stock", {})
    if "offset" not in span:
        raise ConfigError("missing layout initializer")
    offset = span["offset"]
    stores = count_stores(data[offset:offset+span["size"]], current[field], current[cfg["union"]])
    counts = [after[n]["size"]//4 for n in variants]
    if Counter(s["count"] for s in stores) != Counter(counts) or len(set(counts)) != len(counts):
        raise ConfigError("stock array counts differ from candidate layout")
    for hit in stores:
        hit["candidate"] = variants[counts.index(hit["count"])]
    return dict(before=before, after=after, count_stores=stores, initializer=cfg["initializer"])

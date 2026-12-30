"""Inventory and compare named text spans in classic little-endian ARM kallsyms."""
from collections import Counter, defaultdict
from fnmatch import fnmatchcase
from hashlib import sha256
from pathlib import Path
import re
import shutil
import struct
import subprocess

from . import stock
from .config import ConfigError


def align(n, boundary):
    return (n + boundary - 1) & -boundary


def tokens(data, boundaries=(16, 8, 4)):
    # scripts/kallsyms.c reserves symbols already used as single-byte tokens.
    digits = b"".join(bytes((c, 0)) for c in b"0123456789")
    for match in re.finditer(digits, data):
        start = match.start()
        for _ in range(48):
            start = data.rfind(b"\0", max(0, start-256), start-1)+1
            if not start:
                break
        if not start or start % 4:
            continue
        table, offsets, pos = [], [], start
        for _ in range(256):
            end = data.find(b"\0", pos, pos+256)
            if end < 0:
                break
            offsets.append(pos-start)
            table.append(data[pos:end])
            pos = end+1
        if len(table) != 256:
            continue
        index = struct.pack("<256H", *offsets)
        for boundary in boundaries:
            if start % boundary == 0 and data.startswith(index, align(pos, boundary)):
                yield start, table, boundary


def layouts(data, start, boundary, width=4):
    # The marker array gives the symbol count to within one group of 256.
    fmt = "Q" if width == 8 else "I"
    stop = start
    while stop >= start-boundary+width and not any(data[stop-width:stop]):
        stop -= width
    first = stop-width
    while first >= width and any(data[first:first+width]) and stop-first <= 65536:
        first -= width
    if first < width or first % boundary or stop-first < 2*width or stop-first > 65536:
        return
    markers = struct.unpack_from(f"<{(stop-first)//width}{fmt}", data, first)
    if markers[0] or any(a >= b for a, b in zip(markers, markers[1:])):
        return
    # Last group has at most 256 records, each with a one-byte length.
    limit = first-markers[-1]
    for names in range(align(max(2*boundary, limit-65536-boundary), boundary), limit, boundary):
        n, = struct.unpack_from("<"+fmt, data, names-boundary)
        if (n+255)//256 != len(markers) or n*4 > names-2*boundary:
            continue
        pos = names
        for i in range(n):
            if pos >= first or not data[pos] or (i % 256 == 0 and pos-names != markers[i//256]):
                break
            pos += data[pos]+1
        else:
            if align(pos, boundary) == first:
                yield n, names


def text_only_origin(data, addresses, labels, names, tokens, index):
    """Without data symbols, require independent references to all three tables.

    A32 kallsyms_expand_symbol uses MOVW/MOVT to access the names, token table
    and token index. The Image base is page aligned but _stext need not be it.
    """
    expand = [a for a, s in zip(addresses, labels) if s[1:] == "kallsyms_expand_symbol"]
    if len(expand) != 1:
        return None
    valid = []
    for off in range(expand[0] % 4096, len(data)-192, 4096):
        origin = expand[0]-off
        if origin < 0 or origin > addresses[0]:
            continue
        low, refs = {}, set()
        for word in struct.unpack_from("<48I", data, off):
            opcode, reg = word & 0xfff00000, word >> 12 & 15
            imm = (word >> 4 & 0xf000) | (word & 0xfff)
            if opcode == 0xe3000000:
                low[reg] = imm
            elif opcode == 0xe3400000 and reg in low:
                refs.add(((imm << 16) | low.pop(reg))-origin)
        if {names, tokens, index} <= refs:
            valid.append(origin)
    return valid[0] if len(valid) == 1 else None


def relative_arm64_base(data, pos):
    """Read an absolute base or resolve the one RELA entry for this field."""
    value, = struct.unpack_from("<Q", data, pos)
    if value:
        return value
    # R_AARCH64_RELATIVE entries encode (base+pos, 1027, base).
    matches = set()
    for m in re.finditer(struct.pack("<Q", 1027), data):
        i = m.start()
        if i < 8 or i % 8 or i+16 > len(data):
            continue
        target, _, addend = struct.unpack_from("<QQQ", data, i-8)
        if addend and target == addend+pos:
            matches.add(addend)
    return matches.pop() if len(matches) == 1 else None


def symbol_table(data):
    arm64 = data[56:60] == b"ARM\x64"
    for start, table, boundary in tokens(data, (256, 16, 8) if arm64 else (16, 8, 4)):
        for n, names in layouts(data, start, boundary, 8 if arm64 else 4):
            pos, labels = names, []
            for _ in range(n):
                length = data[pos]
                label = b"".join(table[c] for c in data[pos+1:pos+1+length])
                if len(label) < 2 or not label.isascii() or not label.decode().isprintable():
                    break
                labels.append(label.decode())
                pos += length+1
            if len(labels) != n:
                continue
            for relative in ((True,) if arm64 else (True, False)):
                end = names-boundary*(2 if relative else 1)
                base = struct.unpack_from("<I", data, end)[0] if relative else 0
                offsets = struct.unpack_from(f"<{n}I", data, end-align(n*4, boundary))
                if any(a > b for a, b in zip(offsets, offsets[1:])):
                    continue
                if arm64:
                    # Classic base-relative ARM64 only. Require anchors from the decoded image.
                    # The linker omits its own kallsyms tables from the symbol list.
                    text = [off for label, off in zip(labels, offsets) if label in ("T_text", "t_text")]
                    if text != [0] or not any(label[1:] == "linux_banner" for label in labels):
                        continue
                    base = relative_arm64_base(data, end)
                    if base is None or base % 4096 or base + offsets[-1] >= 1 << 64:
                        continue
                addresses = [base+off for off in offsets]
                anchors = {label[1:]: addr for label, addr in zip(labels, addresses)
                           if label[1:] in ("_text", "linux_banner", "kallsyms_names", "kallsyms_token_table")}
                if not relative and "linux_banner" not in anchors and "kallsyms_names" not in anchors:
                    index = align(start+sum(len(token)+1 for token in table), boundary)
                    origin = text_only_origin(data, addresses, labels, names, start, index)
                    if origin is not None and anchors.get("_text", origin) == origin:
                        return origin, [(addr-origin, label[0], label[1:]) for addr, label in zip(addresses, labels)]
                if "_text" not in anchors:
                    continue
                origin = anchors["_text"]
                checks = {"kallsyms_names": names, "kallsyms_token_table": start}
                if any(anchors[k]-origin != v for k, v in checks.items() if k in anchors):
                    continue
                if "linux_banner" in anchors:
                    if anchors["linux_banner"] < origin or not data.startswith(b"Linux version ", anchors["linux_banner"]-origin):
                        continue
                elif not checks.keys() <= anchors.keys():
                    continue
                return origin, [(addr-origin, label[0], label[1:]) for addr, label in zip(addresses, labels)]
    raise ConfigError("no validated classic ARM kallsyms table with image anchors")


def symbols(data):
    return symbol_table(data)[1]


def spans(path, patterns):
    return text_spans(stock.kernel_bytes(path), patterns)


def text_spans(data, patterns, table=None):
    if table is None:
        table = symbols(data)
    results = defaultdict(list)
    previous = end = None
    for offset, kind, name in reversed(table):
        if previous != offset:
            end, previous = previous, offset
        if kind in "TtWw" and (not patterns or any(fnmatchcase(name, p) for p in patterns)):
            results[name].append((offset, end))
    out = {}
    for name, entries in results.items():
        if len(entries) != 1:
            out[name] = dict(reason="ambiguous")
            continue
        begin, end = entries[0]
        if end is None or not 0 <= begin < end <= len(data):
            out[name] = dict(reason="unbounded")
            continue
        out[name] = dict(offset=begin, size=end-begin, sha256=sha256(data[begin:end]).hexdigest())
    return out


def leads(dev, symbols, donors):
    """Find references, including declarations and callers. Match pinned files only."""
    if len(symbols) > 512:
        raise ConfigError("narrow --only to at most 512 names for a donor search")
    hits = defaultdict(set)
    for name in donors:
        donor = dev.donor(name)
        donor.check()
        run = subprocess.run(["git", "-C", str(donor.path), "grep", "--no-color", "-n", "-I", "-w", "-F",
                              "-f", "-", "--", "*.c", "*.h", "*.S"], text=True, errors="replace",
                             input="\n".join(sorted(symbols))+"\n", capture_output=True)
        if run.returncode not in (0, 1):
            raise ConfigError(f"cannot search {name}: {run.stderr.strip()}")
        for line in run.stdout.splitlines():
            file, lineno, text = line.split(":", 2)
            for symbol in symbols.intersection(re.findall(r"\w+", text)):
                hits[symbol].add(f"{name}:{file}:{lineno}")
    return hits


def inventory(dev, trial=None, patterns=None, report="builtins", donors=()):
    if dev.arch not in ("arm", "arm64") or not dev.stock_kernel:
        raise ConfigError("builtins needs ARM or ARM64 and stock.kernel")
    reference = stock.kernel_bytes(dev.stock_kernel)
    if dev.arch == "arm64" and reference[56:60] != b"ARM\x64":
        raise ConfigError("expected stock ARM64 Image")
    old = text_spans(reference, patterns)
    if not old:
        raise ConfigError("no matching stock text symbols")
    candidate = stock.kernel_bytes(trial) if trial else None
    if trial and dev.arch == "arm64" and candidate[56:60] != b"ARM\x64":
        raise ConfigError("expected trial ARM64 Image")
    new = text_spans(candidate, patterns) if trial else {}
    refs = leads(dev, old.keys() | new.keys(), donors) if donors else {}
    rows = []
    for name in sorted(old.keys() | new.keys()):
        a, b = old.get(name, {}), new.get(name, {})
        status = a.get("reason") or b.get("reason")
        if not status:
            status = ("inventory" if not trial else "trial-only" if not a else "stock-only" if not b else
                      "identical" if a["sha256"] == b["sha256"] else "different")
        row = dict(symbol=name, status=status)
        if trial:
            row["first_difference"] = ""
            if status == "different":
                length = min(a["size"], b["size"])
                left = reference[a["offset"]:a["offset"]+length]
                right = candidate[b["offset"]:b["offset"]+length]
                row["first_difference"] = next((i for i in range(length) if left[i] != right[i]), length)
        if donors:
            row["source_references"] = " ".join(sorted(refs.get(name, [])))
        for side, span in (("stock", a), ("trial", b)):
            for key in ("offset", "size", "sha256"):
                row[side+"_"+key] = span.get(key, "")
        rows.append(row)
    stock.write(dev.reports/(report+".tsv"), rows, list(rows[0]))
    return dict(selection=patterns or ["*"], counts=Counter(row["status"] for row in rows),
                donors={d: dev.donor(d).rev for d in donors},
                stock_sha256=sha256(dev.stock_kernel.read_bytes()).hexdigest(),
                trial_sha256=sha256(trial.read_bytes()).hexdigest() if trial else None,
                file=report+".tsv", scope="Individual linked text spans, including padding and address references")


def source_file(name):
    from .native import relative
    path = Path(relative(name))
    if path.name not in ("Makefile", "Kconfig", "Kbuild") and path.suffix not in (
            ".c", ".h", ".S", ".dts", ".dtsi", ".dtso", ".mk", ".Kconfig"):
        raise ConfigError(f"expected kernel source or build file: {name}")
    return path


def edit(dev, donor, files, new):
    """Keep editable sources outside pinned checkouts, with the revision they target."""
    from .assembly import check_path
    donor.check()
    if not donor.workspace or donor.role != "base":
        raise ConfigError("select the base project of a pinned workspace")
    folder = check_path(dev.root, "builtins/"+donor.name)
    if any(folder.resolve().is_relative_to(d.path.resolve()) for d in dev.donors):
        raise ConfigError("keep builtin edits outside donor projects")
    folder.mkdir(parents=True, exist_ok=True)
    revision = check_path(folder, "revision")
    if not revision.exists():
        with revision.open("x") as stream:
            stream.write(donor.rev+"\n")
    if revision.read_text().strip() != donor.rev:
        raise ConfigError(f"review edits for the previous revision in {folder}")
    for name in files:
        rel = source_file(name)
        src = check_path(donor.path, rel)
        dest = check_path(folder, "tree/"+str(rel))
        if not dest.exists():
            if src.exists() == new:
                raise ConfigError(f"{rel}: " + ("already exists in donor" if new else "missing, use --new to create"))
            if not new:
                from .config import git
                git(donor.path, "ls-files", "--error-unmatch", "--", str(rel))
            dest.parent.mkdir(parents=True, exist_ok=True)
            if new:
                dest.touch(exist_ok=False)
            else:
                shutil.copyfile(src, dest)
        print(dest)


def overlay(dev, donor, root):
    """Apply to a disposable checkout only. Never write the donor or stock image."""
    from .assembly import check_path
    folder = check_path(dev.root, "builtins/"+donor.name)
    if not folder.exists():
        return {}
    if check_path(folder, "revision").read_text().strip() != donor.rev:
        raise ConfigError(f"stale built-in edits for {donor.name}")
    tree = check_path(folder, "tree")
    changed = {}
    for file in sorted(tree.rglob("*")):
        if file.is_symlink():
            raise ConfigError(f"symlink in built-in edits: {file}")
        if file.is_dir():
            continue
        rel = source_file(str(file.relative_to(tree)))
        target = check_path(root, rel)
        if not file.is_file() or not file.stat().st_size:
            raise ConfigError(f"empty or invalid built-in edit: {rel}")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(file, target)
        changed[str(rel)] = sha256(file.read_bytes()).hexdigest()
    return changed

"""Try every version of one C file from Git histories and rank them by how well they explain what differs from stock.

No kernel link, so a version takes seconds. A 32-bit ARM file is compared with stock word by word, apart from what the
linker fills in. That does not work for ARM64 with LTO: a file built alone never equals the kernel, because the full link
also inlines code of other files. So there this compares changes instead: does going from the current file to a version
change a function the same way as going from the rebuilt kernel to stock?

On ARM64 `explained` means the same instructions, calls and texts are added and removed. It ignores registers, stack
slots and order. It is a strong lead on both and no proof. Build the kernel and run `tool image_diff`.
"""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
import csv
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from . import kernel_image, file_versions, stock, try_source
from .kernel_calls import direct
from .kernel_image import plain
from .config import ConfigError, Device
from .file_versions import collect

BITCODE = (b"BC\xc0\xde", b"\xde\xc0\x17\x0b")
REGISTER = re.compile(r"\b([wxbhsdqv])(\d+|zr)\b")
REGISTER32 = re.compile(r"\b(r\d+|sb|sl|ip|lr)\b")
PAGES = (274, 275, 276)                                    # ADRP and ADR relocations
FUNCTIONS = "tTwW"


def short(name):
    return plain(name).removesuffix(".cfi")


def naming(text, names, away):
    """One name for an address in a linked kernel and in an object. Merged constants have none."""
    if text and len(text) > 3 and kernel_image.TEXT.match(text):
        return repr(text.decode("ascii"))[:200]
    return min(map(short, names)) if names and away < 256 else "unnamed"


def tokens(data, refs, arch="arm64"):
    """What a function does as a multiset: instructions without registers, stack slots, distances or addresses."""
    try:
        import capstone
    except ImportError:
        raise ConfigError("this needs capstone, see requirements.txt") from None
    machine = capstone.Cs(capstone.CS_ARCH_ARM64 if arch == "arm64" else capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    machine.skipdata = True
    found = Counter()
    for ins in machine.disasm(data, 0):
        name, args, i = ins.mnemonic, ins.op_str, ins.address//4
        if i in refs and refs[i] is None:                  # holds only a part of an address
            continue
        if arch == "arm" and i not in refs:
            link = direct(int.from_bytes(ins.bytes, "little"), arch)
            if not re.search(r"\b(sp|fp)\b", args):
                found[(name+" "+("" if link else REGISTER32.sub("r", args))).strip()] += 1
            continue
        if name in ("adrp", "udf", "nop", ".byte") or name == "mov" and "#" not in args and i not in refs:
            continue
        if i in refs:
            found[f"{name} <{refs[i]}>"] += 1
        elif not re.search(r"\b(sp|x29)\b", args):
            if name[:2] in ("b.", "cb", "tb") or name in ("b", "bl"):
                args = args.rpartition("#")[0]
            found[(name+" "+REGISTER.sub(r"\1", args)).strip(" ,")] += 1
    return found


def linked(image, reader, name):
    """Tokens of a function in a kernel image."""
    off, places = image.unique[name], image.places[0]
    i = bisect_right(places, off)
    size = (places[i] if i < len(places) else len(image.data))-off
    refs = {}
    for at, (target, kind) in reader.read(off, size)[1].items():
        if kind == "page":
            refs[at] = None
        else:
            names, away = image.locate(target)
            refs[at] = naming(image.string(target) if away else None, names, away)
    return tokens(image.data[off:off+size], refs, image.arch)


def isolated(path):
    """{function: tokens} of an object file."""
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    with Path(path).open("rb") as stream:
        elf = ELFFile(stream)
        table, relocations, sections = elf.get_section_by_name(".symtab"), defaultdict(list), {}
        for section in elf.iter_sections():
            if isinstance(section, RelocationSection):
                relocations[section["sh_info"]].extend(section.iter_relocations())

        def contents(index):
            if index not in sections:
                sections[index] = elf.get_section(index).data()
            return sections[index]

        def target(entry):
            symbol = table.get_symbol(entry["r_info_sym"])
            index = symbol["st_shndx"]
            if isinstance(index, int) and (symbol["st_info"]["type"] == "STT_SECTION" or symbol.name.startswith(".L")):
                at = symbol["st_value"]+entry["r_addend"]
                return naming(contents(index)[at:at+1024].split(b"\0")[0], (), 0)
            return naming(None, (symbol.name,), max(entry["r_addend"], 0))
        result = {}
        for symbol in table.iter_symbols():
            index, start, size = symbol["st_shndx"], symbol["st_value"], symbol["st_size"]
            # The plain name of a CFI function is only its jump entry.
            if symbol["st_info"]["type"] == "STT_FUNC" and isinstance(index, int) and size > 8:
                refs = {(r["r_offset"]-start)//4: target(r) for r in relocations[index]
                        if start <= r["r_offset"] < start+size and r["r_info_type"] not in PAGES}
                result[plain(symbol.name)] = tokens(contents(index)[start:start+size], refs)
    return result


def minus(a, b):
    """Signed difference of two multisets, without zeros."""
    return {k: n for k in a.keys() | b.keys() if (n := a.get(k, 0)-b.get(k, 0))}


def weight(change):
    return sum(map(abs, change.values()))


class Bench(file_versions.Bench):
    """Compiles a file as in the kernel and also does the LTO step, for this file alone."""

    def __init__(self, dev, source, folder, linker=None):
        super().__init__([dev.base], dev.out, source, dev.environment(), folder)
        flags = [str(dev.expand(f)) for f in dev.build.get("make", [])]
        self.linker = linker or next((f.split("=", 1)[1] for f in flags if f.startswith("LDGOLD=")), None)
        record = dev.out/".vmlinux.cmd"
        words = record.read_text().split() if record.is_file() else []
        self.options = [w for w in words if re.match(r"--(no-)?fix-cortex|-plugin-opt=", w)]

    def read(self, obj):
        """{function: tokens}, or an error as text."""
        if obj.read_bytes()[:4] in BITCODE:
            if not self.linker:
                raise ConfigError("the object is LTO bitcode, name the gold linker with --linker")
            bitcode, obj = obj, obj.with_name("linked.o")
            done = subprocess.run([self.linker, "-EL", "-plugin", "LLVMgold.so", *self.options, "-maarch64_elf64_le_vec",
                                   "-r", "-o", str(obj), str(bitcode)], cwd=obj.parent, env=self.env, capture_output=True,
                                  text=True, errors="replace")
            if done.returncode:
                return "link: "+done.stderr.strip()[-200:]
        return isolated(obj)

    def judge(self, version):
        return self.attempt(version, self.read)


def score(current, version, want):
    """Judge one version. `want` is {function: change from the rebuilt kernel to stock} for every function of the file."""
    rows, total = {}, 0
    for name, change in want.items():
        if name not in current:
            total += weight(change)
            continue
        if name not in version:
            got = None                                     # static functions disappear when they are inlined
            left = weight(change)
        else:
            got = minus(version[name], current[name])
            left = weight(minus(change, got))
        total += left
        if change or got or got is None:
            rows[name] = ("gone" if got is None else "explained" if change and not left else "breaks" if not change else "closer" if left < weight(change)
                          else "no effect" if not got else "wrong", weight(change), left)
    return rows, total


@lru_cache(maxsize=1)
def stock_functions(path, changed):
    """The functions of the stock kernel, decoded once for all files."""
    return try_source.Kernel(stock.kernel_bytes(path))


def compare_directly(dev, source, versions, workers=4, functions=(), module=None, compiler=None):
    """The same result as `run`, from comparing each function with stock itself."""
    path = dev.stock_kernel
    goals = try_source.bodies(module) if module else stock_functions(path, path.stat().st_mtime_ns)
    results = try_source.run(goals, dev.base, dev.out, source, sorted(functions), versions,
                             try_source.environment(dev.out, dev.environment(), compiler), workers)
    current = results[0][1]
    if isinstance(current, str):
        raise ConfigError("the current file does not build: "+current)
    names, judged = {n for _, r in results if not isinstance(r, str) for n in r}, []
    size = {n: len(goals.get(n)) for n in names}
    now = {n: current.get(n, size[n]) for n in names}
    for label, found in results[1:]:
        if isinstance(found, str):
            judged.append((label, {}, found))
            continue
        rows = {}
        for name, old in now.items():
            left = found.get(name, size[name])
            if old or left:
                rows[name] = ("gone" if name not in found else "breaks" if not old else "explained" if not left
                              else "closer" if left < old else "no effect" if left == old else "wrong", old, left)
        judged.append((label, rows, sum(r[2] for r in rows.values())))
    return {n: {"words": d} for n, d in now.items() if d}, {}, sum(now.values()), judged


def run(dev, source, versions, linker=None, workers=4, functions=(), module=None, compiler=None):
    """Return (functions that differ, helpers inlined from other files, start score, [(label, rows, total or error)])."""
    if dev.arch == "arm":
        return compare_directly(dev, source, versions, workers, functions, module, compiler)
    if module:
        raise ConfigError("--module is for 32-bit ARM. Use `try-module` for an ARM64 module")
    from .arm64_aligned import Reader
    a, b = kernel_image.pair(dev)
    ra, rb = Reader(a), Reader(b)
    with tempfile.TemporaryDirectory(prefix="kr-versions-", dir="/dev/shm" if os.path.isdir("/dev/shm") else None) as folder:
        bench = Bench(dev, source, folder, linker)
        current = bench.judge(("current", bench.original.read_bytes(), None))[1]
        if isinstance(current, str):
            raise ConfigError("the current file does not build: "+current)
        want, helpers = {}, {}
        for name in current:
            if name != "__cfi_check" and name in a.unique and name in b.unique and (not functions or short(name) in functions):
                built = linked(b, rb, name)
                want[name] = minus(linked(a, ra, name), built)
                if want[name]:
                    # A call that only the file on its own has was inlined by the full link.
                    helpers[name] = sorted(k[4:-1] for k in minus(current[name], built)
                                           if k.startswith("bl <") and current[name][k] > built[k] and k[4:-1] not in want)
        if not any(want.values()):
            return {}, {}, 0, []

        def attempt(version):
            label, result = bench.judge(version)
            return (label, {}, result) if isinstance(result, str) else (label, *score(current, result, want))
        with ThreadPoolExecutor(workers) as pool:
            results = list(pool.map(attempt, versions))
            # The rest of a version can be wrong although one function in it is right.
            solved = {n for _, rows, _ in results for n, r in rows.items() if r[0] == "explained"}
            single = [short(n) for n in want if want[n] and n not in solved]
            results += pool.map(attempt, file_versions.grafts(bench.original.read_bytes(), versions, single))
    return {n: w for n, w in want.items() if w}, helpers, sum(map(weight, want.values())), results


def separate_objects(dev):
    """Lines `function, object` for a kernel that keeps no archive of its members, as 32-bit ARM does."""
    paths = sorted(str(p.relative_to(dev.out)) for p in dev.out.rglob("*.o")
                   if any((root/p.relative_to(dev.out)).with_suffix(".c").is_file() for root in (dev.base, dev.out)))
    if not paths:
        raise ConfigError("no objects in the output")
    done = subprocess.run(["xargs", "nm", "-A"], input="\n".join(paths), cwd=dev.out, env=dev.environment(),
                          capture_output=True, text=True, errors="replace")
    lines = []
    for line in done.stdout.splitlines():
        place, _, rest = line.partition(":")
        words = rest.split()
        if len(words) == 3 and words[1] in FUNCTIONS:
            lines.append(f"{words[2]}\t{place}")
    if not lines:
        raise ConfigError("nm cannot read the objects: "+done.stderr.strip()[-200:])
    return lines


def owners(dev):
    """{function: object files that define it}, read from the build once and kept beside the reports."""
    if dev.arch == "arm":
        return kept_owners(dev, kernel_image.built(dev), separate_objects)
    archive = next((p for p in (dev.out/"built-in.o", dev.out/"built-in.a", dev.out/"vmlinux.a") if p.is_file()), None)
    if archive is None:
        raise ConfigError("no built-in archive in the output")

    def members(dev):
        env, done = dev.environment(), None
        for tool in ("llvm-nm", "nm"):                     # nm cannot read LTO objects
            if shutil.which(tool, path=env["PATH"]):
                done = subprocess.run([shutil.which(tool, path=env["PATH"]), "-A", archive.name], cwd=dev.out, env=env,
                                      capture_output=True, text=True, errors="replace")
                break
        if done is None or not done.stdout:
            raise ConfigError("llvm-nm cannot read "+str(archive))
        lines = []
        for line in done.stdout.splitlines():
            place, _, rest = line.rpartition(": ")
            words = rest.split()
            if len(words) > 1 and words[-2] in FUNCTIONS:
                lines.append(f"{words[-1]}\t{re.split('[:[]', place.removeprefix(archive.name+':'))[0].strip().rstrip(']')}")
        return lines
    return kept_owners(dev, archive, members)


def kept_owners(dev, made, read):
    """Read the owners once for this version of the file `made`."""
    kept, info = dev.reports/f"{dev.arch}-objects.tsv", made.stat()
    stamp = f"# {made} {info.st_size} {info.st_mtime_ns}"
    lines = kept.read_text().splitlines() if kept.is_file() else []
    if not lines or lines[0] != stamp:
        lines = [stamp, *read(dev)]
        kept.parent.mkdir(parents=True, exist_ok=True)
        kept.write_text("\n".join(lines)+"\n")
    found = defaultdict(list)
    for line in lines[1:]:
        name, _, obj = line.partition("\t")
        found[short(name)].append(obj)
    return found


def judge_file(dev, places, source, names, limit, linker, workers, rows, compiler=None):
    """Add one row for each open function of a file."""
    base = dict(source=source)
    try:
        versions, lost = collect(places, source, limit)
        if not versions:
            rows += [dict(base, function=short(n), result="no other version") for n in names]
            return
        want, helpers, start, results = run(dev, source, versions, linker, workers, compiler=compiler)
    except (ConfigError, OSError, StopIteration) as error:
        rows += [dict(base, function=short(n), result="failed", note=str(error)[:200]) for n in names]
        return
    errors = Counter(r[2] for r in results if isinstance(r[2], str))
    failed, note = errors.total(), errors.most_common(1)[0][0][:200] if errors else ""
    judged = [r for r in results if not isinstance(r[2], str)]
    for name in names:
        row = dict(base, function=short(name), versions=len(versions), failed=failed+lost, note=note)
        rows.append(row)
        if name not in want:
            row["result"] = "only addresses" if dev.arch == "arm" else "only registers or order"
            continue
        # The least change to the rest of the file wins between versions that explain a function equally.
        tries = sorted(((r[name][2], total, r[name][0], label) for label, r, total in judged if name in r))
        row.update(wanted=weight(want[name]), helpers=" ".join(helpers.get(name, ())[:8]))
        if tries:
            left, total, state, label = tries[0]
            row.update(left=left, result=state)
            if state in ("explained", "closer"):           # any version is as good as the next one otherwise
                row.update(version=label, total=total, start=start)
        else:
            row["result"] = "no version builds" if not judged else "no effect"


def scan(dev, places, limit=12, linker=None, workers=4, only="", report=print, compiler=None):
    """Judge every file that owns an open function of the last `kernel_report`."""
    path = dev.reports/f"{dev.arch}-functions.tsv"
    if not path.is_file():
        raise ConfigError("run `tool kernel_report` first")
    with path.open(encoding="utf-8", newline="") as stream:
        names = [r["symbol"].partition("#")[0] for r in csv.DictReader(stream, delimiter="\t") if r["status"] in ("size", "different")]
    owner, files, rows = owners(dev), defaultdict(set), []
    for name in names:
        objects = owner.get(short(name), [])
        sources = [o[:-2]+".c" for o in objects if any((root/o).with_suffix(".c").is_file() for root in (dev.base, dev.out))]
        if len(sources) == 1:
            files[sources[0]].add(name)
        else:
            rows.append(dict(source=" ".join(objects[:3]), function=short(name),
                             result="assembly or unknown" if not sources else "name in several files"))
    lines = {}
    patterns = dev.reports/f"{dev.arch}-patterns.tsv"
    if patterns.is_file():
        with patterns.open(encoding="utf-8", newline="") as stream:
            for row in csv.DictReader(stream, delimiter="\t"):
                if row["pattern"] == "lines":
                    lines.update(dict.fromkeys(row["names"].split(), row["detail"]))
    for source in sorted(f for f in files if only in f):
        start, names = len(rows), sorted(files[source])
        judge_file(dev, places, source, names, limit, linker, workers, rows, compiler)
        for name, row in zip(names, rows[start:], strict=True):
            # A version that moves the lines by chance and spoils the rest of the file is no explanation.
            if name in lines and (row["result"] != "explained" or row["total"] >= row["start"]):
                row.update(result="line numbers", version="", note=lines[name])
        counts = Counter(r["result"] for r in rows[start:])
        report(f"{source}: "+", ".join(f"{n} {k}" for k, n in counts.most_common())
               + "".join(f"; {n}" for n in sorted({r["note"] for r in rows[start:] if r["result"] == "line numbers"})))
    return rows


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("device")
    p.add_argument("source", nargs="?", help="C file, relative to the kernel tree")
    p.add_argument("functions", nargs="*", help="only judge these functions")
    p.add_argument("--open", nargs="?", const="", metavar="PART", help="every file that is open in the last kernel_report, "
                   "or only those with PART in their path")
    p.add_argument("--repo", action="append", default=[], metavar="REPO[@REV]",
                   help="Git source to take versions from, such as repo@branch. @--all uses every branch. Repeatable")
    p.add_argument("--path", help="path of the file in those sources, when it differs")
    p.add_argument("--file", action="append", default=[], type=Path, help="a complete replacement file. Repeatable")
    p.add_argument("--limit", type=int, default=40, help="versions per source, newest first")
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--linker", help="gold with the LLVM plugin. Default: LDGOLD of device.toml")
    p.add_argument("--tree", type=Path, help="kernel source of the build. Default: base.src of device.toml")
    p.add_argument("--build", type=Path, help="kernel output directory. Default: base.out")
    p.add_argument("--module", type=Path, help="stock module that has the functions, instead of the kernel. 32-bit ARM only")
    p.add_argument("--compiler", type=Path, help="isolated compiler launcher for kr-trial-cc. 32-bit ARM only")
    p.add_argument("--rows", type=int, default=8, help="versions to print")
    args = p.parse_args(argv)
    dev, path = Device(args.device), args.path or args.source
    dev.base, dev.out = (args.tree or dev.base).resolve(), (args.build or dev.out).resolve()
    if (args.open is None) == (args.source is None):
        p.error("name a source file or use --open")
    if args.open is not None:
        rows = scan(dev, args.repo, args.limit, args.linker, args.workers, args.open, lambda s: print(s, flush=True), args.compiler)
        output = dev.reports/f"{dev.arch}-versions.tsv"
        stock.write(output, rows, "source function result wanted left total start versions failed version helpers note".split())
        print("Functions: "+", ".join(f"{n} {k}" for k, n in Counter(r["result"] for r in rows).most_common()))
        print(f"Details: {output}. These are leads, `tool image_diff` is the check.")
        return
    versions, lost = collect(args.repo, path, args.limit)
    if lost:
        print(f"{lost} versions are not in these clones.")
    versions += [(str(f), f.read_bytes(), None) for f in args.file]
    want, helpers, start, results = run(dev, args.source, versions, args.linker, args.workers,
                                        {short(f) for f in args.functions}, args.module, args.compiler)
    if not want:
        print("No function of this file differs"+(", apart from what the linker fills in." if dev.arch == "arm" else
              " in instructions, calls or texts. Registers and order are not compared."))
        return
    print(f"{len(want)} functions differ from stock, {start} changes in all. {len(versions)} versions tried.")
    ranked = sorted((r for r in results if not isinstance(r[2], str)), key=lambda r: r[2])
    table = [dict(version=label, function=short(name), result=state, wanted=size, left=left, total=total)
             for label, rows, total in ranked for name, (state, size, left) in sorted(rows.items())]
    table += [dict(version=label, result="failed: "+error) for label, _, error in results if isinstance(error, str)]
    output = dev.reports/f"{dev.arch}-versions-{Path(args.source).stem}.tsv"
    stock.write(output, table, "version function result wanted left total".split())
    for label, rows, total in ranked[:args.rows]:
        states = defaultdict(list)
        for name, (state, size, left) in rows.items():
            states[state].append(short(name))
        print(f"{total:5} left  {label}")
        for state in ("explained", "closer", "breaks", "wrong", "gone"):
            if states[state]:
                print(f"        {state}: {', '.join(states[state][:8])}"+(" ..." if len(states[state]) > 8 else ""))
    failed = [r for r in results if isinstance(r[2], str)]
    if failed:
        print(f"{len(failed)} versions did not build, first: {failed[0][0]}: {failed[0][2][:160]}")
    solved = {n for _, rows, _ in ranked for n, r in rows.items() if r[0] == "explained"}
    for name in sorted(want.keys()-solved)[:args.rows]:
        extra = f" Also inlined here from other files: {', '.join(helpers[name][:6])}." if helpers.get(name) else ""
        print(f"Not explained: {short(name)}, {weight(want[name])} changes.{extra}")
    print(f"Details: {output}. These are leads, `tool image_diff` is the check.")


if __name__ == "__main__":
    main()

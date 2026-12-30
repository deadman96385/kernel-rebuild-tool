"""Try every version of one C file from Git histories and rank them by how well they explain what differs from stock.

No kernel link, so a version takes seconds. With LTO a file built alone never equals the kernel, because the full link
also inlines code of other files. So this compares changes instead: does going from the current file to a version
change a function the same way as going from the rebuilt kernel to stock?

`explained` means the same instructions, calls and texts are added and removed. It ignores registers, stack slots and
order, so it is a strong lead and no proof. Build the kernel and run `tool image_diff`.
"""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import subprocess
import tempfile

from . import arm64_image, stock
from .arm64_image import plain
from .config import ConfigError, Device
from .try_source import command

BITCODE = (b"BC\xc0\xde", b"\xde\xc0\x17\x0b")
REGISTER = re.compile(r"\b([wxbhsdqv])(\d+|zr)\b")
PAGES = (274, 275, 276)                                    # ADRP and ADR relocations
FUNCTIONS = "tTwW"


def short(name):
    return plain(name).removesuffix(".cfi")


def naming(text, names, away):
    """One name for an address in a linked kernel and in an object. Merged constants have none."""
    if text and len(text) > 3 and arm64_image.TEXT.match(text):
        return repr(text.decode("ascii"))[:200]
    return min(map(short, names)) if names and away < 256 else "unnamed"


def tokens(data, refs):
    """What a function does as a multiset: instructions without registers, stack slots, distances or addresses."""
    try:
        import capstone
    except ImportError:
        raise ConfigError("this needs capstone, see requirements.txt") from None
    machine = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    machine.skipdata = True
    found = Counter()
    for ins in machine.disasm(data, 0):
        name, args, i = ins.mnemonic, ins.op_str, ins.address//4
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
        if kind != "page":
            names, away = image.locate(target)
            refs[at] = naming(image.string(target) if away else None, names, away)
    return tokens(image.data[off:off+size], refs)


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


# Donor clones may lack old files. Reading them must not download into them.
READ_ONLY = {"GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "none"}


def git(repo, *args, text=True):
    done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, env={**os.environ, **READ_ONLY})
    if done.returncode:
        raise ConfigError(f"git {args[0]}: {done.stderr.decode(errors='replace').strip()[-300:]}")
    return done.stdout.decode(errors="replace") if text else done.stdout


def history(repo, revs, path, limit=40):
    """Every distinct version of a file, newest first, as (label, blob, revision)."""
    result, seen = [], set()
    log = git(repo, "log", "--format=%H%x09%as%x09%s", *(revs or ["HEAD"]), "--", path)
    for line in log.splitlines():
        rev, date, title = line.split("\t", 2)
        blob = subprocess.run(["git", "-C", str(repo), "rev-parse", "-q", "--verify", f"{rev}:{path}"],
                              capture_output=True, text=True, env={**os.environ, **READ_ONLY}).stdout.strip()
        if blob and blob not in seen:
            seen.add(blob)
            result.append((f"{rev[:12]} {date} {title[:70]}", blob, rev))
            if len(result) == limit:
                break
    return result


class Bench:
    """Builds versions of one file in a private folder. The source and output trees are only read."""

    def __init__(self, dev, source, folder, linker=None):
        self.out, self.source, self.folder = dev.out, source, Path(folder)
        self.parts, self.env = command(dev.out, source), dict(dev.environment(), TMPDIR=str(folder))
        self.home = next((p for p in ((dev.base/source).parent, (dev.out/source).parent) if p.is_dir()), None)
        if self.home is None:
            raise ConfigError(f"no folder for {source}")
        flags = [str(dev.expand(f)) for f in dev.build.get("make", [])]
        self.linker = linker or next((f.split("=", 1)[1] for f in flags if f.startswith("LDGOLD=")), None)
        record = dev.out/".vmlinux.cmd"
        words = record.read_text().split() if record.is_file() else []
        self.options = [w for w in words if re.match(r"--(no-)?fix-cortex|-plugin-opt=", w)]

    def build(self, label, text, headers=()):
        """{function: tokens}, or the first errors as text."""
        with tempfile.TemporaryDirectory(dir=self.folder) as place:
            place = Path(place)
            for name, blob in headers:
                (place/name).write_bytes(blob)
            file, obj = place/Path(self.source).name, place/"try.o"
            # Keep __FILE__ and line numbers as in the kernel.
            file.write_bytes(b'#line 1 "%s"\n' % self.parts[-1].encode()+text)
            line = [*self.parts[:-1], f"-iquote{place}", f"-iquote{self.home}", str(file)]
            line[line.index("-o")+1] = str(obj)
            done = subprocess.run(line, cwd=self.out, env=self.env, capture_output=True, text=True, errors="replace")
            if done.returncode or not obj.is_file():
                return "; ".join(re.findall(r"error: (.*)", done.stderr)[:2]) or done.stderr.strip()[-200:]
            if obj.read_bytes()[:4] in BITCODE:
                if not self.linker:
                    raise ConfigError("the object is LTO bitcode, name the gold linker with --linker")
                bitcode, obj = obj, place/"linked.o"
                done = subprocess.run([self.linker, "-EL", "-plugin", "LLVMgold.so", *self.options, "-maarch64_elf64_le_vec",
                                       "-r", "-o", str(obj), str(bitcode)], cwd=place, env=self.env, capture_output=True,
                                      text=True, errors="replace")
                if done.returncode:
                    return "link: "+done.stderr.strip()[-200:]
            return isolated(obj)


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


def run(dev, source, versions, linker=None, workers=4, functions=()):
    """Return (functions that differ, helpers inlined from other files, start score, [(label, rows, total or error)])."""
    from .arm64_aligned import Reader
    a, b = arm64_image.pair(dev)
    ra, rb = Reader(a), Reader(b)
    with tempfile.TemporaryDirectory(prefix="kr-versions-", dir="/dev/shm" if os.path.isdir("/dev/shm") else None) as folder:
        bench = Bench(dev, source, folder, linker)
        text = next(p for p in (dev.base/source, dev.out/source) if p.is_file()).read_bytes()
        current = bench.build("current", text)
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
            label, content, headers = version
            result = bench.build(label, content)
            if isinstance(result, str) and headers:
                # Another version may need the headers beside it.
                again = bench.build(label, content, headers())
                result, label = (again, label+" [own headers]") if not isinstance(again, str) else (result, label)
            return (label, {}, result) if isinstance(result, str) else (label, *score(current, result, want))
        with ThreadPoolExecutor(workers) as pool:
            results = list(pool.map(attempt, versions))
    return {n: w for n, w in want.items() if w}, helpers, sum(map(weight, want.values())), results


def beside(repo, rev, path):
    """Headers in the folder of a file at one revision."""
    folder = str(Path(path).parent.as_posix())
    names = [n for n in git(repo, "ls-tree", "--name-only", rev, folder+"/").splitlines() if n.endswith(".h")]
    return [(Path(n).name, git(repo, "show", f"{rev}:{n}", text=False)) for n in names]


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("device")
    p.add_argument("source", help="C file, relative to the kernel tree")
    p.add_argument("functions", nargs="*", help="only judge these functions")
    p.add_argument("--repo", action="append", default=[], metavar="REPO[@REV]",
                   help="Git source to take versions from, such as repo@branch. @--all uses every branch. Repeatable")
    p.add_argument("--path", help="path of the file in those sources, when it differs")
    p.add_argument("--file", action="append", default=[], type=Path, help="a complete replacement file. Repeatable")
    p.add_argument("--limit", type=int, default=40, help="versions per source, newest first")
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--linker", help="gold with the LLVM plugin. Default: LDGOLD of device.toml")
    p.add_argument("--rows", type=int, default=8, help="versions to print")
    args = p.parse_args(argv)
    dev, path, seen, versions = Device(args.device), args.path or args.source, set(), []
    for place in args.repo:
        repo, _, rev = place.partition("@")
        for label, blob, commit in history(repo, [rev] if rev else [], path, args.limit):
            if blob not in seen:
                seen.add(blob)
                try:
                    content = git(repo, "cat-file", "blob", blob, text=False)
                except ConfigError:
                    print(f"Not in this clone: {label}")
                    continue
                versions.append((label, content,
                                 lambda repo=repo, commit=commit: beside(repo, commit, path)))
    versions += [(str(f), f.read_bytes(), None) for f in args.file]
    want, helpers, start, results = run(dev, args.source, versions, args.linker, args.workers,
                                        {short(f) for f in args.functions})
    if not want:
        print("No function of this file differs in instructions, calls or texts. Registers and order are not compared.")
        return
    print(f"{len(want)} functions differ from stock, {start} changes in all. {len(versions)} versions tried.")
    ranked = sorted((r for r in results if not isinstance(r[2], str)), key=lambda r: r[2])
    table = [dict(version=label, function=short(name), result=state, wanted=size, left=left, total=total)
             for label, rows, total in ranked for name, (state, size, left) in sorted(rows.items())]
    table += [dict(version=label, result="failed: "+error) for label, _, error in results if isinstance(error, str)]
    output = dev.reports/f"arm64-versions-{Path(args.source).stem}.tsv"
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
        extra = f" Also inlined here from other files: {', '.join(helpers[name][:6])}." if helpers[name] else ""
        print(f"Not explained: {short(name)}, {weight(want[name])} changes.{extra}")
    print(f"Details: {output}. These are leads, `tool image_diff` is the check.")


if __name__ == "__main__":
    main()

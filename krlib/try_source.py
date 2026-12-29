"""Compile versions of one C file and compare one ARM function with stock. No link, so a try takes seconds.

Words the linker fills in are compared by operation and register only. This finds the right source. It proves
nothing: rebuild and compare the whole image before counting a function.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import difflib
import os
from pathlib import Path
import re
import shlex
import struct
import subprocess
import tempfile

from . import builtins, stock
from .config import ConfigError, Device


POINTER = "pointer"                                        # jump tables and literal pools


def command(out, source):
    """The recorded compile command of one kernel object."""
    obj = Path(source).with_suffix(".o")
    record = out/obj.parent/f".{obj.name}.cmd"
    if not record.is_file():
        raise ConfigError(f"no recorded command for {obj}")
    line = record.read_text().split("\n", 1)[0].split(":=", 1)[1].split(" ; ")[0].strip().rstrip(";")
    parts = ["-Wp,-MD,/dev/null" if p.startswith("-Wp,-MD,") else p for p in shlex.split(line)]
    if parts.count("-o") != 1 or not parts[-1].endswith(source):
        raise ConfigError(f"unexpected command for {obj}")
    return parts


def body(path, name):
    """Words of one function in an object file."""
    from elftools.elf.elffile import ELFFile
    with Path(path).open("rb") as stream:
        elf = ELFFile(stream)
        found = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                 if s.name == name and s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"]
        if len(found) != 1:
            raise ConfigError(f"{name} is defined {len(found)} times. It may be inlined")
        start, size = found[0]["st_value"], found[0]["st_size"]
        data = elf.get_section(found[0]["st_shndx"]).data()[start:start+size]
        pointers = {(r["r_offset"]-start)//4 for s in elf.iter_sections()
                    if s["sh_type"] == "SHT_REL" and s["sh_info"] == found[0]["st_shndx"]
                    for r in s.iter_relocations() if r["r_info_type"] == 2}
    words = struct.unpack(f"<{len(data)//4}I", data[:len(data)//4*4])
    return [POINTER if n in pointers else w for n, w in enumerate(words)]


def shape(word):
    """Hide values that a linker can fill in: branch targets, MOVW/MOVT halves and pointers."""
    if word == POINTER:
        return word
    if word >> 28 != 15 and word >> 25 & 7 == 5:
        return word & 0xFF000000
    if word >> 28 != 15 and word >> 20 & 0xFF in (0x30, 0x34):
        return word & 0xFFF0F000
    return word


def distance(words, wanted):
    """Number of words that differ after hiding linked values."""
    steps = difflib.SequenceMatcher(None, [shape(w) for w in words], [shape(w) for w in wanted], False).get_opcodes()
    return sum(max(b-a, d-c) for kind, a, b, c, d in steps if kind != "equal")


def wanted(blob, name):
    origin, table = builtins.symbol_table(blob)
    places = sorted({o for o, _, _ in table})
    at = {o for o, _, n in table if n == name}
    if len(at) != 1:
        raise ConfigError(f"stock has {len(at)} symbols named {name}")
    start = at.pop()
    end = places[places.index(start)+1]
    words = struct.unpack(f"<{(end-start)//4}I", blob[start:end])
    return [POINTER if origin <= w < origin+len(blob) else w for w in words]


def run(blob, tree, out, source, name, versions, environment, workers=4):
    """Try the current file and every version. Copies sit beside the source while compiling, for its includes."""
    goal, parts, original = wanted(blob, name), command(out, source), tree/source

    def attempt(item):
        label, text = item
        with tempfile.NamedTemporaryFile("wb", dir=original.parent, prefix="kr-try-", suffix=".c") as file, \
                tempfile.TemporaryDirectory(dir=environment.get("TMPDIR")) as folder:
            file.write(text)
            file.flush()
            line = [*parts[:-1], file.name]
            line[line.index("-o")+1] = str(Path(folder)/"try.o")
            done = subprocess.run(line, cwd=out, env=environment, capture_output=True, text=True)
            if done.returncode:
                return label, None, "\n".join(re.findall(r".*error:.*", done.stderr)[:5]) or done.stderr[-400:]
            try:
                words = body(Path(folder)/"try.o", name)
            except ConfigError as exc:
                return label, None, str(exc)
        return label, distance(words, goal), f"{len(words)} words, stock {len(goal)}"

    jobs = [("current", original.read_bytes()), *((str(v), Path(v).read_bytes()) for v in versions)]
    with ThreadPoolExecutor(workers) as pool:
        return list(pool.map(attempt, jobs))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("tree", type=Path, help="private source tree of a finished build")
    parser.add_argument("build", type=Path, help="its kernel output directory")
    parser.add_argument("source", help="C file, relative to the tree")
    parser.add_argument("function")
    parser.add_argument("versions", nargs="*", type=Path, help="complete replacement files, such as later releases")
    parser.add_argument("--compiler", type=Path, help="isolated compiler launcher for kr-trial-cc")
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()
    build = args.build.resolve()
    root = build.parent.parent
    env = dict(os.environ, LC_ALL="C", TZ="UTC", PATH=f"{root/'bin'}:/usr/bin:/bin")
    if (root/"tmp").is_dir():                               # the isolated compiler can write only here
        env["TMPDIR"] = str(root/"tmp")
    if args.compiler:
        env["KR_TRIAL_CC"] = str(args.compiler)
    tries = run(stock.kernel_bytes(Device(args.device).stock_kernel), args.tree.resolve(), build, args.source,
                args.function, args.versions, env, args.workers)
    for label, count, text in sorted(tries, key=lambda t: (t[1] is None, t[1] or 0)):
        print(f"{'failed' if count is None else count:>6}  {label}  {text}")

"""Compile versions of one C file and compare its ARM functions with stock. No link, so a try takes seconds.

Words the linker fills in are compared by operation and register only. This finds the right source. It proves
nothing: rebuild and compare the whole image before counting a function. `tool source_versions` does the same for ARM
and ARM64 kernels and can go through every open file.
"""
import argparse
from bisect import bisect_right
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import difflib
import os
from pathlib import Path
import struct
import tempfile

from . import builtins, stock
from .config import ConfigError, Device
from .file_versions import Bench, collect, command, grafts  # noqa: F401  (other code uses command from here)


POINTER = "pointer"                                        # jump tables and literal pools
FILL = (0, 0xE320F000, 0xE1A00000)                         # zero and the two forms of NOP


class Address(int):
    """A stock word in the range of kernel addresses. Code such as `bxgt lr` (c12fff1e) looks the same."""


def bodies(path):
    """{function: words} of an object file or module.

    A name that is defined twice is left out, and so is a weak function, which the kernel may take from another file.
    """
    from elftools.elf.elffile import ELFFile
    with Path(path).open("rb") as stream:
        elf = ELFFile(stream)
        if elf["e_machine"] != "EM_ARM":
            raise ConfigError(f"{path} is not 32-bit ARM")
        found, pointers, data = defaultdict(list), defaultdict(set), {}
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and isinstance(s["st_shndx"], int):
                found[s.name].append(s)
        for section in elf.iter_sections():
            if section["sh_type"] == "SHT_REL":
                pointers[section["sh_info"]].update(r["r_offset"] for r in section.iter_relocations() if r["r_info_type"] == 2)
        result = {}
        for name, (first, *more) in found.items():
            index, start, size = first["st_shndx"], first["st_value"], first["st_size"]//4*4
            if more or not size or start % 4 or first["st_info"]["bind"] == "STB_WEAK":
                continue
            if index not in data:
                data[index] = elf.get_section(index).data()
            words = struct.unpack_from(f"<{size//4}I", data[index], start)
            result[name] = [POINTER if start+4*n in pointers[index] else w for n, w in enumerate(words)]
    return result


def shape(word):
    """Hide values that a linker can fill in: branch targets, MOVW/MOVT halves and pointers."""
    if word == POINTER:
        return word
    if word >> 28 != 15 and word >> 25 & 7 == 5:
        return word & 0xFF000000
    if word >> 28 != 15 and word >> 20 & 0xFF in (0x30, 0x34):
        return word & 0xFFF0F000
    return word


def jump(word, n):
    """Position that a branch without link goes to, or -1."""
    if word == POINTER or word >> 28 == 15 or word >> 24 & 15 != 10:
        return -1
    return n+2+(word & 0xFFFFFF)-((word & 0x800000) << 1)


def distance(words, wanted):
    """Number of words that differ after hiding linked values."""
    # The symbol table does not tell the fill behind a function from its code.
    end = len(wanted)
    while end > len(words) and wanted[end-1] in FILL:
        end -= 1
    numbers = {w for w in words if w != POINTER}
    old = [shape(w) for w in words]
    new = [shape(POINTER if isinstance(w, Address) and w not in numbers else w) for w in wanted[:end]]
    # Code without a symbol can follow too. It belongs to the function only if the function branches there.
    if len(new) > len(old) and new[:len(old)] == old and not any(
            len(old) <= t < end for t in (jump(w, n) for n, w in enumerate(wanted[:len(old)]))):
        return 0
    if old == new:
        return 0
    steps = difflib.SequenceMatcher(None, old, new, False).get_opcodes()
    return sum(max(b-a, d-c) for kind, a, b, c, d in steps if kind != "equal")


class Kernel:
    """Functions of the stock kernel."""

    def __init__(self, blob):
        self.blob = blob
        self.origin, table = builtins.symbol_table(blob)
        self.places, self.at = sorted({o for o, _, _ in table}), defaultdict(set)
        for off, kind, name in table:
            if kind in "tTwW":
                self.at[name].add(off)

    def get(self, name):
        if len(self.at.get(name, ())) != 1:
            return None
        start = min(self.at[name])
        i = bisect_right(self.places, start)
        end = self.places[i] if i < len(self.places) else len(self.blob)
        words = struct.unpack_from(f"<{(end-start)//4}I", self.blob, start)
        return [Address(w) if self.origin <= w < self.origin+len(self.blob) else w for w in words]


def run(goals, tree, out, source, names, versions, environment, workers=4):
    """Judge the current file and every version: [(label, {function: distance} or error)].

    `goals` has get(name) with the words of a stock function. Without `names` every function of the file counts.
    """
    with tempfile.TemporaryDirectory(prefix="kr-try-", dir=environment.get("TMPDIR")) as folder:
        bench = Bench([tree], out, source, environment, folder)

        def read(obj):
            built, result = bodies(obj), {}
            for name in names or built:
                goal = goals.get(name)
                if goal is not None and name in built:
                    result[name] = distance(built[name], goal)
            return result
        text = bench.original.read_bytes()
        with ThreadPoolExecutor(workers) as pool:
            results = list(pool.map(lambda v: bench.attempt(v, read), [("current", text, None), *versions]))
            built = [r for _, r in results if not isinstance(r, str)]
            left = sorted({n for r in built for n in r}-{n for r in built for n, d in r.items() if not d})
            results += pool.map(lambda v: bench.attempt(v, read), grafts(text, versions, left))
    # A version can define a function that now lives in another file. That is no fault of the current file.
    current, symbols = results[0][1], Path(out, "System.map")
    if not isinstance(current, str) and symbols.is_file():
        moved = {line.split()[-1] for line in symbols.read_text().splitlines()}-current.keys()
        results = [(label, r if isinstance(r, str) else {n: d for n, d in r.items() if n not in moved}) for label, r in results]
    return results


def rank(results, size):
    """([(words that differ, label, {function: distance})], all functions). A function that a version lacks counts whole."""
    built = [(label, r) for label, r in results if not isinstance(r, str)]
    names = {n for _, r in built for n in r}
    return sorted(((sum(r.get(n, size(n)) for n in names), label, r) for label, r in built), key=lambda t: t[0]), names


def environment(build, base, compiler=None):
    """Settings for the recorded compile command of a finished build."""
    root = Path(build).parent.parent
    env = dict(base, LC_ALL="C", TZ="UTC", PATH=f"{root/'bin'}:/usr/bin:/bin")
    if (root/"tmp").is_dir():                               # the isolated compiler can write only here
        env["TMPDIR"] = str(root/"tmp")
    if compiler:
        env["KR_TRIAL_CC"] = str(compiler)
    return env


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("device")
    p.add_argument("tree", type=Path, help="private source tree of a finished build")
    p.add_argument("build", type=Path, help="its kernel output directory")
    p.add_argument("source", help="C file, relative to the tree")
    p.add_argument("function", help="one function, or `all`")
    p.add_argument("versions", nargs="*", type=Path, help="complete replacement files, such as later releases")
    p.add_argument("--repo", action="append", default=[], metavar="REPO[@REV]",
                   help="Git source to take versions from. @--all uses every branch. Repeatable")
    p.add_argument("--path", help="path of the file in those sources, when it differs")
    p.add_argument("--limit", type=int, default=40, help="versions per source, newest first")
    p.add_argument("--module", type=Path, help="stock module that has the functions, instead of the kernel")
    p.add_argument("--compiler", type=Path, help="isolated compiler launcher for kr-trial-cc")
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--rows", type=int, default=10, help="versions to print")
    args = p.parse_args(argv)
    build = args.build.resolve()
    env = environment(build, os.environ, args.compiler)
    goals = bodies(args.module) if args.module else Kernel(stock.kernel_bytes(Device(args.device).stock_kernel))
    names = () if args.function == "all" else (args.function,)
    if names and goals.get(names[0]) is None:
        raise ConfigError(f"stock does not have exactly one {names[0]}")
    versions, lost = collect(args.repo, args.path or args.source, args.limit)
    versions += [(str(v), v.read_bytes(), None) for v in args.versions]
    if lost:
        print(f"{lost} versions are not in these clones.")
    results = run(goals, args.tree.resolve(), build, args.source, names, versions, env, args.workers)
    ranked, judged = rank(results, lambda n: len(goals.get(n)))
    for total, label, rows in ranked[:args.rows]:
        left = sorted((n for n in judged if rows.get(n, 1)), key=lambda n: (-rows.get(n, 1 << 30), n))
        print(f"{total:6}  {label}  {len(judged)-len(left)} of {len(judged)} functions equal"
              + (": open "+", ".join(f"{n} {rows.get(n, 'missing')}" for n in left[:6]) if left else ""))
    for label, error in results:
        if isinstance(error, str):
            print(f"failed  {label}  {error[:160]}")
    if not judged:
        print("No function of this file is in stock under one name. It may be inlined.")


if __name__ == "__main__":
    main()

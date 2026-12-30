"""Mechanical fixes for the failures that dominate donor builds.

Each guess is only a build option. The comparison with stock still decides
whether the result counts, so a wrong guess costs build time and nothing else.
"""
from collections import defaultdict
from fnmatch import fnmatchcase
from functools import lru_cache
import os
from pathlib import Path
import re
import shutil
import subprocess

ERRORS = (
    ("name", re.compile(r"use of undeclared (?:identifier|label) '(\w+)'|'(\w+)' undeclared|"
                        r"undeclared function '(\w+)'|implicit declaration of function '(\w+)'")),
    ("struct", re.compile(r"no member named '\w+' in 'struct (\w+)'|'struct (\w+)' has no member|"
                          r"incomplete (?:definition of |element )?type 'struct (\w+)'")),
    ("header", re.compile(r"error: '?([\w./-]+\.h)'?(?: file not found|: No such file)")),
    ("stub", re.compile(r"(?:redefinition of|conflicting types for) '(\w+)'")),
)
IN_HEADER = re.compile(r"^(/\S+\.h):(\d+):\d+: error:", re.M)


def guards(text, end):
    """Flags that switch on the #if directly enclosing this offset."""
    stack = []
    for line in text[:end].replace("\\\n", " ").splitlines():
        if re.match(r"\s*#\s*if", line):
            stack.append(line)
        elif re.match(r"\s*#\s*endif", line) and stack:
            stack.pop()
    if not stack:
        return []
    # IS_ENABLED() accepts a module option. A plain #ifdef needs the option itself.
    whole = not re.search(r"IS_\w+\(|_MODULE\b", stack[-1])
    return [f"-D{n.removesuffix('_MODULE')}{'' if whole else '_MODULE'}=1" for n in re.findall(r"\bCONFIG_\w+", stack[-1])]


class Repairer:
    def __init__(self, dev, donor):
        self.dev, self.donor, self.root = dev, donor, donor.path
        self._rg = shutil.which("rg")
        self._grep = shutil.which("grep")

    @lru_cache(None)
    def _file_index(self, where):
        """Map basename -> tuple of POSIX relative paths below `where`, skipping .git."""
        by_name = defaultdict(list)
        base = str(where)
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d != ".git"]
            rel_dir = os.path.relpath(dirpath, base).replace(os.sep, "/")
            prefix = "" if rel_dir == "." else rel_dir + "/"
            for fn in filenames:
                by_name[fn].append(prefix + fn)
        return {k: tuple(sorted(v)) for k, v in by_name.items()}

    def find_files(self, filename, where):
        """O(1) cached lookup of all relative paths with the given basename."""
        return self._file_index(where).get(filename, ())

    @lru_cache(None)
    def grep(self, pattern, glob, where):
        if self._rg:
            run = subprocess.run([self._rg, "-l", "--no-messages", "--glob", glob, "-e", pattern, "."],
                                 cwd=where, capture_output=True, text=True, errors="replace")
            return tuple(sorted(p.removeprefix("./").replace("\\", "/") for p in run.stdout.splitlines() if p))
        if self._grep:
            run = subprocess.run([self._grep, "-rlE", "--include="+glob, pattern, "."], cwd=where,
                                 capture_output=True, text=True, errors="replace")
            return tuple(sorted(p[2:] for p in run.stdout.splitlines()))
        rx = re.compile(pattern, re.M)
        hits = []
        for fn, paths in self._file_index(where).items():
            if not fnmatchcase(fn, glob):
                continue
            for rel in paths:
                if rx.search((Path(where)/rel).read_text(encoding="utf-8", errors="replace")):
                    hits.append(rel)
        return tuple(sorted(hits))

    def nearest(self, paths, directory):
        """Closest by shared path. Refuse a tie."""
        def score(p):
            return len(os.path.commonpath(["/"+os.path.dirname(p), "/"+directory]).split("/"))
        ranked = sorted(paths, key=score, reverse=True)
        if len(ranked) > 1 and score(ranked[0]) == score(ranked[1]):
            return None
        return ranked[0] if ranked else None

    def provide(self, paths, directory):
        """Replace a same-path base header, else force the include."""
        for p in paths:
            inside = p.partition("include/")
            if p.startswith("include/") and (self.dev.base/p).is_file():
                return f"shadow:{inside[2]}"
        public = [p for p in paths if p.startswith("include/")]
        pick = public[0] if len(public) == 1 else self.nearest(paths, directory)
        return f"-include {{donor}}/{pick}" if pick else None

    @lru_cache(None)
    def kconfig(self, name):
        short = name.removeprefix("CONFIG_")
        for where in (self.root, self.dev.base):
            for p in self.grep(rf"^\s*(menu)?config {short}$", "Kconfig*", where):
                body = re.split(rf"^\s*(?:menu)?config {short}$", (where/p).read_text(errors="replace"), flags=re.M)[1]
                body = re.split(r"^\s*(?:menu)?config \w+$", body, flags=re.M)[0]
                if m := re.search(r"^\s*(?:default|def_bool|def_tristate)\s+(\S+)", body, re.M):
                    value = m[1].strip('"')
                    return {"y": "1", "m": "1", "n": None}.get(value, value if re.fullmatch(r"-?\w+", value) else None)
        return None

    def from_log(self, recipe, log):
        """New flags for a failed build."""
        new = []
        # A broken line in a header is nearly always the unused "option off" branch.
        for path, line in dict.fromkeys(IN_HEADER.findall(log)):
            header_path = Path(path)
            if not header_path.is_file():
                continue
            text = header_path.read_text(encoding="utf-8", errors="replace")
            at = sum(map(len, text.splitlines(True)[:int(line)-1]))
            new += guards(text, at)
        for kind, pattern in ERRORS:
            for m in dict.fromkeys(next(g for g in m.groups() if g) for m in pattern.finditer(log)):
                if kind == "stub":
                    new += self.stubs(m)
                    continue
                if kind == "header":
                    where = re.search(rf"^\S*/{re.escape(recipe.stem)}/(\S+):\d+:\d+: (?:fatal )?error: '{re.escape(m)}'", log, re.M)
                    near = os.path.dirname(f"{recipe.directory}/{where[1] if where else 'x'}")
                    hits = [h for h in self.find_files(Path(m).name, self.root) if ("/"+h).endswith("/"+m)]
                    pick = self.nearest(hits, near)
                    if pick:
                        new.append("-I{donor}/"+(pick[:-len(m)].rstrip("/") or "."))
                    elif (self.dev.base/recipe.directory/m).is_file():
                        new.append(f"-I{{srctree}}/{recipe.directory}")
                    elif not hits:
                        own = [h for h in self.find_files(Path(m).name, self.dev.base) if ("/"+h).endswith("/"+m)]
                        if len(own) == 1:
                            new.append("-I{srctree}/"+own[0][:-len(m)].rstrip("/"))
                    continue
                if m.startswith("CONFIG_"):
                    value = self.kconfig(m)
                    if value:
                        new.append(f"-D{m}={value}")
                    continue
                if kind == "name":
                    hits = self.grep(rf"^\s*#\s*define\s+{m}\b|^\s*{m}\s*(,|=|$)|^[a-z].*\b{m}\s*\(", "*.h", self.root)
                else:
                    hits = self.grep(rf"^struct {m} \{{", "*.h", self.root)
                    if len(hits) == 1:
                        text = (self.root/hits[0]).read_text(errors="replace")
                        new += guards(text, re.search(rf"^struct {m} \{{", text, re.M).start())
                if hits and (flag := self.provide(hits, recipe.directory)):
                    new.append(flag)
        return [f for f in dict.fromkeys(new) if f not in recipe.flags][:6]

    @lru_cache(None)
    def stubs(self, sym):
        """Options whose absence turns this function into an inline stub."""
        out = []
        for where in (self.root, self.dev.base/"include"):
            for p in self.grep(rf"\b{sym}\s*\(", "*.h", where):
                text = (where/p).read_text(errors="replace")
                for m in re.finditer(rf"^static (?:__always_)?inline\b[^;{{]*\b{sym}\s*\(", text, re.M):
                    out += guards(text, m.start())
        return tuple(dict.fromkeys(out))

    def from_stubs(self, recipe, lost):
        """Stock imports a function that our headers replaced with an inline stub."""
        votes = defaultdict(set)
        for sym in lost[:12]:
            for flag in self.stubs(sym):
                votes[flag].add(sym)
        flags = [flag for flag, _ in sorted(votes.items(), key=lambda x: (-len(x[1]), x[0]))]
        return [f for f in flags if f not in recipe.flags][:2]

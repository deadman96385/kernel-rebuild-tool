"""Find how donors build a module, without trusting or editing their scripts.

Two sources of truth, tried in order for every donor:
  bazel   BUILD.bazel rules, read as syntax only. Nothing is executed.
  kbuild  the donor's own Makefile, evaluated by make in a probe that only
          prints variables. Like any kernel build this can run $(shell ...).
A file whose basename is unique in the tree is the last resort.
"""
import ast
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import lru_cache
import os
from pathlib import Path
import re
import subprocess
import tempfile

from .config import norm

INCLUDE = re.compile(r'^\s*#\s*include\s*[<"]([^">]+)[">]', re.M)


def safe(name):
    return isinstance(name, str) and bool(re.fullmatch(r"[\w./+-]+", name)) and not (
        name.startswith("/") or ".." in Path(name).parts)


@dataclass
class Recipe:
    stem: str
    donor: str
    directory: str
    sources: list
    method: str
    flags: list = field(default_factory=list)
    objects: list = field(default_factory=list)  # linker order for explicit and shipped inputs
    dependencies: list = field(default_factory=list)
    rule: str = ""


class Unknown(Exception):
    pass


class Starlark:
    """The literal subset that vendor BUILD files use for source lists."""
    def __init__(self, base, enabled, variables):
        self.base, self.enabled = base, enabled
        self.names = dict(variables)
        self.calls = []

    def run(self, tree):
        for stmt in tree.body:
            try:
                if isinstance(stmt, ast.Assign) and isinstance(stmt.targets[0], ast.Name):
                    self.names[stmt.targets[0].id] = self.value(stmt.value, self.names)
                elif isinstance(stmt, ast.Expr):
                    self.collect(stmt.value, self.names)
            except Unknown:
                pass
        return self.calls

    def collect(self, node, env):
        if isinstance(node, ast.ListComp):
            for env2 in self.loop(node.generators, env):
                self.collect(node.elt, env2)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            fields = {"rule": node.func.id}
            for kw in node.keywords:
                try:
                    fields[kw.arg] = self.value(kw.value, env)
                except Unknown:
                    fields.setdefault("unknown", []).append(kw.arg)
            self.calls.append(fields)

    def loop(self, gens, env):
        gen, rest = gens[0], gens[1:]
        if not isinstance(gen.target, ast.Name):
            raise Unknown
        for item in self.value(gen.iter, env):
            env2 = dict(env, **{gen.target.id: item})
            if all(self.value(t, env2) for t in gen.ifs):
                yield from self.loop(rest, env2) if rest else (env2,)

    def value(self, n, env):
        v = lambda x: self.value(x, env)
        if isinstance(n, ast.Constant):
            return n.value
        if isinstance(n, ast.Name):
            if n.id not in env:
                raise Unknown(n.id)
            return env[n.id]
        if isinstance(n, (ast.List, ast.Tuple)):
            out = []
            for item in n.elts:
                try:
                    out.append(v(item))
                except Unknown:                            # e.g. one select() label among literals
                    pass
            return out
        if isinstance(n, ast.Dict):
            return {v(k): v(x) for k, x in zip(n.keys, n.values)}
        if isinstance(n, ast.BinOp):
            a, b = v(n.left), v(n.right)
            try:
                return a + b if isinstance(n.op, ast.Add) else a % (tuple(b) if isinstance(b, list) else b)
            except TypeError:
                raise Unknown
        if isinstance(n, ast.IfExp):
            return v(n.body) if v(n.test) else v(n.orelse)
        if isinstance(n, ast.Compare) and len(n.ops) == 1:
            a, b, op = v(n.left), v(n.comparators[0]), n.ops[0]
            tests = {ast.In: lambda: a in b, ast.NotIn: lambda: a not in b,
                     ast.Eq: lambda: a == b, ast.NotEq: lambda: a != b}
            if type(op) in tests:
                return tests[type(op)]()
        if isinstance(n, ast.ListComp):
            return [self.value(n.elt, e) for e in self.loop(n.generators, env)]
        if isinstance(n, ast.Call):
            if isinstance(n.func, ast.Attribute) and n.func.attr == "format":
                try:
                    return v(n.func.value).format(*map(v, n.args), **{k.arg: v(k.value) for k in n.keywords})
                except (IndexError, KeyError, AttributeError):
                    raise Unknown
            name = getattr(n.func, "id", "")
            if name == "glob":
                pats = v(n.args[0]) if n.args else []
                drop = []
                for k in n.keywords:
                    if k.arg == "exclude":
                        drop = v(k.value)
                    elif k.arg == "include":
                        pats = v(k.value)
                return self.glob(pats, drop)
            if name == "select":
                return v(n.args[0]).get("//conditions:default", [])
        raise Unknown(type(n).__name__)

    def glob(self, patterns, exclude):
        # One Bazel glob sorts its union. That order reaches the linker.
        def hits(ps):
            return {p.relative_to(self.base).as_posix() for pat in ps
                    if safe(pat.replace("*", "x").replace("?", "x")) for p in self.base.glob(pat) if p.is_file()}
        return sorted(hits(patterns)-hits(exclude))


def enabled_configs(dev, donor):
    """Base settings stay authoritative. Donor defaults only fill unset names."""
    text = (dev.out/"include/generated/autoconf.h").read_text(encoding="utf-8", errors="replace")
    on = {k.removesuffix("_MODULE") for k in re.findall(r"^#define (CONFIG_\w+) ", text, re.M)}
    lines, made = [], {}
    for rel in donor.defconfig:
        for line in (donor.path/rel).read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.fullmatch(r'(CONFIG_\w+)=([ym]|-?\d+|0x[\da-fA-F]+|".*")', line.strip())
            if m and m[1] not in on:
                on.add(m[1])
                made[m[1]] = m[2]
                lines.append(f"#define {m[1]}" + {"m": "_MODULE 1", "y": " 1"}.get(m[2], " "+m[2]))
    return on, made, "\n".join(lines)+"\n"


def bazel(dev, donor, enabled, wanted):
    found, exported, pending = defaultdict(list), {}, []
    wanted_norm = {norm(s): s for s in wanted}
    root = donor.path
    parsed = {}

    def load(directory):
        if directory not in parsed:
            path = root/directory/"BUILD.bazel"
            try:
                tree = ast.parse(path.read_bytes())
            except (SyntaxError, FileNotFoundError):
                parsed[directory] = []
            else:
                parsed[directory] = Starlark(path.parent, enabled, dev.vars).run(tree)
        return parsed[directory]

    def label(text, here):
        """(directory, target) for a label inside this donor, else None."""
        if text.startswith(":"):
            return here, text[1:]
        if text.startswith("//"):
            pkg, _, name = text[2:].partition(":")
            for cut in (pkg, pkg.partition("/")[2]):        # with or without a repo mount
                if cut and (root/cut/"BUILD.bazel").is_file():
                    return cut, name or Path(pkg).name
        return None

    def expand(items, here, target, depth=0):
        for item in items:
            if not isinstance(item, str) or depth > 4:
                continue
            ref = label(item, here)
            if ref:
                for call in load(ref[0]):
                    if call.get("name") == ref[1] and call["rule"] == "filegroup" and isinstance(call.get("srcs"), list):
                        yield from expand(call["srcs"], ref[0], target, depth+1)
            elif item.endswith((".c", ".S")) and safe(item):
                rel = os.path.relpath(Path(here)/item, target)
                if not rel.startswith(".."):
                    yield Path(rel).as_posix()

    for path in sorted(root.rglob("BUILD.bazel")):
        here = path.parent.relative_to(root).as_posix()
        for call in load(here):
            name = call.get("name")
            incs = [f"-I{{donor}}/{(Path(here)/i).as_posix()}" for i in call.get("includes", []) or [] if safe(i)]
            if isinstance(name, str):
                exported[here, name] = incs
            out = call.get("out") or name
            if not isinstance(out, str) or not isinstance(call.get("srcs"), list) or call["rule"] in ("filegroup", "ddk_headers"):
                continue
            raw_stem = Path(out).name.removesuffix(".ko")
            stem = wanted_norm.get(norm(raw_stem))
            if stem is None:
                continue
            srcs = list(call["srcs"])
            cond = call.get("conditional_srcs")
            for key, choice in (cond.items() if isinstance(cond, dict) else ()):
                srcs += choice.get(key in enabled, [])
            srcs = list(dict.fromkeys(expand(srcs, here, here)))
            if not srcs or not all((path.parent/s).is_file() for s in srcs):
                continue
            flags = list(incs)
            for opt in (call.get("copts") or []) + ["-D"+d for d in call.get("local_defines") or [] if isinstance(d, str)]:
                for key, value in dev.vars.items():
                    opt = opt.replace(f"$({key})", value)
                opt = re.sub(r"\$\((?:DEVICE_MODULES_PATH|DEVICE_MODULES_REL_DIR|ROOT_DIR)\)", "{donor}", opt)
                opt = opt.replace("$(srctree)", "{srctree}").replace("$(src)", "{base}")
                if re.fullmatch(r"-D\w+(=[\w.+-]+)?|-I[\w./+{}-]+|-Wno-[\w=-]+", opt):
                    flags.append(opt)
            recipe = Recipe(stem, donor.name, here, srcs, "bazel", flags)
            found[stem].append(recipe)
            deps = [d for k in ("deps", "ko_deps", "header_deps", "hdrs") for d in call.get(k) or [] if isinstance(d, str)]
            recipe.dependencies = deps
            recipe.rule = f"//{here}:{name}"
            pending.append((recipe, [label(d, here) for d in deps]))
    for recipe, deps in pending:
        for ref in filter(None, deps):
            recipe.flags += [f for f in exported.get(ref, []) if f not in recipe.flags]
    return found


PROBE = r"""
srctree := {srctree}
objtree := {out}
src := {base}
obj := {base}
export srctree objtree
-include {out}/include/config/auto.conf
{configs}
{variables}
DEVICE_MODULES_PATH ?= {donor}
include {makefile}
{prints}
.DEFAULT_GOAL := kr-probe-done
kr-probe-done: ; @:
"""


def kbuild(dev, donor, made, wanted, skip):
    found = defaultdict(list)
    names = {norm(s): s for s in wanted if s not in skip}
    entry = re.compile(r"\b([\w-]+)\.o\b")
    env = dict(dev.environment(), MAKEFLAGS="")
    mounts = {p.role: str(p.path) for p in dev.donors if p.workspace and p.workspace == donor.workspace}
    variables = {k: mounts[v] for k, v in (("MTK_KERNEL_MODULES", "vendor_modules"),
                ("DEVICE_MODULES_DIR", "device_modules")) if v in mounts}
    variables.update(dev.vars)
    configs_text = "\n".join(f"{k} := {v}" for k, v in made.items() if "#" not in v)
    vars_text = "\n".join(f"{k} := {v}" for k, v in variables.items())

    candidates = []
    for path in sorted([*donor.path.rglob("Makefile"), *donor.path.rglob("Kbuild")]):
        text = path.read_text(encoding="utf-8", errors="replace").replace("\\\n", " ")
        stems = set()
        for line in text.splitlines():
            m = re.match(r"\s*(?:obj-(?:\$[({]\w+[)}]|[ym])|[\w-]+)\s*[:+]?=(.*)", line)
            if m and line.lstrip().startswith("obj-"):
                stems |= {names[norm(s)] for s in entry.findall(m[1]) if norm(s) in names}
        if stems:
            candidates.append((path, text, sorted(stems)))

    def probe_one(item):
        path, text, stems = item
        base = path.parent
        prints = ["$(info @@flags " + "$(subdir-ccflags-y) $(EXTRA_CFLAGS) $(ccflags-y))"]
        for s in stems:
            prints.append(f"$(info @@src {s} $({s}-objs) $({s}-y) $({s}-m))")
            prints.append(f"$(info @@own {s} $(CFLAGS_{s}.o))")
        # Capture explicit copy/compile prerequisites as resolved by make.
        for target, source in re.findall(
                r"^\$\(obj\)/([\w./+-]+\.o)\s*:\s*(\S+\.(?:o_shipped|c|S))\b", text, re.M):
            prints.append(f"$(info @@input {target} {source})")
        body = PROBE.format(srctree=dev.base, out=dev.out, base=base, donor=donor.path, makefile=path,
                            configs=configs_text, variables=vars_text, prints="\n".join(prints))
        with tempfile.TemporaryDirectory() as tmp:
            probe = Path(tmp)/"probe.mk"
            probe.write_text(body)
            try:
                run = subprocess.run(["make", "-s", "-f", probe], cwd=tmp, env=env, text=True,
                                     capture_output=True, timeout=30, errors="replace")
            except subprocess.TimeoutExpired:
                return []
        shared, sources, own, inputs = [], {}, {}, {}
        for line in run.stdout.splitlines():
            kind, _, rest = line.partition(" ")
            if kind == "@@flags":
                shared = rest.split()
            elif kind == "@@input":
                obj, _, src = rest.partition(" ")
                if src and Path(src).is_relative_to(base):
                    inputs[obj] = str(Path(src).relative_to(base))
            elif kind in ("@@src", "@@own"):
                stem, _, rest = rest.partition(" ")
                (sources if kind == "@@src" else own)[stem] = rest.split()
        recipes_out = []
        for stem in stems:
            objs = sources.get(stem) or [stem+".o"]
            srcs = []
            objects = list(dict.fromkeys(objs))
            for obj in objects:
                choices = [inputs[obj]] if obj in inputs else [obj[:-2]+ext for ext in (".c", ".S", ".o_shipped")]
                src = next((x for x in choices if safe(x) and (base/x).is_file()), None)
                if not safe(obj) or not obj.endswith(".o") or not src:
                    srcs = []
                    break
                srcs.append(src)
            if not srcs:
                continue
            flags = []
            words = shared + own.get(stem, [])
            for a, b in zip(words, words[1:]+[""]):
                if a == "-include" and b.startswith("/"):
                    flags.append(f"-include {b}")
                elif re.fullmatch(r"-D\w+(=[\w.+-]+)?|-Wno-[\w=-]+", a):
                    flags.append(a)
                elif a.startswith("-I") and len(a) > 2:
                    inc = Path(a[2:]) if a[2:].startswith("/") else donor.path/a[2:]
                    flags.append(f"-I{inc}" if inc.is_dir() else f"-I{dev.base}/{a[2:].lstrip('/')}")
            recipes_out.append((stem, Recipe(stem, donor.name, base.relative_to(donor.path).as_posix(),
                                             srcs, "kbuild", list(dict.fromkeys(flags)), objects,
                                             rule=str(path.relative_to(donor.path)))))
        return recipes_out

    if len(candidates) > 1:
        workers = min(8, os.cpu_count() or 4, len(candidates))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            batches = list(pool.map(probe_one, candidates))
    else:
        batches = [probe_one(c) for c in candidates]
    for batch in batches:
        for stem, recipe in batch:
            found[stem].append(recipe)
    return found


class Headers:
    """Resolve includes the donor's build system supplied implicitly."""
    def __init__(self, dev, donor):
        self.dev, self.root = dev, donor.path
        self.index = defaultdict(list)
        for h in donor.path.rglob("*.h"):
            self.index[h.name].append(h.relative_to(donor.path).as_posix())
        self.known = [dev.base/"include", dev.base/f"arch/{dev.arch}/include", dev.out/"include/generated",
                      dev.base/"include/uapi", dev.base/f"arch/{dev.arch}/include/uapi",
                      dev.out/f"arch/{dev.arch}/include/generated"]

    @lru_cache(None)
    def includes(self, path):
        return tuple(INCLUDE.findall(path.read_text(errors="replace")))

    def search(self, recipe):
        """Extra -I flags. Only a single possible match counts as an answer."""
        base = self.root/recipe.directory
        dirs = [Path(f[2:].replace("{donor}", str(self.root)).replace("{base}", str(base))
                     .replace("{srctree}", str(self.dev.base))) for f in recipe.flags if f.startswith("-I")]
        dirs += [Path(self.expand(p, base)) for p in self.dev.build.get("includes", [])] + [base]
        extra, seen = [], set()
        queue = [base/s for s in recipe.sources if not s.endswith(".o_shipped")]
        while queue and len(seen) < 600:
            path = queue.pop()
            if path in seen:
                continue
            seen.add(path)
            for inc in self.includes(path):
                hit = next((d/inc for d in [path.parent, *dirs] if (d/inc).is_file()), None)
                if hit:
                    if self.root in hit.parents:
                        queue.append(hit)
                    continue
                if not safe(inc) or any((d/inc).is_file() for d in self.known):
                    continue
                options = [h for h in self.index[Path(inc).name] if ("/"+h).endswith("/"+inc)]
                if len(options) == 1:
                    where = self.root/options[0][:-len(inc)]
                    dirs.append(where)
                    extra.append(f"-I{where}")
                    queue.append(self.root/options[0])
        return list(dict.fromkeys(extra))

    def expand(self, text, base):
        return (text.replace("{donor}", str(self.root)).replace("{base}", str(base))
                .replace("{srctree}", str(self.dev.base)))


def discover(dev, donor, wanted):
    enabled, made, header = enabled_configs(dev, donor)
    found = bazel(dev, donor, enabled, wanted)
    for stem, recipes in kbuild(dev, donor, made, wanted, set(found)).items():
        found[stem] += recipes
    leaves = defaultdict(list)
    for path in donor.path.rglob("*.c"):
        if path.stem in wanted and path.stem not in found:
            leaves[path.stem].append(path)
    for stem, paths in leaves.items():
        if len(paths) == 1:                                # cfg80211.c exists in many drivers
            rel = paths[0].relative_to(donor.path)
            found[stem].append(Recipe(stem, donor.name, rel.parent.as_posix(), [rel.name], "filename"))
    headers = Headers(dev, donor)
    out = []
    for stem, recipes in sorted(found.items()):
        unique = {}
        for r in recipes:
            unique.setdefault((r.directory, tuple(r.sources), tuple(r.objects)), r)
        for r in unique.values():
            r.flags += [f for f in headers.search(r) if f not in r.flags]
            out.append(r)
    return out, header

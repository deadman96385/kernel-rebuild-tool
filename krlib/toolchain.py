"""Name the stock compiler, compare it with the one in use and stop broad work on a mismatch.

The kernel banner can hide the vendor. A Snapdragon build prints "clang version 8.0.12",
while its objects say "Snapdragon LLVM ARM Compiler 8.0.12". Trust the .comment sections
of the stock modules and the built vmlinux first, then the banner.
"""
from collections import Counter
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from . import build, stock
from .config import ConfigError

VERSION = r"(\d+(?:\.\w+)+)"
# Order matters: vendor names first, the bare version last.
PATTERNS = (("snapdragon", rf"Snapdragon LLVM ARM Compiler {VERSION}"),
            ("android-clang", rf"Android \([^)]*\)[^\n]*?clang version {VERSION}"),
            ("clang", rf"clang version {VERSION}"),
            ("gcc", rf"(?:GCC: \([^)]*\)|gcc version|gcc[^\n]*?\)) {VERSION}"))


@dataclass(frozen=True)
class Compiler:
    family: str
    version: str
    build: str = ""             # Android prebuilt revision, for example r416183b
    exact: bool = True          # False when only a kernel banner names it
    text: str = ""

    def label(self):
        return " ".join(filter(None, (self.family, self.version, self.build)))+("" if self.exact else " (banner only)")


def parse(text, exact=True):
    """Return a compiler identity, or None for text that names no compiler."""
    for family, pattern in PATTERNS:
        if m := re.search(pattern, text):
            revision = re.search(r"\b(?:based on |clang-)(r\d+\w*)", text)
            # A banner without a vendor name does not prove an upstream compiler.
            return Compiler(family, m[1], revision[1] if revision else "",
                            exact or family not in ("clang", "gcc"), " ".join(text.split())[:200])
    return None


def same(a, b):
    """True or False when both sides are known, otherwise None."""
    if not a or not b:
        return None
    if a.version != b.version or a.build and b.build and a.build != b.build:
        return False
    gcc = [c.family == "gcc" for c in (a, b)]
    if gcc[0] != gcc[1]:
        return False
    return a.family == b.family or not (a.exact and b.exact)


def comments(path):
    """Compiler strings in an ELF. Mixed objects list the assembler's compiler as well."""
    try:
        with Path(path).open("rb") as f:
            section = ELFFile(f).get_section_by_name(".comment")
            data = section.data() if section else b""
    except (ELFError, OSError):
        return []
    return sorted({s.decode("utf-8", "replace") for s in data.split(b"\0") if s})


def of_elf(path):
    """Clang wins over GCC: Clang objects often link beside GNU-built assembly."""
    found = [c for c in map(parse, comments(path)) if c]
    return min(found, key=lambda c: (c.family == "gcc", c.family == "clang", c.text), default=None)


def stock_modules(dev):
    """Count identities over all stock modules. Cached by file size and time."""
    paths = sorted(dev.stock.rglob("*.ko")) if dev.stock.is_dir() else []
    stats = [(p, p.stat()) for p in paths]
    key = sha256(json.dumps([[str(p), s.st_size, s.st_mtime_ns] for p, s in stats]).encode()
                 + Path(__file__).read_bytes()).hexdigest()
    cache = dev.work/"cache/stock-compilers.json"
    if cache.is_file():
        old = json.loads(cache.read_text())
        if old["key"] == key:
            return Counter({Compiler(**c): n for c, n in old["found"]}), old["silent"]
    found, silent = Counter(), []
    for path in paths:
        if compiler := of_elf(path):
            found[compiler] += 1
        else:
            silent.append(path.relative_to(dev.stock).as_posix())
    build.put(cache, json.dumps(dict(key=key, silent=silent, found=[[asdict(c), n] for c, n in found.items()]))+"\n")
    return found, silent


def built(out):
    """The compiler that produced a kernel output folder."""
    out = Path(out)
    if (out/"vmlinux").is_file() and (compiler := of_elf(out/"vmlinux")):
        return compiler
    header, config = out/"include/generated/compile.h", out/".config"
    for path, pattern in ((header, r'LINUX_COMPILER "(.*)"'), (config, r'CONFIG_CC_VERSION_TEXT="(.*)"')):
        if path.is_file() and (m := re.search(pattern, path.read_text(errors="replace"))):
            if compiler := parse(m[1], exact=False):
                return compiler
    return None


def of_command(command, **options):
    """Some launchers only run inside a private build folder. Pass cwd and env for those."""
    try:
        p = subprocess.run([str(command), "--version"], capture_output=True, text=True, timeout=60, **options)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ConfigError(f"cannot run {command}: {exc}") from exc
    if p.returncode:
        raise ConfigError(f"{command} --version failed: {(p.stderr or p.stdout).strip()[:300]}")
    return parse(p.stdout)


def identify(dev):
    """What stock says about its kernel and module compilers."""
    banner = stock.kernel_facts(dev.stock_kernel)[0]["banner"] if dev.stock_kernel else ""
    kernel = parse(banner, exact=False)
    modules, silent = stock_modules(dev)
    main = max(modules, key=lambda c: (modules[c], c.text), default=None)
    # A module string that agrees with the banner tells us which vendor the banner left out.
    if kernel and not kernel.exact:
        kernel = next((c for c in sorted(modules, key=lambda c: -modules[c]) if same(kernel, c)), kernel)
    return dict(kernel=kernel, module=main or kernel, modules=modules, silent=silent)


def trials(dev):
    """Compilers measured against stock and still present unchanged."""
    for path in sorted((dev.reports/"compiler-trials").glob("*.json")):
        row = json.loads(path.read_text())
        exe = Path(row["compiler"])
        if row["identity"] and exe.is_file() and build.digest(exe) == row["sha256"]:
            yield path, Compiler(**row["identity"])
    for name, spec in dev.raw.get("compiler_benchmark", {}).items():
        path = dev.reports/"compiler-benchmarks"/name/"proof.json"
        if path.is_file() and (compiler := parse(spec.get("banner", ""))):
            yield path, compiler


def status(dev, scope="kernel", using=None):
    """Compare the stock compiler with the base build, or with `using` for one linked trial."""
    facts = identify(dev)
    want = facts["module" if scope == "module" else "kernel"] or facts["module"]
    have = using or built(dev.out)
    verdict = same(want, have)
    evidence = ""
    if not verdict and using is None and scope != "module":
        for path, compiler in trials(dev):
            if same(want, compiler):
                verdict, have, evidence = True, compiler, str(path)
                break
    accept = dev.raw.get("compiler", {})
    label = {k: c.label() if c else "unknown" for k, c in (("stock", want), ("using", have))}
    accepted = bool(accept.get("accept", "").strip()) and all(accept.get(k) == v for k, v in label.items())
    return dict(label, result={True: "match", False: "mismatch", None: "unknown"}[verdict],
                accepted=accept.get("accept", "") if accepted else "", evidence=evidence,
                modules={c.label(): n for c, n in facts["modules"].most_common()}, silent=len(facts["silent"]))


def require(dev, command, scope="kernel", using=None):
    """The gate. An exception holds only for the exact pair of compilers it was written for."""
    row = status(dev, scope, using)
    if row["result"] == "match":
        return row
    if row["result"] == "unknown":
        print(f"warning: cannot compare compilers (stock {row['stock']}, in use {row['using']}). Run doctor.")
        return row
    if row["accepted"]:
        print(f"warning: wrong compiler accepted: {row['accepted']} (stock {row['stock']}, in use {row['using']})")
        return row
    raise ConfigError(
        f"{command} stopped. Stock was built with {row['stock']}, this build uses {row['using']}.\n"
        "Differences would come from the compiler, so source work now is mostly wasted. In order:\n"
        "  1. Find that compiler. See references/compiler.md.\n"
        "  2. Measure it on a small sample: compiler-trial /path/to/clang\n"
        "  3. Rebuild the base with it and run doctor.\n"
        "Only if it cannot be obtained, record why in device.toml:\n"
        f"  [compiler]\n  accept = \"reason\"\n  stock = {json.dumps(row['stock'])}\n  using = {json.dumps(row['using'])}")


def command(raw, compiler, include):
    """Reuse a Kbuild command with another compiler. Return arguments and source."""
    line = raw.splitlines()[0].partition(" := ")[2]
    args = shlex.split(line)
    if len(args) < 6 or not args[-1].endswith(".c") or "-c" not in args or re.search(r"[;|&`]|\$\(", " ".join(args)):
        return None, None
    out, skip = [], False
    for i, arg in enumerate(args[1:-1], 1):
        if skip:
            skip = False
        elif arg in ("-o", "-mllvm"):                      # experimental switches belong to one compiler
            skip = True
        elif arg == "-c" or arg.startswith("-Wp,-MD,") or arg.startswith("-Werror"):
            continue
        elif arg == "-isystem" and re.search(r"/(clang|gcc)[^ ]*/include$", args[i+1]):
            out += ["-isystem", include]
            skip = True
        else:
            out.append(arg)
    return [str(compiler), *out], args[-1]


def score(image, obj):
    """Whole-body verdicts for one object. Unresolved private data still proves equal size."""
    from .elfmod import Module
    count = Counter()
    for (_, name), body in Module(obj, named_arm_calls=True).bodies().items():
        verdict = image.compare(name, body) if body else "missing"
        if verdict in ("absent", "ambiguous", "missing"):
            continue
        count["functions"] += 1
        count["exact"] += verdict == "agree"
        count["same_size"] += verdict != "size-diff"
    return count


def first_error(text):
    lines = [s.strip() for s in text.splitlines() if s.strip()]
    return next((s for s in lines if re.search(r"error:|not found|cannot", s, re.I)), lines[-1] if lines else "no output")[:400]


def trial(dev, compiler, *, units=12, out=None, prefix=None):
    """Recompile a small, repeatable sample of the kernel and compare it with stock."""
    from .corpus_profile import Image
    if dev.arch != "arm" or not dev.stock_kernel:
        raise ConfigError("compiler-trial compares linked ARM kernels. For arm64, rebuild the base and run doctor")
    compiler, out = Path(compiler).resolve(), Path(out or dev.out)
    image = Image(stock.kernel_bytes(dev.stock_kernel))
    # Hash order spreads the sample over the tree and gives every compiler the same files.
    commands = sorted(out.rglob(".*.o.cmd"), key=lambda p: sha256(str(p.relative_to(out)).encode()).digest())
    rows, failed = [], []
    (dev.work/"tmp").mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as tmp:
        place = dict(cwd=out, env=dict(dev.environment(), TMPDIR=str(Path(tmp).resolve()), LC_ALL="C"))
        identity = of_command(compiler, **place)
        include = subprocess.run([str(compiler), "-print-file-name=include"], capture_output=True, text=True,
                                 timeout=60, **place).stdout.strip()
        for cmd in commands:
            if len(rows) >= units or len(failed) >= units:
                break
            args, source = command(cmd.read_text(errors="replace"), compiler, include)
            obj = cmd.with_name(cmd.name[1:-4])
            if not args or not obj.is_file():
                continue
            before = score(image, obj)
            if before["functions"] < 8:
                continue
            if prefix:
                args = [f"--prefix={prefix}" if a.startswith("--prefix=") else a for a in args]
            trial_obj = Path(tmp)/"unit.o"
            trial_obj.unlink(missing_ok=True)
            p = subprocess.run([*args, "-w", "-c", "-o", str(trial_obj), source], capture_output=True, text=True,
                               timeout=180, **place)
            name = obj.relative_to(out).as_posix()
            if p.returncode or not trial_obj.is_file():
                failed.append(dict(object=name, error=first_error(p.stderr)))
                continue
            after = score(image, trial_obj)
            rows.append(dict(object=name, functions=after["functions"], exact=after["exact"],
                             same_size=after["same_size"], base_exact=before["exact"], base_same_size=before["same_size"]))
    if not rows:
        raise ConfigError("no sample compiled. First error: "+(failed[0]["error"] if failed else "no usable Kbuild commands"))
    total = {k: sum(r[k] for r in rows) for k in ("functions", "exact", "same_size", "base_exact", "base_same_size")}
    digest = build.digest(compiler)
    report = dict(compiler=str(compiler), sha256=digest, identity=asdict(identity) if identity else None,
                  stock=status(dev)["stock"], base=getattr(built(out), "text", ""), total=total, units=rows, failed=failed,
                  scope="Sample of isolated objects. Ranks compilers, never verifies a function.")
    path = dev.reports/"compiler-trials"/(digest[:16]+".json")
    build.put(path, json.dumps(report, indent=1)+"\n")
    return path, report


def ranking(dev):
    """Best measured compiler first."""
    rows = [json.loads(p.read_text()) for p in (dev.reports/"compiler-trials").glob("*.json")]
    return sorted(rows, key=lambda r: (-r["total"]["same_size"]/r["total"]["functions"],
                                      -r["total"]["exact"]/r["total"]["functions"], r["compiler"]))

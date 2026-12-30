"""Read-only facts about the captured firmware."""
from collections import Counter, defaultdict
import csv
from hashlib import sha256
from pathlib import Path
import re
import zlib

from .config import ConfigError, norm
from .elfmod import Module
from . import image


def write(path, rows, columns):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix+".tmp")
    with tmp.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, columns, extrasaction="ignore", delimiter="\t", lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    tmp.replace(path)


def read(path):
    with path.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def kernel_bytes(path):
    kernel, _ = image.split(path.read_bytes())
    return image.unpack(kernel)


def kernel_facts(path):
    data = kernel_bytes(path)
    m = image.BANNER.search(data)
    facts = {"banner": m[1].decode("utf-8", "replace") if m else ""}
    release = facts["banner"].split(" ")[0]
    facts["release"] = release
    # android16-5-gc3f2dd67c468-ab123 names the exact common-kernel commit.
    if g := re.search(r"-g([0-9a-f]{7,40})\b", release):
        facts["source_commit"] = g[1]
    if c := re.search(r"(clang version [\d.]+|gcc version [\d.]+|gcc[^)]*\) [\d.]+)", facts["banner"]):
        facts["compiler"] = c[1]
    if c := re.search(r"based on (r\d+\w*)", facts["banner"]):
        facts["android_clang"] = "clang-"+c[1]
    at = data.find(b"IKCFG_ST\x1f\x8b")
    config = b""
    if at >= 0:
        try:
            stream = zlib.decompressobj(31)
            config = stream.decompress(data[at+8:], 8 << 20)
        except zlib.error as exc:
            raise ConfigError(f"invalid embedded kernel config: {exc}") from exc
        if not stream.eof:
            raise ConfigError("truncated or oversized embedded kernel config")
        facts["ikconfig_options"] = len(re.findall(rb"^CONFIG_", config, re.M))
        facts["module_sig_force"] = b"CONFIG_MODULE_SIG_FORCE=y" in config.splitlines()
        if arch := re.search(rb"^CONFIG_(ARM64|ARM)=y$", config, re.M):
            facts["arch"] = arch[1].decode().lower()
    return facts, config


def config_bytes(dev):
    if dev.stock_config:
        data = dev.stock_config.read_bytes()
    elif dev.stock_kernel:
        _, data = kernel_facts(dev.stock_kernel)
    else:
        data = b""
    if not re.search(rb"^CONFIG_\w+=", data, re.M):
        raise ConfigError("no usable stock config, supply stock.config or a kernel with IKCONFIG")
    return data


def options(data):
    return set(re.findall(r"^(?:CONFIG_\w+=.*|# CONFIG_\w+ is not set)$", data.decode().replace("\r", ""), re.M))


def inventory(dev):
    loaded = set()
    if dev.stock_loaded:
        loaded = {norm(line.split()[0]) for line in dev.stock_loaded.read_text().splitlines()
                  if line.strip() and not line.startswith("Module ")}
    rows, parsed, by_hash = [], {}, {}
    paths = sorted(dev.stock.rglob("*.ko"))
    if not paths and not (dev.stock_kernel and dev.raw.get("release", {}).get("kernel_only")):
        raise ConfigError(f"no .ko files below {dev.stock}")
    for path in paths:
        rel = path.relative_to(dev.stock)
        digest = sha256(path.read_bytes()).hexdigest()
        mod = by_hash.get(digest)
        if mod is None:
            mod = by_hash[digest] = Module(path)
        name = (mod.field("name") or [norm(path.stem)])[0]
        part = rel.parts[0] if len(rel.parts) > 1 else "."
        target = (not dev.partitions or part in dev.partitions) and norm(name) not in dev.ignore
        rel_posix = rel.as_posix()
        parsed[rel_posix] = mod
        stem = mod.legacy_name if mod.legacy_name and norm(path.stem) != norm(name) else path.stem
        rows.append(dict(file=rel_posix, stem=stem, name=name, partition=part, target=int(target),
                         loaded=int(norm(name) in loaded), sha256=digest,
                         depends=",".join(mod.field("depends")), srcversion=",".join(mod.field("srcversion")),
                         vermagic=(mod.field("vermagic") or [""])[0],
                         aliases=" ".join(sorted(mod.field("alias")))))
    return rows, parsed, loaded


COLUMNS = "file stem name partition target loaded depends srcversion vermagic sha256 aliases".split()


def symvers(dev):
    """Base kernel exports, plus the column layout this kernel version uses."""
    path = dev.out/"Module.symvers"
    if not path.is_file():
        raise ConfigError(f"{path} is missing. Build the base kernel with modules first")
    table, layout = {}, "crc symbol module export"
    for line in path.read_text().splitlines():
        f = line.split("\t")
        table[f[1]] = int(f[0], 16)
        if len(f) == 5:                                   # 5.4 put the namespace third
            layout = ("crc symbol namespace module export" if f[4].startswith("EXPORT")
                      else "crc symbol module export namespace")
    return table, layout


def vendor_exports(rows, parsed, base):
    """symbol -> (owner, crc, export type, namespace), unique owners only."""
    found = defaultdict(set)
    for row in rows:
        if not row["target"]:
            continue
        mod = parsed[row["file"]]
        for sym, crc in mod.exports.items():
            if sym not in base:
                kind, ns = mod.export_info.get(sym, ("EXPORT_SYMBOL", ""))
                found[sym].add((row["stem"], crc, kind, ns))
    return ({s: next(iter(v)) for s, v in found.items() if len(v) == 1},
            sorted(s for s, v in found.items() if len(v) > 1))


def audit(rows, parsed, base, vendor):
    """Would the stock modules accept this base kernel? The gate before any sweep."""
    counts, issues = Counter(), []
    for row in rows:
        if not row["target"]:
            continue
        mod = parsed[row["file"]]
        for sym in sorted(mod.imports | mod.versions.keys()):
            want = mod.versions.get(sym)
            have = base.get(sym)
            if have is None and sym in vendor:
                have = vendor[sym][1]
            result = ("unresolved" if have is None else "unversioned" if want is None
                      else "match" if want == have else "mismatch")
            counts["loaded" if row["loaded"] else "other", result] += 1
            if result in ("unresolved", "mismatch"):
                issues.append(dict(file=row["file"], loaded=row["loaded"], symbol=sym, result=result,
                                   stock=f"{want:#010x}" if want is not None else "-",
                                   built=f"{have:#010x}" if have is not None else "-"))
    return counts, issues

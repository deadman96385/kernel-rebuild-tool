"""Read-only facts about the captured firmware."""
from collections import Counter, defaultdict
import csv
import gzip
from hashlib import sha256
from pathlib import Path
import re
import zlib

from .config import ConfigError, norm
from .elfmod import Module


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
    data = path.read_bytes()
    if data[:2] == b"\x1f\x8b":
        return gzip.decompress(data)
    if b"Linux version " not in data:                     # zImage with a gzip payload
        at = data.find(b"\x1f\x8b\x08")
        while at >= 0:
            try:
                out = zlib.decompressobj(31).decompress(data[at:])
                if b"Linux version " in out:
                    return out
            except zlib.error:
                pass
            at = data.find(b"\x1f\x8b\x08", at+1)
    return data


def kernel_facts(path):
    data = kernel_bytes(path)
    m = re.search(rb"Linux version (\d[^\0\n]{10,600})", data)
    facts = {"banner": m[1].decode("utf-8", "replace") if m else ""}
    release = facts["banner"].split(" ")[0]
    facts["release"] = release
    # android16-5-gc3f2dd67c468-ab123 names the exact common-kernel commit.
    if g := re.search(r"-g([0-9a-f]{7,40})\b", release):
        facts["source_commit"] = g[1]
    if c := re.search(r"(clang version [\d.]+|gcc[^)]*\) [\d.]+)", facts["banner"]):
        facts["compiler"] = c[1]
    if c := re.search(r"based on (r\d+\w*)", facts["banner"]):
        facts["android_clang"] = "clang-"+c[1]
    at = data.find(b"IKCFG_ST")
    config = b""
    if at >= 0:
        config = zlib.decompressobj(31).decompress(data[at+8:])
        facts["ikconfig_options"] = len(re.findall(rb"^CONFIG_", config, re.M))
    return facts, config


def inventory(dev):
    loaded = set()
    if dev.stock_loaded:
        loaded = {norm(line.split()[0]) for line in dev.stock_loaded.read_text().splitlines()
                  if line.strip() and not line.startswith("Module ")}
    rows, parsed, by_hash = [], {}, {}
    paths = sorted(dev.stock.rglob("*.ko"))
    if not paths:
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
        parsed[str(rel)] = mod
        rows.append(dict(file=rel.as_posix(), stem=path.stem, name=name, partition=part, target=int(target),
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

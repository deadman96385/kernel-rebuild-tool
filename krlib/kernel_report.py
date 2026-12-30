"""Everything that is still open in one linked ARM or ARM64 kernel, by shared cause and source file, in less than a minute.

Counts here are leads. Only `tool image_diff` decides whether the kernel equals stock.
"""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from contextlib import redirect_stdout
import difflib
import io
import json
import multiprocessing
from pathlib import Path
import re

from . import arm64_aligned, kernel_arm, kernel_calls, kernel_debug, kernel_drift, kernel_exports, kernel_image, kernel_patterns, kernel_bugs, source_versions, patch_series, stock
from .config import ConfigError, Device

WORKERS = 4                                                # leaves room for a running link
OPEN = ("different", "size", "absent", "unsure", "repeated")
FUNCTIONS = "status symbol source size delta words unsure reason kinds first stock trial stock_offset trial_offset only_stock only_built".split()
DATA = "status symbol source size delta words unsure first reason stock trial stock_offset trial_offset".split()


SETTING = re.compile(r"^(?:# )?(CONFIG_\w+)(?:=(.*)| is not set)$")


def settings(text):
    return {m[1]: m[2] or "n" for line in text.splitlines() if (m := SETTING.match(line))}


def config_gaps(wanted, built):
    """Settings stock knows and the tree lacks, the reverse, and different values."""
    a, b = settings(wanted), settings(built)
    return dict(absent=[k for k in a if k not in b], extra=[k for k in b if k not in a],
                changed=[f"{k}: stock {a[k]}, built {b[k]}" for k in a if k in b and a[k] != b[k]])


def symbol_gaps(left, right):
    """Names on one side only, and names that are global on one side only."""
    kinds = []
    for table in (left, right):
        found = defaultdict(set)
        for _, kind, name in table:
            found[name].add(kind)
        kinds.append(found)
    a, b = kinds
    linkage = []
    for name in sorted(a.keys() & b.keys()):
        if len(a[name]) == len(b[name]) == 1 and a[name] != b[name]:
            x, y = min(a[name]), min(b[name])
            if x.lower() == y.lower():
                linkage.append(f"{name}: stock {x}, built {y}")
    return dict(stock_only=sorted(a.keys()-b.keys()), built_only=sorted(b.keys()-a.keys()), linkage=linkage)


def gaps(dev):
    """(settings, symbols) that only one side has. Settings are None when stock or the build has no record of them."""
    tables = [i.table for i in kernel_image.pair(dev)]
    if dev.arch == "arm64":
        # LTO numbers its private names anew in every build.
        tables = [[(off, kind, kernel_image.plain(name)) for off, kind, name in table] for table in tables]
    try:
        config = config_gaps(stock.config_bytes(dev).decode(errors="replace"), (dev.out/".config").read_text(errors="replace"))
    except (ConfigError, OSError):
        config = None
    return config, symbol_gaps(*tables)


def sources(image):
    """Function to C file, read from the kernel's own debug and BUG tables. ~ marks the nearest known neighbour."""
    known = {}
    try:
        for (file, _, function, _), _ in kernel_debug.read_sites(image.data, image.origin, image.table) if image.arch == "arm64" else ():
            if file.endswith(b".c"):
                known.setdefault(function.decode(), file.decode())
    except ConfigError:
        pass                                               # built without dynamic debug
    text = sorted({(off, kernel_image.plain(name)) for off, kind, name in image.table if kind in "TtWw"})
    starts = [off for off, _ in text]
    exact = {i: known[base] for i, (_, name) in enumerate(text)
             if (base := name.removesuffix(".cfi")) in known}
    guess = {}
    try:
        for code, file, _, _ in kernel_bugs.of(image):
            i = bisect_right(starts, code)-1
            if i >= 0 and i not in exact and file.endswith(b".c"):
                guess[i] = file.decode()
    except ConfigError:
        pass
    # LTO inlines helpers such as list_debug.c everywhere. A file that keeps returning is not the owner.
    merged = sorted({**guess, **exact}.items())
    runs = Counter(file for k, (_, file) in enumerate(merged) if not k or merged[k-1][1] != file)
    exact.update({i: file for i, file in guess.items() if runs[file] <= 3})
    places, result = sorted(exact), {}
    for i, (_, name) in enumerate(text):
        k = bisect_right(places, i)
        before, after = places[k-1] if k else None, places[k] if k < len(places) else None
        if before is None:
            continue
        sure = before == i or after is not None and exact[before] == exact[after]
        result[name] = ("" if sure else "~")+exact[before].split("/../")[-1].removeprefix("./")
    return result


def quiet(function, dev):
    """Run one of the separate diagnostics and keep what it prints."""
    out = io.StringIO()
    with redirect_stdout(out):
        value = function(dev)
    return value, out.getvalue()


def instructions(a, b, readers, name):
    """Instructions of one side only, for a function that uses the same names on both."""
    try:
        x, y = (source_versions.linked(i, r, name) for i, r in zip((a, b), readers))
    except ConfigError:
        return {}, {}                                      # no capstone
    return [Counter({"code "+k: n for k, n in side.items()}) for side in (x-y, y-x)]


def arm(dev):
    """Both kernels aligned, and a note about the comparison. Kept, so that every part shares it."""
    return kernel_arm.prepared(*kernel_image.pair(dev), dev.base, dev.out)


def _functions(dev, part=0, parts=1):
    a, b = kernel_image.pair(dev)
    if dev.arch == "arm":
        pair = arm(dev)[0]
        readers, rows = pair.readers, kernel_arm.functions(pair, part, parts)
    else:
        readers = arm64_aligned.Reader(a), arm64_aligned.Reader(b)
        rows = arm64_aligned.functions(a, b, part, parts)
    result = []
    for row, places in rows:
        if row["status"] == "size" or row["status"] == "different" and any(p[1] == "code" for p in places):
            sides = kernel_patterns.explain(a, b, int(row["stock_offset"], 16), row["size"], int(row["trial_offset"], 16),
                                           row["size"]+row.get("delta", 0), *readers)
            if not any(sides) and row["symbol"] in a.unique and row["symbol"] in b.unique:
                sides = instructions(a, b, readers, row["symbol"])
            row.update(zip(("only_stock", "only_built"), map(kernel_patterns.named, sides)))
        result.append((row, places))
    return result


def _data(dev):
    a, b = kernel_image.pair(dev)
    tally = Counter()
    if dev.arch == "arm":
        return list(kernel_arm.objects(arm(dev)[0], tally)), list(arm64_aligned.moves(a, b)), tally
    return list(arm64_aligned.objects(a, b, tally)), list(arm64_aligned.moves(a, b)), tally


def _exports(dev):
    try:
        return quiet(kernel_exports.compare, dev)
    except (ConfigError, FileNotFoundError) as error:
        return None, f"not checked: {error}\n"


def _tables(dev):
    text, warnings = "", None
    for function in (kernel_drift.report, kernel_debug.report, kernel_bugs.report):
        try:
            value, printed = quiet(function, dev)
            text += printed
            warnings = value if function is kernel_bugs.report else warnings
        except ConfigError as error:
            text += f"{function.__module__.split('.')[-1]} not available: {error}\n"
    return text, warnings


def _calls(dev):
    return quiet(kernel_calls.report, dev)[1]


def gather(dev):
    """Run every part once. Both images are decoded before the workers start, so they share the memory."""
    a, b = kernel_image.pair(dev)
    for image in (a, b):
        image.places, image.unique
        if dev.arch == "arm64":
            image.pointers
    parts = 2*WORKERS
    if dev.arch == "arm":
        arm(dev)
    others = (_calls, _tables, _data, _exports)
    if "fork" not in multiprocessing.get_all_start_methods():
        return [_functions(dev, 0, 1), *(part(dev) for part in others)]
    with ProcessPoolExecutor(WORKERS, mp_context=multiprocessing.get_context("fork")) as pool:
        rest = [pool.submit(part, dev) for part in others]
        split = [pool.submit(_functions, dev, i, parts) for i in range(parts)]
        return [[row for f in split for row in f.result()], *(f.result() for f in rest)]


def change(old, new):
    """Functions that are no longer open, and functions that were not open before."""
    return sorted(old.keys()-new.keys()), sorted(new.keys()-old.keys())


def objects(dev, owner, names):
    """Replace guesses of the source file by the object that defines the function, when the build has only one."""
    try:
        found = source_versions.owners(dev)
    except ConfigError:
        return owner
    owner = dict(owner)
    for name in names:
        places = found.get(source_versions.short(name), ())
        if len(places) == 1 and owner.get(name, "~").startswith("~"):
            stem = places[0].removesuffix(".o")
            owner[name] = stem+(".S" if (dev.base/(stem+".S")).is_file() else ".c")
    return owner


def summarize(dev, parts, previous=None, search=()):
    rows, calls, (tables, warnings), (data, moved, tally), (exports, export_text) = parts
    a, b = kernel_image.pair(dev)
    owner = objects(dev, sources(a), [row["symbol"] for row, _ in rows])
    found = {}
    functions = []
    for row, places in rows:
        row["source"] = owner.get(row["symbol"], "")
        if places:
            found[row["symbol"]] = places
            row.update(kinds=" ".join(f"{k}:{n}" for k, n in Counter(p[1] for p in places).most_common()),
                       first=hex(places[0][0]), stock=places[0][2], trial=places[0][3])
        functions.append(row)
    causes = list(arm64_aligned.causes(found, owner))
    order = {s: i for i, s in enumerate(OPEN)}
    left = sorted((r for r in functions if r["status"] in order),
                  key=lambda r: (order[r["status"]], r["source"], int(r["stock_offset"], 16)))
    for row in data:
        row["source"] = owner.get(row["symbol"].split(".")[0]+".cfi", "")
    stock.write(dev.reports/f"{dev.arch}-functions.tsv", left, FUNCTIONS)
    stock.write(dev.reports/f"{dev.arch}-data.tsv", sorted(data, key=lambda r: (r["status"], -r.get("words", 0), r["symbol"])), DATA)
    stock.write(dev.reports/f"{dev.arch}-moves.tsv", moved, "stock_offset after symbol change shift".split())
    stock.write(dev.reports/f"{dev.arch}-causes.tsv", causes, "functions kind stock trial files names".split())
    patterns = kernel_patterns.patterns(found, {r["symbol"]: int(r["stock_offset"], 16) for r in functions}, owner)
    stock.write(dev.reports/f"{dev.arch}-patterns.tsv", patterns, "functions places pattern change detail files names".split())
    texts = kernel_patterns.missing(a, b, left, found)
    for place in search:
        repo, _, rev = place.partition("@")
        kernel_patterns.search(repo, rev or "HEAD", texts)
    stock.write(dev.reports/f"{dev.arch}-text.tsv", texts, "status text built functions found".split())
    files = defaultdict(Counter)
    for row in left:
        if row["status"] not in ("unsure", "repeated"):
            files[row["source"].lstrip("~") or "(unknown file)"][row["status"]] += 1
    states = {row["symbol"]: row["status"] for row in left}
    config, symbols = gaps(dev)
    groups = defaultdict(list)
    for row in sorted((r for r in functions if r.get("cause")), key=lambda r: int(r["stock_offset"], 16)):
        groups[row["cause"]].append(row["symbol"])
    result = dict(image=str(kernel_image.built(dev)), identical=a.data == b.data,
                  functions=Counter(r["status"] for r in functions), data=Counter(r["status"] for r in data),
                  compared=tally, reasons=Counter(r.get("reason") or "?" for r in left if r["status"] == "unsure"),
                  exports_equal=exports, causes=causes[:40], patterns=patterns[:40],
                  texts=Counter(t["status"] for t in texts), texts_found=sum(bool(t.get("found")) for t in texts),
                  explained=sum(r["status"] == "size" and any(p and not p.startswith("code ") for p in (r.get("only_stock"), r.get("only_built")))
                                for r in functions),
                  files=[dict(file=f, **c) for f, c in sorted(files.items(), key=lambda i: (-sum(i[1].values()), i[0]))],
                  open=states, warnings=warnings, settings=config, symbols=symbols, groups=groups,
                  note=arm(dev)[1] if dev.arch == "arm" else "")
    if previous:
        gained, lost = change(previous["open"], states)
        result.update(previous=previous["image"], gained=gained, lost=lost)
    (dev.reports/f"{dev.arch}-report.json").write_text(json.dumps(result, indent=1)+"\n", encoding="utf-8")
    (dev.reports/f"{dev.arch}-report.log").write_text(export_text+tables+calls, encoding="utf-8")
    return result, data, moved


def lines(result, data, moved, limit=12):
    """A summary short enough to read after every link."""
    n = result["functions"]
    paired = sum(n[s] for s in ("same", "different", "size", "unsure"))
    yield (f"Functions: {n['same']:,} of {paired:,} are the same after resolving addresses. "
           f"{n['different']:,} differ, {n['size']:,} have another length, {n['absent']:,} are missing, "
           f"{n['unsure']:,} are undecided. {n['repeated']:,} with a repeated name could not be paired.")
    if result["reasons"]:
        yield "Undecided: "+". ".join(f"{c} {r}" for r, c in result["reasons"].most_common(6))+"."
    total = sum(result["compared"].values())
    yield (f"Data: {total:,} named objects compared, {result['compared']['init data']:,} of them initialization data. "
           f"{result['data']['unsure']:,} are undecided.")
    yield (f"Data: {result['data']['different']:,} named objects differ, {result['data']['size']:,} have another length, "
           f"{result['data']['line']:,} debug records only have another line number. "
           f"Exports equal: {result['exports_equal'] if result['exports_equal'] is not None else 'not checked'}. "
           f"Whole image identical: {result['identical']}.")
    if w := result["warnings"]:
        yield (f"Warnings: {w['paired']:,} of {w['stock']:,} BUG and WARN records paired by function and place, the build has {w['trial']:,}. "
               + ("Differences: "+", ".join(f"{k} {n:,}" for k, n in w["reasons"].most_common()) if w["reasons"] else "All are equal")+".")
    if result["note"]:
        yield result["note"]
    for cause, names in sorted(result["groups"].items(), key=lambda g: -len(g[1])):
        yield f"  {len(names):6,} {cause}: "+" ".join(names[:limit])
    for title, group in (("Settings", result["settings"] or {}), ("Symbols", result["symbols"])):
        for name, found in group.items():
            if found:
                yield f"{title} {name.replace('_', ' ')}: {len(found):,}: "+", ".join(found[:limit])
    if "gained" in result:
        yield f"Since {result['previous']}: {len(result['gained'])} functions gained, {len(result['lost'])} lost."
        for name in ("gained", "lost"):
            if result[name]:
                yield f"  {name}: "+", ".join(result[name][:limit])+(" ..." if len(result[name]) > limit else "")
    if result["patterns"]:
        yield "Patterns, most functions first:"
        for p in result["patterns"][:limit]:
            yield f"  {p['functions']:4} functions  {p['pattern']:6} {p['change'][:60]}  {p['detail'][:130]}  {p['files'][:80]}"
    causes = [c for c in result["causes"] if c["kind"] not in ("value", "field", "string")]
    if causes:
        yield "Other shared causes:"
        for c in causes[:limit]:
            yield f"  {c['functions']:4} functions  {c['kind']:6} stock {c['stock']}, built {c['trial']}  {c['files'][:110]}"
    if n["size"]:
        yield (f"Other length: {result['explained']:,} of {n['size']:,} use other calls, texts or data, the rest other instructions. "
               "See only_stock and only_built in the functions table.")
    if result["texts"]:
        yield ("Text: "+", ".join(f"{c} {s}" for s, c in result["texts"].items()) +
               f". {result['texts_found']} found in the searched sources.")
    if result["files"]:
        yield "Source files with the most open functions:"
        for f in result["files"][:limit]:
            yield f"  {sum(v for k, v in f.items() if k != 'file'):4}  {f['file']}"
    wrong = [r for r in data if r["status"] == "different"]
    if wrong:
        yield "Changed data, such as tables and initializers:"
        for r in sorted(wrong, key=lambda r: (r["words"], r["symbol"]))[:limit]:
            yield f"  {r['symbol']}+{r['first']}  stock {r['stock'][:40]}, built {r['trial'][:40]}"
    if moved:
        yield f"Addresses first move at {moved[0]['symbol']} ({moved[0]['change']:+} bytes). {len(moved)} moves in all."


def text(image, reader, name):
    """Disassembly with symbols in place of addresses."""
    try:
        import capstone
    except ImportError:
        raise ConfigError("--show needs capstone, see requirements.txt") from None
    entries = {(o, s) for (k, n), rows in kernel_drift.inventory(image.table).items() if k in "TtWw"
               for full, o, s in rows if name in (n, full, n.removesuffix(".cfi")) and s}
    # The .cfi body is the real function. The plain name is then only its jump entry.
    if len(entries) > 1:
        entries = {max(entries, key=lambda e: e[1])}
    if not entries:
        raise ConfigError(f"no function {name}")
    off, size = entries.pop()
    _, refs = reader.read(off, size)
    machine = capstone.Cs(capstone.CS_ARCH_ARM64 if image.arch == "arm64" else capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    machine.skipdata = True
    result = []
    for ins in machine.disasm(image.data[off:off+size], off):
        i, args = (ins.address-off)//4, ins.op_str
        if image.arch == "arm":
            branch = kernel_calls.direct(int.from_bytes(ins.bytes, "little"), "arm")
            if i in refs:
                target, kind = refs[i]
                args = args.partition("#" if "#" in args else "[")[0]+(
                    "<low half>" if kind == "page" else f"<{kernel_image.label(image, target)}>")
            elif branch:
                args = f"+{4*(i+branch[1]):#x}"
            result.append(f"{ins.mnemonic} {args}")
            continue
        if i in refs:
            target, kind = refs[i]
            # Offset zero prints as [x8], so there is no number to replace.
            head = args.rsplit("#", 1)[0] if "#" in args else args.replace("]", ", ")
            args = head+("<page>" if kind == "page" else f"<{kernel_image.label(image, target)}>")
        elif arm64_aligned.describe(int.from_bytes(ins.bytes, "little"))[0] in ("call", "jump", "branch"):
            head, _, target = args.rpartition("#")
            args = f"{head}+{int(target, 16)-off:#x}"
        elif i-1 in refs or ins.mnemonic == "adrp":
            args = args if ins.mnemonic != "adrp" else args.rsplit("#", 1)[0]+"<page>"
        result.append(f"{ins.mnemonic} {args}")
    return result


def show(dev, name, context=3):
    sides = [text(i, (kernel_arm if i.arch == "arm" else arm64_aligned).Reader(i), name) for i in kernel_image.pair(dev)]
    return list(difflib.unified_diff(*sides, "stock", "built", lineterm="", n=context))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("device")
    p.add_argument("--since", type=Path, metavar="REPORT", help="ARCH-report.json of an earlier build, to list gains and losses. A trial uses its parent")
    p.add_argument("--show", metavar="FUNCTION", help="print one function as a symbolic diff instead")
    p.add_argument("--search", action="append", default=[], metavar="REPO[@REV]",
                   help="look for missing stock texts in this Git source. Repeatable")
    p.add_argument("--tree", type=Path, help="kernel source of the build. Default: base.src of device.toml")
    p.add_argument("--build", type=Path, help="kernel output directory. Default: base.out")
    p.add_argument("--limit", type=int, default=12, help="rows per list")
    args = p.parse_args(argv)
    dev = Device(args.device)
    dev.base, dev.out = (args.tree or dev.base).resolve(), (args.build or dev.out).resolve()
    if args.show:
        rows = show(dev, args.show)
        print("\n".join(rows) or "Same instructions and references.")
        return
    if not args.since and dev.trial:
        args.since = patch_series.parent_report(dev, f"{dev.arch}-report.json")
    previous = json.loads(args.since.read_text(encoding="utf-8")) if args.since else None
    result, data, moved = summarize(dev, gather(dev), previous, args.search)
    print("\n".join(lines(result, data, moved, args.limit)))
    print(f"Details: {dev.reports}/{dev.arch}-*.tsv. These are leads, `tool image_diff` is the check.")
    return result


if __name__ == "__main__":
    # Workers find these functions by module name, which `tool` replaces with __main__.
    from krlib import kernel_report
    kernel_report.main()

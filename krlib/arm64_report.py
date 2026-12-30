"""Everything that is still open in one linked ARM64 kernel, by shared cause and source file, in less than a minute.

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

from . import arm64_aligned, arm64_calls, arm64_debug, arm64_drift, arm64_exports, arm64_image, arm64_patterns, arm64_source, arm64_versions, patch_series, stock
from .config import ConfigError, Device

WORKERS = 4                                                # leaves room for a running link
OPEN = ("different", "size", "absent", "unsure", "repeated")
FUNCTIONS = "status symbol source size delta words unsure reason kinds first stock trial stock_offset trial_offset only_stock only_built".split()
DATA = "status symbol source size delta words unsure first reason stock trial stock_offset trial_offset".split()


def sources(image):
    """Function to C file, read from the kernel's own debug and BUG tables. ~ marks the nearest known neighbour."""
    known = {}
    try:
        for (file, _, function, _), _ in arm64_debug.read_sites(image.data, image.origin, image.table):
            if file.endswith(b".c"):
                known.setdefault(function.decode(), file.decode())
    except ConfigError:
        pass                                               # built without dynamic debug
    text = sorted({(off, arm64_image.plain(name)) for off, kind, name in image.table if kind in "TtWw"})
    starts = [off for off, _ in text]
    exact = {i: known[base] for i, (_, name) in enumerate(text)
             if (base := name.removesuffix(".cfi")) in known}
    guess = {}
    try:
        for code, file, _, _ in arm64_source.records(image.data, image.table):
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
        x, y = (arm64_versions.linked(i, r, name) for i, r in zip((a, b), readers))
    except ConfigError:
        return {}, {}                                      # no capstone
    return [Counter({"code "+k: n for k, n in side.items()}) for side in (x-y, y-x)]


def _functions(dev, part, parts):
    a, b = arm64_image.pair(dev)
    readers = arm64_aligned.Reader(a), arm64_aligned.Reader(b)
    result = []
    for row, places in arm64_aligned.functions(a, b, part, parts):
        if row["status"] == "size" or row["status"] == "different" and any(p[1] == "code" for p in places):
            sides = arm64_patterns.explain(a, b, int(row["stock_offset"], 16), row["size"], int(row["trial_offset"], 16),
                                           row["size"]+row.get("delta", 0), *readers)
            if not any(sides) and row["symbol"] in a.unique and row["symbol"] in b.unique:
                sides = instructions(a, b, readers, row["symbol"])
            row.update(zip(("only_stock", "only_built"), map(arm64_patterns.named, sides)))
        result.append((row, places))
    return result


def _data(dev):
    a, b = arm64_image.pair(dev)
    tally = Counter()
    return list(arm64_aligned.objects(a, b, tally)), list(arm64_aligned.moves(a, b)), tally


def _exports(dev):
    try:
        return quiet(arm64_exports.compare, dev)
    except (ConfigError, FileNotFoundError) as error:
        return None, f"not checked: {error}\n"


def _tables(dev):
    text = ""
    for function in (arm64_drift.report, arm64_debug.report, arm64_source.report):
        try:
            text += quiet(function, dev)[1]
        except ConfigError as error:
            text += f"{function.__module__.split('.')[-1]} not available: {error}\n"
    return text


def _calls(dev):
    return quiet(arm64_calls.report, dev)[1]


def gather(dev):
    """Run every part once. Both images are decoded before the workers start, so they share the memory."""
    a, b = arm64_image.pair(dev)
    for image in (a, b):
        image.places, image.unique, image.pointers
    others = (_calls, _tables, _data, _exports)
    if "fork" not in multiprocessing.get_all_start_methods():
        return [_functions(dev, 0, 1), *(part(dev) for part in others)]
    with ProcessPoolExecutor(WORKERS, mp_context=multiprocessing.get_context("fork")) as pool:
        rest = [pool.submit(part, dev) for part in others]
        split = [pool.submit(_functions, dev, i, 2*WORKERS) for i in range(2*WORKERS)]
        return [[row for f in split for row in f.result()], *(f.result() for f in rest)]


def change(old, new):
    """Functions that are no longer open, and functions that were not open before."""
    return sorted(old.keys()-new.keys()), sorted(new.keys()-old.keys())


def objects(dev, owner, names):
    """Replace guesses of the source file by the object that defines the function, when the build has only one."""
    try:
        found = arm64_versions.owners(dev)
    except ConfigError:
        return owner
    owner = dict(owner)
    for name in names:
        places = found.get(arm64_versions.short(name), ())
        if len(places) == 1 and owner.get(name, "~").startswith("~"):
            stem = places[0].removesuffix(".o")
            owner[name] = stem+(".S" if (dev.base/(stem+".S")).is_file() else ".c")
    return owner


def summarize(dev, parts, previous=None, search=()):
    rows, calls, tables, (data, moved, tally), (exports, export_text) = parts
    a, b = arm64_image.pair(dev)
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
    stock.write(dev.reports/"arm64-functions.tsv", left, FUNCTIONS)
    stock.write(dev.reports/"arm64-data.tsv", sorted(data, key=lambda r: (r["status"], -r.get("words", 0), r["symbol"])), DATA)
    stock.write(dev.reports/"arm64-moves.tsv", moved, "stock_offset after symbol change shift".split())
    stock.write(dev.reports/"arm64-causes.tsv", causes, "functions kind stock trial files names".split())
    patterns = arm64_patterns.patterns(found, {r["symbol"]: int(r["stock_offset"], 16) for r in functions}, owner)
    stock.write(dev.reports/"arm64-patterns.tsv", patterns, "functions places pattern change detail files names".split())
    texts = arm64_patterns.missing(a, b, left, found)
    for place in search:
        repo, _, rev = place.partition("@")
        arm64_patterns.search(repo, rev or "HEAD", texts)
    stock.write(dev.reports/"arm64-text.tsv", texts, "status text built functions found".split())
    files = defaultdict(Counter)
    for row in left:
        if row["status"] not in ("unsure", "repeated"):
            files[row["source"].lstrip("~") or "(unknown file)"][row["status"]] += 1
    states = {row["symbol"]: row["status"] for row in left}
    result = dict(image=str(dev.out/"arch/arm64/boot/Image"), identical=a.data == b.data,
                  functions=Counter(r["status"] for r in functions), data=Counter(r["status"] for r in data),
                  compared=tally, reasons=Counter(r.get("reason") or "?" for r in left if r["status"] == "unsure"),
                  exports_equal=exports, causes=causes[:40], patterns=patterns[:40],
                  texts=Counter(t["status"] for t in texts), texts_found=sum(bool(t.get("found")) for t in texts),
                  explained=sum(r["status"] == "size" and any(p and not p.startswith("code ") for p in (r.get("only_stock"), r.get("only_built")))
                                for r in functions),
                  files=[dict(file=f, **c) for f, c in sorted(files.items(), key=lambda i: (-sum(i[1].values()), i[0]))],
                  open=states)
    if previous:
        gained, lost = change(previous["open"], states)
        result.update(previous=previous["image"], gained=gained, lost=lost)
    (dev.reports/"arm64-report.json").write_text(json.dumps(result, indent=1)+"\n", encoding="utf-8")
    (dev.reports/"arm64-report.log").write_text(export_text+tables+calls, encoding="utf-8")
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
               "See only_stock and only_built in arm64-functions.tsv.")
    if result["texts"]:
        yield ("Text: "+", ".join(f"{c} {s}" for s, c in result["texts"].items()) +
               f". {result['texts_found']} found in the searched sources. See arm64-text.tsv.")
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
        yield f"Addresses first move at {moved[0]['symbol']} ({moved[0]['change']:+} bytes). {len(moved)} moves in arm64-moves.tsv."


def text(image, reader, name):
    """Disassembly with symbols in place of addresses."""
    try:
        import capstone
    except ImportError:
        raise ConfigError("--show needs capstone, see requirements.txt") from None
    entries = {(o, s) for (k, n), rows in arm64_drift.inventory(image.table).items() if k in "TtWw"
               for full, o, s in rows if name in (n, full, n.removesuffix(".cfi")) and s}
    # The .cfi body is the real function. The plain name is then only its jump entry.
    if len(entries) > 1:
        entries = {max(entries, key=lambda e: e[1])}
    if not entries:
        raise ConfigError(f"no function {name}")
    off, size = entries.pop()
    _, refs = reader.read(off, size)
    machine = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    machine.skipdata = True
    result = []
    for ins in machine.disasm(image.data[off:off+size], off):
        i, args = (ins.address-off)//4, ins.op_str
        if i in refs:
            target, kind = refs[i]
            # Offset zero prints as [x8], so there is no number to replace.
            head = args.rsplit("#", 1)[0] if "#" in args else args.replace("]", ", ")
            args = head+("<page>" if kind == "page" else f"<{arm64_aligned.label(image, target)}>")
        elif arm64_aligned.describe(int.from_bytes(ins.bytes, "little"))[0] in ("call", "jump", "branch"):
            head, _, target = args.rpartition("#")
            args = f"{head}+{int(target, 16)-off:#x}"
        elif i-1 in refs or ins.mnemonic == "adrp":
            args = args if ins.mnemonic != "adrp" else args.rsplit("#", 1)[0]+"<page>"
        result.append(f"{ins.mnemonic} {args}")
    return result


def show(dev, name, context=3):
    sides = [text(i, arm64_aligned.Reader(i), name) for i in arm64_image.pair(dev)]
    return list(difflib.unified_diff(*sides, "stock", "built", lineterm="", n=context))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("device")
    p.add_argument("--since", type=Path, metavar="REPORT", help="arm64-report.json of an earlier build, to list gains and losses. A trial uses its parent")
    p.add_argument("--show", metavar="FUNCTION", help="print one function as a symbolic diff instead")
    p.add_argument("--search", action="append", default=[], metavar="REPO[@REV]",
                   help="look for missing stock texts in this Git source. Repeatable")
    p.add_argument("--limit", type=int, default=12, help="rows per list")
    args = p.parse_args(argv)
    dev = Device(args.device)
    if args.show:
        rows = show(dev, args.show)
        print("\n".join(rows) or "Same instructions and references.")
        return
    if not args.since and dev.trial:
        args.since = patch_series.parent_report(dev, "arm64-report.json")
    previous = json.loads(args.since.read_text(encoding="utf-8")) if args.since else None
    result, data, moved = summarize(dev, gather(dev), previous, args.search)
    print("\n".join(lines(result, data, moved, args.limit)))
    print(f"Details: {dev.reports}/arm64-*.tsv. These are leads, `tool image_diff` is the check.")


if __name__ == "__main__":
    # Workers find these functions by module name, which `tool` replaces with __main__.
    from krlib import arm64_report
    arm64_report.main()

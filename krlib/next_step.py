"""Read the current reports, group what is open by cause and name the next commands. Read-only."""
from collections import Counter, defaultdict
import csv
import json

from . import kernel_image, scan_cache, stock, toolchain
from .config import ConfigError

VERIFIED = {"isolated-verified", "object-verified", "linked-verified"}
CENSUS_CODE = ("corpus_profile", "scan_body")


def cause(row):
    """One actionable bucket per open census row."""
    status, donor = row["object_status"], row["donor"]
    if row["status"] == "unbounded":
        return "no-size"
    if row["scope"] == "module":
        return "module-unpaired" if status in ("", "not-tested") else "module-"+status
    if row["section"] == "likely-init-data":
        return "init-data"
    if row["status"] == "ambiguous" or status == "ambiguous":
        return "ambiguous-name"
    if donor == "absent":
        return "no-source"
    sides = status.split("/")
    if "size-diff" in sides:
        return "size-differs"
    if "code-diff" in sides or "target-diff" in sides:
        return "code-differs"
    if "unresolved" in sides:
        return "unresolved-reference"
    return "no-candidate" if status == "no-candidate" else "other"


ADVICE = {
    "unresolved-reference": "comparison limit. Try `tool scout_owners`, `scout_scalars`, `trace_descriptors` or `local_branches` before editing source",
    "ambiguous-name": "comparison limit. Try `tool scout_syscalls`, repeated names need an object owner",
    "size-differs": "source or config. Run `explain-drift RUN` for causes shared by a file",
    "code-differs": "source, config or compiler. Run `explain-drift RUN`, then `explain-order RUN`",
    "no-source": "find a donor, see references/finding-donors.md and reports/corpus/RUN/gaps.tsv",
    "no-candidate": "inlined or not built. Check Kconfig, then `tool scout_inline`",
    "init-data": "likely data, leave for last",
    "module-unpaired": "no source trial yet. Use `capture-module-sources` and a [module_trial]",
    "module-absent": "function missing from the trial. Check its options and donor revision",
    "module-size-diff": "source or config differs. Run `explain-module`",
    "module-ambiguous-source": "name exists in several files. Needs an owner check",
    "no-size": "symbol has no size. Needs a manual boundary",
}


def table(path):
    with path.open(encoding="utf-8", newline="") as stream:
        yield from csv.DictReader(stream, delimiter="\t")


def near_finished(rows, limit=3, minimum=5):
    """Files with a few open bodies among many verified ones. Usually one shared cause."""
    count = defaultdict(Counter)
    names = defaultdict(list)
    for row in rows:
        if row["source"] and row["scope"] == "builtin":
            done = row["status"] in VERIFIED
            count[row["source"]][done] += 1
            if not done:
                names[row["source"]].append(row["symbol"])
    found = [(src, c[False], c[True], names[src]) for src, c in count.items()
             if 0 < c[False] <= limit and c[True] >= minimum]
    return sorted(found, key=lambda r: (r[1], -r[2], r[0]))


def standalone(dev):
    """Latest profile of each complete source build. This is the number to report as finished."""
    found = {}
    for path in (dev.reports/"source-bundles").glob("*/*/*/summary.json"):
        doc = json.loads(path.read_bytes())
        if "builtin" in doc and "bundle" in doc:
            extra = path.with_name("supplement.json")
            if extra.is_file():
                doc["supplement"] = json.loads(extra.read_bytes())
            key = path.stat().st_mtime_ns
            if doc["bundle"] not in found or found[doc["bundle"]][0] < key:
                found[doc["bundle"]] = key, doc
    return [doc for _, doc in sorted(found.values(), key=lambda r: r[0])]


def unused_builds(dev, run, summary):
    """Linked kernels that no census has scanned."""
    used = {run, *(c["run"] for c in summary.get("linked_controls", []))}
    held = {n for q in dev.raw.get("scout_queue", {}).values() for n in q.get("export_holds", [])}
    built = {p.parent.name for p in (dev.work/"linked").glob("*/linked.json")}
    return sorted(built-used-held), sorted(built & held-used)


def record(dev, run, summary):
    """Remember which comparison code produced this census."""
    path = dev.work/"cache/census-code"/(run+".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(dict(code=scan_cache.code(*CENSUS_CODE),
                                    functions=summary["reports"]["functions.tsv"]))+"\n")


def rules_changed(dev, run, summary):
    """True when the census predates the comparison code. None when that was never recorded."""
    path = dev.work/"cache/census-code"/(run+".json")
    if not path.is_file():
        return None
    old = json.loads(path.read_text())
    if old["functions"] != summary["reports"]["functions.tsv"]:
        return None
    return old["code"] != scan_cache.code(*CENSUS_CODE)


def censuses(dev):
    paths = [p for p in (dev.reports/"corpus").glob("*/summary.json") if (p.parent/"functions.tsv").is_file()]
    return sorted(paths, key=lambda p: -p.stat().st_mtime)


def kernel_steps(dev):
    """State of the built-in code of the last kernel."""
    path = dev.reports/f"{dev.arch}-report.json"
    image = kernel_image.built(dev)
    if not image.is_file():
        return
    if not path.is_file() or path.stat().st_mtime < image.stat().st_mtime:
        yield "The built kernel was not compared yet. Run `tool kernel_report`.", []
        return
    left = Counter(json.loads(path.read_text(encoding="utf-8"))["open"].values())
    if left:
        yield (f"{sum(left.values()):,} built-in functions are open.",
               ["  ".join(f"{n:,} {s}" for s, n in left.most_common()),
                f"Start with {dev.arch}-causes.tsv and {dev.arch}-patterns.tsv, one change there can close several. `unsure` is a limit of the comparison."])
    else:
        yield "No built-in function is open. Confirm with `tool image_diff`.", []


def steps(dev, run=None):
    """Yield (title, details). The first entry is what to do now."""
    if not (dev.reports/"modules.tsv").is_file():
        yield "Run `facts`. Nothing else can be judged before the stock inventory exists.", []
        return
    row = toolchain.status(dev)
    if row["result"] == "mismatch" and not row["accepted"]:
        yield (f"Settle the compiler first. Stock used {row['stock']}, the base uses {row['using']}.",
               ["Find it, then `compiler-trial PATH`. See references/compiler.md.",
                "Source differences measured with another compiler are not reliable leads."])
    elif row["result"] == "unknown":
        yield f"Identify the compilers. Stock: {row['stock']}, base: {row['using']}.", ["Run `doctor`."]
    if not (dev.out/".config").is_file():
        yield "Build the base kernel, then run `doctor`.", []
        return
    if (dev.reports/"targets.tsv").is_file():
        rows = stock.read(dev.reports/"targets.tsv")
        left = Counter(r["hint"] or r["status"] for r in rows if r["status"] != "match")
        if left:
            yield (f"{sum(left.values())} of {len(rows)} module targets did not match in the last sweep.",
                   [f"{n:4}  {hint}" for hint, n in left.most_common(6)]+["Confirmed debug-only modules are listed in STATUS.md."])
    elif not censuses(dev):
        yield "Run `sweep` with every donor before touching a single module.", []

    if dev.arch in ("arm", "arm64") and dev.stock_kernel:
        yield from kernel_steps(dev)
    paths = censuses(dev)
    if run:
        paths = [p for p in paths if p.parent.name == run]
        if not paths:
            raise ConfigError(f"no census for {run}. Run `profile-corpus {run}`")
    if not paths:
        return
    folder, summary = paths[0].parent, json.loads(paths[0].read_bytes())
    run = folder.name
    builds = standalone(dev)
    if builds:
        doc = builds[-1]
        b = doc["builtin"]
        whole = doc.get("supplement", {}).get("overall")
        count, scope = (whole, "overall") if whole else (b, "builtin")
        yield (f"Main build {doc['bundle']}: {count['verified']:,} of {count['total']:,} "
               f"{'functions' if whole else 'built-in functions'} proven in one build.",
               [f"The combined census has {summary[scope]['verified']:,}. Its extra matches come from different builds "
                "and are not in one source tree yet.",
                f"`tool bundle_supplement {doc['bundle']} {doc['trial']} {doc['checkpoint']}` runs every proof on it, and --port lists "
                "what to move over with `tool bundle_layer`. "
                f"Changes: reports/source-bundles/{doc['bundle']}/{doc['trial']}/{doc['checkpoint']}/changes.tsv"])
    elif summary.get("linked_controls"):
        yield ("No single source tree has been measured.",
               ["The census combines several kernels. Export one tree with `tool source_bundle` and profile it early."])
    if rules_changed(dev, run, summary):
        yield ("The comparison rules changed after this census.",
               [f"Repeat `profile-corpus {run} --stage NAME`. Older builds can gain matches without new source."])
    unused, held = unused_builds(dev, run, summary)
    if unused:
        yield (f"{len(unused)} finished kernel builds were never compared: {', '.join(unused[:8])}.",
               [f"Screen them with `tool scout_history {run} CHECKPOINT` before building another."])
    rows = list(table(folder/"functions.tsv"))
    opened = [r for r in rows if r["status"] not in VERIFIED]
    buckets = Counter(map(cause, opened))
    yield (f"{len(opened):,} of {len(rows):,} functions are open in the {run} census.",
           [f"{n:6,}  {name:22} {ADVICE.get(name, 'inspect the row in the census').replace('RUN', run)}"
            for name, n in buckets.most_common(9)])
    drift = sorted(folder.glob("drift-*.tsv"), key=lambda p: -p.stat().st_mtime)
    if drift:
        yield ("Causes shared by several functions in one file.",
               [f"{r['functions']:>4}  {r['cause']:12} {r['source']}  {r['hint']}"
                for _, r in zip(range(8), table(drift[0]))])
    elif dev.arch == "arm" and buckets["size-differs"]+buckets["code-differs"]:
        yield f"Look for shared causes before single functions: `explain-drift {run}`.", []
    near = near_finished(rows)
    if near:
        yield (f"{len(near):,} files are nearly finished.",
               [f"{left} open, {done} done  {src}  {', '.join(names)}" for src, left, done, names in near[:8]])


def show(dev, run=None):
    for i, (title, details) in enumerate(steps(dev, run), 1):
        print(f"{i}. {title}")
        for line in details:
            print("   "+line)

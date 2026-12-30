#!/usr/bin/env python3
"""kr: rebuild a device's stock kernel, built-in drivers and vendor modules from donor source.

Core workflow (inventory, gates, guidance):
  init           scaffold device.toml from an extracted firmware directory
  import-ota     extract a kernel, DTs and modules from an Android OTA (block or payload.bin)
  facts          inventory the stock modules and kernel image
  doctor         check that the base kernel, config and compiler match stock (gate 1)
  compiler-trial measure candidate compilers on a small sample before source work
  next           read all reports, group what is open by cause and name the next command
  compare        compare any two .ko files
  compare-kernel compare Linux payloads and any appended ARM trees

Vendor modules (Kbuild / Kleaf):
  sweep          build every module from every donor, compare, rank
  leads          find source files for modules no donor rule covers
  edit           make a private editable copy of the best candidate
  try            rebuild one or all edits and compare (seconds)
  adopt          record a matching build as recipe + patch in modules/
  status         regenerate STATUS.md from the last sweep

Whole kernels (ARM64 and ARM):
  builtins       inventory linked text or compare it with a rebuilt kernel
  builtin-edit   copy a pinned source file to the private built-in driver tree
  driver         collect stock ARM driver calls, strings, data references and bindings
  recover        infer and compile supported built-in callback sources twice, then compare
  profile-corpus count distinct stock functions, map verified work and rank open areas
  explain-drift  find causes shared by several open functions in one source file
  tool [NAME]    list (categorized) or run specialised tools (kernel_report, source_versions, patch_series, image_diff, ...)

Split release repositories:
  layout         inventory native donor workspaces, build labels and shipped inputs
  native         build a pinned donor workspace in a disposable checkout
  placement      resolve native project and package ownership
  dependencies   check module providers and record build labels
  assemble       create independent local release projects
  manifest       pin clean local projects in an Android repo manifest
  release-check  verify a fresh checkout, native build and stock comparisons

Utilities & legacy ARM recovery:
  split-config   move experiment recipes from device.toml to experiments/
  scratch        create, list or run a one-off investigation script
  legacy         list or run legacy ARM32 corpus/policy/calibration commands
"""
import argparse
from collections import Counter, defaultdict
from contextlib import contextmanager
from fnmatch import fnmatchcase
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
try:
    import elftools                                           # noqa: F401
except ImportError:
    raise SystemExit("kr: pyelftools is missing. Run: python3 -m pip install --user -r requirements.txt")
from krlib import build, builtins, recipes, repair, stock, release, image, ota, toolchain  # noqa: E402
from krlib.config import ConfigError, Device, git, norm       # noqa: E402
from krlib.elfmod import compare                              # noqa: E402

COMPARATOR = sha256((HERE/"krlib/elfmod.py").read_bytes()).hexdigest()    # as loaded, not as edited later
STATUSES = ("match", "meta-diff", "abi-diff", "code-diff", "invalid-elf", "build-failed", "no-recipe")
TARGETS = ("stem status hint donor loaded consumers sections total changed functions imports exports versions "
           "text_delta matching method directory sources repairs debug detail").split()
FUNCTIONS = "stem donor section function reason stock trial imm".split()


@contextmanager
def locked(dev):
    try:
        import fcntl
    except ImportError as exc:
        raise ConfigError("kr requires Linux or WSL for build locking; run via `wsl python3 kr.py ...`") from exc
    dev.work.mkdir(parents=True, exist_ok=True)
    with (dev.work/"kr.lock").open("a") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ConfigError("another sweep is writing to this work directory")
        yield


def targets(rows, only=None):
    out = defaultdict(list)
    for r in rows:
        if r["target"] and (not only or any(fnmatchcase(r["stem"], p) for p in only)):
            out[r["stem"]].append(r)
    if not out:
        raise ConfigError("no target modules selected. Check stock.partitions and the name pattern")
    return out


def cmd_facts(dev, args):
    rows, parsed, loaded = stock.inventory(dev)
    stock.write(dev.reports/"modules.tsv", rows, stock.COLUMNS)
    facts = dict(device=dev.name, loaded_list_supplied=dev.stock_loaded is not None,
                 hardware=dev.raw.get("boot_test", {}).get("result", "never booted"),
                 module_layout_crcs=sorted({f"{m.versions['module_layout']:#010x}" for m in parsed.values()
                                            if "module_layout" in m.versions}))
    if dev.stock_kernel:
        kernel, config = stock.kernel_facts(dev.stock_kernel)
        facts.update(kernel)
        if config:
            (dev.reports/"stock.config").write_bytes(config)
    names = {norm(r["name"]) for r in rows}
    versions = defaultdict(set)
    for r in rows:
        versions[norm(r["name"])].add(r["sha256"])
    facts.update(module_files=len(rows), target_files=sum(r["target"] for r in rows),
                 target_names=len({r["stem"] for r in rows if r["target"]}), loaded_names=len(loaded),
                 loaded_but_not_packaged=sorted(loaded-names),
                 same_name_different_content=sorted(k for k, v in versions.items() if len(v) > 1),
                 vermagic=dict(Counter(r["vermagic"] for r in rows)))
    names = toolchain.identify(dev)
    facts["compilers"] = dict(kernel=names["kernel"].label() if names["kernel"] else "unknown",
                              modules={c.label(): n for c, n in names["modules"].most_common()},
                              modules_without_compiler=len(names["silent"]))
    (dev.reports/"facts.json").write_text(json.dumps(facts, indent=1)+"\n")
    print(json.dumps(facts, indent=1))
    if facts.get("source_commit"):
        print(f"\nFind the base source by commit {facts['source_commit']} before looking at version tags.")


def debug_flags(config, make):
    """Debug information can change LTO code, so a lower level than stock is not free."""
    level = [f for a in make if "FLAGS" in a.partition("=")[0] for f in a.partition("=")[2].split()
             if re.fullmatch(r"-g(\d|-?gdb\d?|line-tables-only|mlt)?", f)]
    if level and level[-1] in ("-g0", "-g1", "-gline-tables-only", "-gmlt") and b"CONFIG_DEBUG_INFO=y" in config.splitlines():
        return (f"{level[-1]} is set while stock has CONFIG_DEBUG_INFO. Links are faster, but some functions can differ only for "
                "this reason. Confirm the last open functions with full debug information")
    return None


def cmd_doctor(dev, args):
    bad, checks, notes = [], [], []
    as_json = getattr(args, "json", False)

    def check(ok, text, fix=""):
        checks.append(dict(ok=bool(ok), text=text, fix="" if ok else fix))
        if not as_json:
            print(("ok    " if ok else "FAIL  ")+text+("" if ok or not fix else f"\n      -> {fix}"))
        if not ok:
            bad.append(text)

    def note(text):
        notes.append(text)
        if not as_json:
            print("note  "+text)

    try:
        head = git(dev.base, "rev-parse", "HEAD")
        check(head == dev.base_rev, f"base source at {head[:12]}", f"base.rev is {dev.base_rev or 'not set'}")
        check(not git(dev.base, "status", "--porcelain", "--untracked-files=no"), "base source has no local edits")
    except (ConfigError, KeyError, ValueError, SyntaxError) as e:
        check(False, str(e), "without a pinned checkout nobody can repeat this build")
    for d in dev.donors:
        try:
            d.check()
            check(True, f"donor {d.name} at {d.rev[:12]}")
        except (ConfigError, KeyError, ValueError, SyntaxError) as e:
            check(False, str(e))
    facts, embedded = stock.kernel_facts(dev.stock_kernel) if dev.stock_kernel else ({}, b"")
    want = dev.stock_config.read_bytes() if dev.stock_config else embedded
    if want:
        a, b = stock.options(want), stock.options((dev.out/".config").read_bytes())
        drift = sorted(a ^ b)
        check(not drift, f"kernel config equals stock ({len(a)} lines)",
              f"{len(drift)} lines differ, e.g. {drift[:3]}. Usually a different compiler or missing host tool")
    if dev.stock_kernel:
        if advice := debug_flags(want, dev.make()):
            note(advice)
        row = toolchain.status(dev, using=toolchain.built(dev.out))
        check(row["result"] == "match", f"base compiler matches stock: {row['stock']}",
              f"base was built with {row['using']}. Broad commands stay blocked, see references/compiler.md")
        others = [c for c in row["modules"] if c != row["stock"]]
        if others:
            note("some stock modules name another compiler: "+", ".join(f"{c} ({row['modules'][c]})" for c in others[:4]))
    rows, parsed, _ = stock.inventory(dev)
    if not rows:
        check(bool(want), "stock config available for kernel-only build")
        release_file = dev.out/"include/config/kernel.release"
        check(release_file.is_file() and release_file.read_text().strip() == facts.get("release"),
              f"kernel release equals {facts.get('release')}")
        if as_json:
            print(json.dumps(dict(ok=not bad, kernel_only=True, checks=checks, notes=notes), indent=1))
            if bad:
                raise SystemExit(1)
            return
        if bad:
            raise SystemExit(f"{len(bad)} kernel-only checks failed")
        print("Kernel-only checks passed. No module ABI was checked.")
        return
    base, layout = stock.symvers(dev)
    vendor, clash = stock.vendor_exports(rows, parsed, base)
    counts, issues = stock.audit(rows, parsed, base, vendor)
    stock.write(dev.reports/"symbols.tsv", issues, "file loaded symbol result stock built".split())
    layouts = {p.versions["module_layout"] for r in rows if r["target"]
               for p in [parsed[r["file"]]] if "module_layout" in p.versions}
    check(not layouts or layouts == {base.get("module_layout")},
          f"module_layout CRC {', '.join(f'{v:#010x}' for v in sorted(layouts)) or '(not versioned)'}",
          "every module will be rejected. See BASE-MISMATCH in references/mismatch-causes.md")
    good = sum(n for (_, r), n in counts.items() if r == "match")
    wrong = sum(n for (_, r), n in counts.items() if r == "mismatch")
    known = dev.stock_loaded is not None                  # without the list every module might matter
    missing = counts["loaded", "unresolved"]+(0 if known else counts["other", "unresolved"])
    check(not wrong, f"{good} stock symbol versions match, {wrong} mismatch", "see reports/symbols.tsv")
    check(not missing, f"{missing} unresolved imports in {'modules seen running' if known else 'any module (stock.loaded not set)'}", "see reports/symbols.tsv")
    if known and counts["other", "unresolved"]:
        note(f"{counts['other', 'unresolved']} unresolved imports in modules not seen running")
    if clash:
        note(f"{len(clash)} symbols have several owners and are left out of links: {clash[:4]}")
    if as_json:
        print(json.dumps(dict(ok=not bad, kernel_only=False, checks=checks, notes=notes), indent=1))
        if bad:
            raise SystemExit(1)
        return
    if bad:
        raise SystemExit(f"\n{len(bad)} checks failed. Fix these first, or every comparison inherits the error.")
    print("\nGate 1 passed.")


def adopted(dev):
    out = {}
    for path in sorted(dev.modules.glob("*.toml")):
        raw = build_toml(path)
        out[raw["stem"]] = (build.load_recipe(raw), dev.modules/raw["patch"] if raw["patch"] else None, raw)
    return out


def finished(row, raw=None):
    """A match, or exactly the debug-text difference that was confirmed for this module."""
    return row["status"] == "match" or bool(raw and raw.get("accepted") and raw["accepted"] == row.get("debug"))


def build_toml(path):
    from krlib.config import tomllib
    return tomllib.loads(path.read_text(encoding="utf-8"))


def screen(dev, plan, copies):
    """Every distinct stock payload must pass, so keep the worst result."""
    paths = {r["sha256"]: dev.stock/r["file"] for r in copies}
    cache = plan["dest"]/"compare.json"
    key = sha256((COMPARATOR+plan["digest"]+"".join(sorted(paths))).encode()).hexdigest()
    if cache.is_file():
        old = json.loads(cache.read_text())
        if old["key"] == key:
            return old["row"]
    results = [compare(p, plan["dest"]/f"{plan['stem']}.ko") for p in paths.values()]
    row = max(results, key=closeness)
    build.put(cache, json.dumps(dict(key=key, row=row))+"\n")
    return row


def repairs_of(dest):
    path = dest/"repairs.json"
    return json.loads(path.read_text()) if path.is_file() else []


def closeness(r):
    return (STATUSES.index(r["status"]), r.get("changed", 0), r.get("imports", 0)+r.get("exports", 0),
            -r.get("sections", 0)/max(r.get("total", 0), 1), abs(r.get("text_delta", 0)))


def cmd_sweep(dev, args):
    start = time.time()
    rows, parsed, _ = stock.inventory(dev)
    todo = targets(rows, args.only)
    keep = adopted(dev)
    if getattr(args, "dry_run", False):
        donors = [d for d in dev.donors if not args.donor or d.name in args.donor]
        wanted = set(todo) if args.include_adopted else set(todo)-keep.keys()
        coverage = {}
        by_donor = {}
        for donor in donors:
            donor.check()
            found, _ = recipes.discover(dev, donor, wanted)
            stems = sorted({r.stem for r in found})
            by_donor[donor.name] = len(stems)
            for r in found:
                coverage.setdefault(r.stem, []).append(dict(donor=donor.name, method=r.method, directory=r.directory))
        missing = sorted(wanted - coverage.keys())
        summary = dict(targets=len(todo), adopted=len(keep.keys() & todo.keys()), wanted=len(wanted),
                       covered=len(coverage), missing=len(missing), by_donor=by_donor, missing_stems=missing)
        if getattr(args, "json", False):
            print(json.dumps(summary, indent=1))
        else:
            for dname, n in by_donor.items():
                print(f"{dname}: recipes for {n} of {len(wanted)} modules")
            print(f"dry-run: {len(coverage)} covered, {len(missing)} no-recipe, {summary['adopted']} adopted (no builds run)")
            if missing:
                print("missing:", ", ".join(missing[:20]) + (f" ... (+{len(missing)-20})" if len(missing) > 20 else ""))
        return
    base, layout = stock.symvers(dev)
    vendor, _ = stock.vendor_exports(rows, parsed, base)
    names = {}                                            # module name -> modules that import from it
    for r in rows:
        if r["target"]:
            for dep in filter(None, r["depends"].split(",")):
                names.setdefault(norm(dep), set()).add(r["stem"])
    with locked(dev):
        build.write_providers(dev, vendor, layout, todo)
        plans, fixers, headers = [], {}, {}
        donors = [d for d in dev.donors if not args.donor or d.name in args.donor]
        for donor in donors:
            donor.check()
            fixers[donor.name] = repair.Repairer(dev, donor)
            wanted = set(todo) if args.include_adopted else set(todo)-keep.keys()
            found, header = recipes.discover(dev, donor, wanted)
            headers[donor.name] = header
            seen = Counter()
            for r in found:
                seen[r.stem] += 1
                folder = donor.name + (f"-{seen[r.stem]}" if seen[r.stem] > 1 else "")
                dest = dev.work/"trials"/folder/r.stem
                saved = dest/"repairs.json"
                if args.retry:
                    saved.unlink(missing_ok=True)
                    (dest/"stubs-tried").unlink(missing_ok=True)
                r.flags += json.loads(saved.read_text()) if saved.is_file() else []
                build.generate(dev, r, donor, header, dest)
                plans.append(dict(stem=r.stem, donor=donor.name, recipe=r, sources=r.sources, dest=dest))
            print(f"{donor.name}: recipes for {len(seen)} of {len(wanted)} modules", flush=True)
        for stem, (r, patch, _) in keep.items():
            if stem in todo:
                plans.append(prepare_adopted(dev, r, patch))
        built = build.run_all(dev, plans, args.jobs, args.retry, settler(dev, fixers, headers, todo, args.rounds))
        by_stem = defaultdict(list)
        for p in built:
            row = screen(dev, p, todo[p["stem"]]) if p["status"] == "built" else dict(status=p["status"], detail=p["detail"])
            by_stem[p["stem"]].append(dict(row, stem=p["stem"], donor=p["donor"], method=p["recipe"].method,
                                           directory=p["recipe"].directory, sources=" ".join(p["sources"]), repairs=" ".join(repairs_of(p["dest"])),
                                           dest=str(p["dest"])))
    best, matrix, functions = [], [], []
    for stem, copies in sorted(todo.items()):
        choices = sorted(by_stem[stem] or [dict(stem=stem, status="no-recipe", donor="-")], key=closeness)
        if stem in keep:                                  # a finished recipe outranks donor candidates
            choices.sort(key=lambda c: not (c["donor"] == "adopted" and finished(c, keep[stem][2])))
        extra = dict(loaded=max(r["loaded"] for r in copies), consumers=len(names.get(norm(copies[0]["name"]), ())),
                     matching=",".join(dict.fromkeys(c["donor"] for c in choices if c["status"] == "match")))
        for c in choices:
            c.update(extra)
            for f in c.pop("function_rows", []):
                functions.append(dict(f, stem=stem, donor=c["donor"], imm=",".join(f["imm"])))
        best.append(choices[0])
        matrix += choices
    best.sort(key=lambda r: (STATUSES.index(r["status"]), -r["loaded"], -r["consumers"], closeness(r), r["stem"]))
    out = dev.work/"selection" if args.only or args.donor else dev.reports
    old = {r["stem"]: r for r in stock.read(out/"targets.tsv")} if (out/"targets.tsv").is_file() else {}
    stock.write(out/"targets.tsv", best, TARGETS)
    stock.write(dev.work/("selection" if out != dev.reports else ".")/"matrix.tsv", matrix, TARGETS)
    stock.write(dev.work/("selection" if out != dev.reports else ".")/"functions.tsv", functions, FUNCTIONS)
    shared = defaultdict(set)
    for r in best:
        for sym in r.get("lost_imports", []):
            shared[sym].add(r["stem"])
    gaps = [dict(symbol=s, count=len(v), provider=vendor[s][0] if s in vendor else "base", consumers=" ".join(sorted(v)))
            for s, v in shared.items() if len(v) > 1]
    stock.write(out/"shared-gaps.tsv", sorted(gaps, key=lambda r: (-r["count"], r["symbol"])),
                "symbol count provider consumers".split())
    for r in best:
        before = old.get(r["stem"])
        if before and before["status"] != r["status"]:
            worse = STATUSES.index(r["status"]) > STATUSES.index(before["status"])
            print(f"{'REGRESSED' if worse else 'improved'}: {r['stem']} {before['status']} -> {r['status']}")
    count = Counter(r["status"] for r in best)
    print(f"{out/'targets.tsv'}: " + ", ".join(f"{count[s]} {s}" for s in STATUSES if count[s]) + f" in {time.time()-start:.0f}s")
    print("hints: " + ", ".join(f"{n} {h}" for h, n in Counter(r.get("hint") for r in best if r.get("hint")).most_common()))
    broken = [s for s, (_, _, raw) in keep.items() if s in todo and not any(
        c["donor"] == "adopted" and finished(c, raw)
        for c in by_stem[s])]
    if out == dev.reports:
        write_status(dev)
    if broken:
        raise SystemExit("adopted modules no longer match stock: " + ", ".join(broken))


def settler(dev, fixers, headers, todo, rounds):
    """Per module: build, then derive options from errors and from stubbed calls."""
    def settle(p, compile_):
        p = compile_(p)
        if p["donor"] == "adopted" or not rounds:
            return p
        r, saved, tried = p["recipe"], p["dest"]/"repairs.json", p["dest"]/"stubs-tried"
        added = json.loads(saved.read_text()) if saved.is_file() else []

        def rebuild(flags):
            nonlocal added
            r.flags = [f for f in r.flags if f not in added] + flags
            added = flags
            build.generate(dev, r, dev.donor(p["donor"]), headers[p["donor"]], p["dest"])
            build.put(saved, json.dumps(added))
            return compile_(p, retry=True)

        for _ in range(rounds):
            if p["status"] == "built" or p["cached"]:
                break
            fresh = fixers[p["donor"]].from_log(r, (p["dest"]/"build.log").read_text(errors="replace"))
            if not fresh:
                break
            p = rebuild(added+fresh)
        if p["status"] == "built" and not tried.exists():
            row = screen(dev, p, todo[p["stem"]])
            fresh = fixers[p["donor"]].from_stubs(r, row.get("lost_imports", [])) if row["status"] != "match" else []
            tried.touch()
            if fresh:
                before = list(added)
                p = rebuild(before+fresh)
                if p["status"] != "built" or closeness(screen(dev, p, todo[p["stem"]])) >= closeness(row):
                    p = rebuild(before)                    # no closer to stock, so take it back
        return p
    return settle


def prepare_adopted(dev, recipe, patch):
    donor = dev.donor(recipe.donor)
    donor.check()
    _, _, header = recipes.enabled_configs(dev, donor)
    fresh = dev.work/"adopted.tmp"/recipe.stem
    shutil.rmtree(fresh, ignore_errors=True)
    build.generate(dev, recipe, donor, header, fresh)
    if patch:
        subprocess.run(["patch", "-s", "-p1", "--batch", "--fuzz=0", "-i", str(patch)], cwd=fresh, check=True)
    # Sync by content so unchanged files keep their timestamps.
    dest = dev.work/"trials/adopted"/recipe.stem
    for p in fresh.rglob("*"):
        if p.is_file():
            build.put(dest/p.relative_to(fresh), p.read_bytes())
    shutil.rmtree(fresh)
    return dict(stem=recipe.stem, donor="adopted", recipe=recipe, sources=recipe.sources, dest=dest)


def cmd_edit(dev, args):
    path = dev.work/"matrix.tsv"
    selected = dev.work/"selection/matrix.tsv"
    rows = [r for p in (path, selected) if p.is_file() for r in stock.read(p)]
    for stem in args.stem:
        choices = [r for r in rows if r["stem"] == stem and r["method"] and (not args.donor or r["donor"] == args.donor)]
        if not choices:
            raise ConfigError(f"no built candidate for {stem}. Run sweep, or see leads")
        c = choices[0]
        donor = dev.donor(c["donor"])
        found, header = recipes.discover(dev, donor, {stem})
        r = next((r for r in found if r.directory == c["directory"] and " ".join(r.sources) == c["sources"]), None)
        if r is None:
            raise ConfigError(f"stale sweep entry for {stem} in {donor.name}: recipe no longer matches. Re-run sweep")
        r.flags += c["repairs"].split()                   # options the sweep derived for this candidate
        tmp = dev.work/"seed"/stem
        shutil.rmtree(tmp, ignore_errors=True)
        build.generate(dev, r, donor, header, tmp)
        dest, new = build.seed_edit(dev, dict(stem=stem, dest=tmp, recipe=r))
        shutil.rmtree(tmp)
        print(f"{dest/'tree'} ({'from '+donor.name if new else 'already exists, kept'})")


def cmd_try(dev, args):
    root = dev.work/"edits"
    stems = args.stem or sorted(p.name for p in root.glob("*") if (p/"recipe.json").is_file())
    rows, parsed, _ = stock.inventory(dev)
    todo = targets(rows)
    base, layout = stock.symvers(dev)
    vendor, _ = stock.vendor_exports(rows, parsed, base)
    plans = []
    for stem in stems:
        if not (root/stem/"recipe.json").is_file():
            raise ConfigError(f"no edit for {stem}. Run: kr.py edit {stem}")
        r = recipes.Recipe(**json.loads((root/stem/"recipe.json").read_text()))
        plans.append(dict(stem=stem, donor=r.donor, recipe=r, sources=r.sources, dest=root/stem/"tree"))
    build.write_providers(dev, vendor, layout, stems)
    results = {}
    for p in build.run_all(dev, plans, args.jobs, retry=True):
        row = screen(dev, p, todo[p["stem"]]) if p["status"] == "built" else p
        results[p["stem"]] = row
        print(f"{p['stem']}: {row['status']} {row.get('hint', '')} sections {row.get('sections', 0)}/{row.get('total', 0)}"
              f" text {row.get('text_delta', 0):+d}\n  {row['detail']}")
        if row.get("debug"):
            print(f"  only debug text differs, if confirmed: {row['debug'][:1500]}")
        for f in [f for f in row.get("function_rows", []) if f["reason"] != "refs"][:args.top]:
            print(f"  {f['reason']:10} {f['section']} {f['function']} {f['stock']}/{f['trial']} {','.join(f['imm'])}")
        if row.get("hint") == "DATA-ONLY":
            for d in row.get("data_rows", [])[:args.top]:
                print(f"  data:{d['reason']:6} {d['section']} {d['symbol']} {d['stock']}/{d['trial']}")
    return results


def cmd_adopt(dev, args):
    args.jobs, args.top, failed = 4, 10, []
    for stem, row in cmd_try(dev, args).items():
        edit = dev.work/"edits"/stem
        if row["status"] != "match" and not (args.debug_only and row.get("debug")):
            failed.append(f"{stem} ({row['status']})")
            continue
        r = recipes.Recipe(**json.loads((edit/"recipe.json").read_text()))
        patch = build.edit_patch(edit)
        dev.modules.mkdir(exist_ok=True)
        if patch:
            (dev.modules/f"{stem}.patch").write_text(patch)
        else:
            (dev.modules/f"{stem}.patch").unlink(missing_ok=True)
        r.flags = [dev.freeze_flag(dev.donor(r.donor), f) for f in r.flags]
        ko = edit/"tree"/f"{stem}.ko"
        (dev.modules/f"{stem}.toml").write_text(build.recipe_text(r, f"{stem}.patch" if patch else "", build.digest(ko),
                                                                         row["debug"] if row["status"] != "match" else "", args.debug_only or "", dev=dev))
        print(f"adopted {stem}: modules/{stem}.toml" + (f" + {patch.count(chr(10))}-line patch" if patch else ", unmodified donor source"))
    if failed:
        raise SystemExit("not adopted, still open. Only a match or a pure debug-text difference counts: "+", ".join(failed))


LEGACY_COMMANDS = (
    "audit-controls", "audit-linked", "calibrate-arm", "capture-module-sources",
    "compare-corpus", "explain-filenames", "explain-inline", "explain-linked",
    "explain-module", "explain-module-order", "explain-order", "explain-registers",
    "explain-repeated", "link-trial", "probe-module", "recover-adc",
    "recover-policy", "recover-unit", "replay-policy", "review-inventory",
    "scan-policy", "snapshot-corpus", "source-trial", "verify-linked",
)


def cmd_legacy(args):
    if not args.subcommand:
        print("Legacy ARM32 recovery commands (also accepted at top level for compatibility):")
        for name in LEGACY_COMMANDS:
            print(f"  {name}")
        return
    if args.subcommand not in LEGACY_COMMANDS:
        raise ConfigError(f"unknown legacy command {args.subcommand}. Run `kr.py legacy` for the list")
    forwarded = ["-d", args.device]
    if args.series_trial:
        forwarded += ["--trial", args.series_trial]
    if args.traceback:
        forwarded.append("--traceback")
    forwarded += [args.subcommand, *args.args]
    main(forwarded)


def cmd_tool(args):
    from krlib import toolbox
    if args.name:
        return toolbox.run(args.device, args.name, args.args)
    for title, items in toolbox.categorized():
        print(f"\n[{title}]")
        for name, summary, _ in items:
            print(f"  {name:24} {summary}")


def cmd_explain_drift(dev, args):
    from krlib import source_drift
    with locked(dev):
        report, rows = source_drift.run(dev, args.run, args.trial, minimum=args.minimum, only=args.only, check=args.check)
    print(dict(report["scanned"]), dict(report["functions_by_difference"]))
    print("functions, of which nothing else differs, cause")
    for r in rows[:25]:
        print(f"{r['functions']:4} {r['only_cause']:4} {r['cause']:12} {r['source']}\n          {r['hint']}\n          {r['examples']}")


def cmd_scratch(dev, args):
    from krlib import experiments
    if not args.name:
        for name, title, result in experiments.scratch_list(dev):
            print(f"{name:28} {title}  =>  {result or 'no result written'}")
        return
    path = experiments.scratch(dev, args.name, args.title)
    print(path, flush=True)
    if args.run:
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parent), PYTHONDONTWRITEBYTECODE="1")
        raise SystemExit(subprocess.run([sys.executable, str(path), str(dev.file)], cwd=path.parent, env=env).returncode)


GATED = {"sweep": "module", "recover": "kernel", "recover-unit": "kernel", "recover-adc": "kernel",
         "recover-policy": "kernel", "source-trial": "kernel", "calibrate-arm": "kernel", "link-trial": "kernel",
         "probe-module": "kernel"}
GATED_TOOLS = {"source_versions": "kernel", "patch_series": "kernel"}


def gate(dev, args):
    """Stop work whose result depends on the compiler. Replays and narrow sweeps stay available."""
    scope = GATED.get(args.command)
    if args.command == "tool" and getattr(args, "name", None):
        from krlib import toolbox
        raw_name = args.name.replace("-", "_")
        tool_name = toolbox.FORMER.get(raw_name, raw_name)
        tool_args = list(getattr(args, "args", None) or ())
        if tool_name in GATED_TOOLS and not ({"-h", "--help", "--check"} & set(tool_args)):
            if tool_name != "patch_series" or (tool_args and tool_args[0] == "build"):
                scope = GATED_TOOLS[tool_name]
    if not scope or getattr(args, "check", False) or getattr(args, "only", None):
        return
    using = None
    if args.command == "link-trial":
        from krlib import linked
        stage = dev.raw.get("linked_trial", {}).get("compiler_stages", {}).get(args.run)
        spec = dev.raw.get("compiler_benchmark", {}).get(stage)
        using = toolchain.parse(spec["banner"]) if spec else toolchain.of_command(linked.settings(dev, args.run)[2])
    label = f"tool {args.name}" if args.command == "tool" else args.command
    toolchain.require(dev, label, scope, using)


def cmd_compiler_trial(dev, args):
    from krlib import linked
    out = linked.location(dev, args.run)/"out/kernel" if args.run else None
    with locked(dev):
        for path in args.compiler:
            report, row = toolchain.trial(dev, path, units=args.units, out=out, prefix=args.prefix)
            print(f"{report}: {len(row['units'])} files, {len(row['failed'])} failed")
            if row["failed"]:
                print("  first failure:", row["failed"][0]["error"][:200])
    want = toolchain.identify(dev)["kernel"]
    print(f"stock kernel: {want.label() if want else 'unknown'}")
    print(f"{'exact':>7} {'size':>7} {'base':>7}  compiler")
    for row in toolchain.ranking(dev):
        t, name = row["total"], toolchain.Compiler(**row["identity"]) if row["identity"] else None
        denom = t["functions"]
        if denom:
            stats = f"{t['exact']/denom:7.1%} {t['same_size']/denom:7.1%} {t['base_same_size']/denom:7.1%}"
        else:
            stats = f"{'n/a':>7} {'n/a':>7} {'n/a':>7}"
        print(f"{stats}  "
              f"{name.label() if name else 'unknown'}{'  = stock' if toolchain.same(want, name) else ''}  {row['compiler']}")


def cmd_leads(dev, args):
    """Source paths compiled into stock modules, then plain file names."""
    path = dev.reports/"targets.tsv"
    rows, _, _ = stock.inventory(dev)
    todo = targets(rows, args.only)
    if path.is_file() and not args.only:
        missing = {r["stem"] for r in stock.read(path) if r["status"] == "no-recipe"}
        todo = {k: v for k, v in todo.items() if k in missing}
    by_tail, by_stem = {}, {}
    for d in dev.donors:
        top = git(d.path, "rev-parse", "--show-toplevel")    # also see siblings outside a sparse checkout
        t_idx, s_idx = defaultdict(list), defaultdict(list)
        for f in git(top, "ls-tree", "-r", "--name-only", d.rev).splitlines():
            if not f.endswith(".c"):
                continue
            parts = f.split("/")
            for k in (1, 2, 3):
                if len(parts) >= k:
                    t_idx["/".join(parts[-k:])].append(f)
            s_idx[norm(Path(f).stem)].append(f)
        by_tail[d.name], by_stem[d.name] = t_idx, s_idx
    out = []
    for stem, copies in sorted(todo.items()):
        blob = (dev.stock/copies[0]["file"]).read_bytes()
        seen = {m.decode() for m in re.findall(rb"[\w./+-]*/[\w+-]+\.c(?=\0)", blob)}
        tails = {"/".join([p for p in s.split("/") if p not in ("", ".", "..")][-3:]) for s in seen}
        hits = []
        nstem = norm(stem)
        for donor in by_tail:
            t_idx, s_idx = by_tail[donor], by_stem[donor]
            exact = sorted({f for t in tails for f in t_idx.get(t, ())})
            named = s_idx.get(nstem, [])
            if exact or named:
                hits.append(dict(stem=stem, donor=donor, evidence="embedded-path" if exact else "filename",
                                 matched=len(exact), embedded=len(tails), source=" ".join((exact or named)[:6])))
        out += sorted(hits, key=lambda h: -h["matched"]) or [dict(stem=stem, donor="-", evidence="none", matched=0,
                                                                  embedded=len(tails), source=" ".join(sorted(tails)[:3]))]
    stock.write(dev.reports/"leads.tsv", out, "stem donor evidence matched embedded source".split())
    count = Counter({s: e for s, e in ((r["stem"], r["evidence"]) for r in reversed(out))}.values())
    if getattr(args, "json", False):
        print(json.dumps(dict(modules=len(todo), counts=dict(count), leads=out), indent=1))
    else:
        print(f"{dev.reports/'leads.tsv'}: {len(todo)} modules, {dict(count)}")


def cmd_compare(dev, args):
    if getattr(args, "show", None):
        from krlib.elfmod import diff_function
        try:
            diff = diff_function(args.stock, args.trial, args.show)
        except (ValueError, RuntimeError) as exc:
            raise ConfigError(str(exc)) from exc
        if diff:
            print(diff)
            raise SystemExit(1)
        print(f"{args.show}: identical")
        return
    row = compare(args.stock, args.trial)
    if args.json:
        print(json.dumps(row, indent=1))
    else:
        print(row["status"], row["hint"], f"sections {row['sections']}/{row['total']}")
        print(" ", row["detail"])
        for f in row.get("function_rows", [])[:20]:
            print(f"  {f['reason']:10} {f['section']} {f['function']} {f['stock']}/{f['trial']} {','.join(f['imm'])}")
        if row.get("hint") == "DATA-ONLY":
            for d in row.get("data_rows", [])[:20]:
                print(f"  data:{d['reason']:6} {d['section']} {d['symbol']} {d['stock']}/{d['trial']}")
    raise SystemExit(row["status"] != "match")


def write_status(dev):
    """Counts come from the reports, so the document cannot drift from them."""
    rows = stock.read(dev.reports/"targets.tsv")
    count = Counter(r["status"] for r in rows)
    keep = adopted(dev)
    text = [f"# {dev.name}: module rebuild status", "",
            "Generated by `kr.py sweep`. Do not edit or copy these numbers by hand.", "",
            "| Best result per module | Modules | Seen running |", "| --- | ---: | ---: |"]
    for s in STATUSES:
        if count[s]:
            text.append(f"| {s} | {count[s]} | {sum(r['status'] == s and r['loaded'] == '1' for r in rows)} |")
    text += [f"| **total** | **{len(rows)}** | **{sum(r['loaded'] == '1' for r in rows)}** |", ""]
    # The goal is an empty list, so show every open module.
    confirmed = [r for r in rows if r["status"] != "match" and r["donor"] == "adopted" and finished(r, keep[r["stem"]][2])]
    left = [r for r in rows if r["status"] != "match" and r not in confirmed]
    text += [f"**{len(left)} of {len(rows)} modules are still open.** {len(rows)-len(left)} are finished, "
             f"{len(confirmed)} of them with a confirmed debug-text difference. "
             f"{sum(r['status'] == 'match' and r['stem'] not in keep for r in rows)} matches are not adopted yet.",
             "", "## Open modules", "",
             "| Module | Status | Hint | Consumers | Changed functions | Donor | Notes |", "| --- | --- | --- | ---: | ---: | --- | --- |"]
    for r in left:
        note = f"[notes](notes/{r['stem']}.md)" if (dev.root/f"notes/{r['stem']}.md").is_file() else "-"
        text.append(f"| {r['stem']} | {r['status']} | {r['hint'] or '-'} | {r['consumers']} | {r['changed'] or '-'} | {r['donor']} | {note} |")
    boot = dev.raw.get("boot_test", {})
    text += ["", "## Hardware", "", f"Last boot test: {boot.get('result', '**never booted**')}"
             + (f" ({boot['date']})" if boot.get("date") else "") + ". A match is a static result."]
    (dev.root/"STATUS.md").write_text("\n".join(text)+"\n", encoding="utf-8")
    return dict(device=dev.name, total=len(rows), open_count=len(left), finished_count=len(rows)-len(left),
                counts={s: count[s] for s in STATUSES if count[s]},
                hardware=boot.get("result", "never booted"),
                open=[dict(stem=r["stem"], status=r["status"], hint=r["hint"], donor=r["donor"]) for r in left])


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-d", "--device", default="device.toml", help="device.toml path")
    p.add_argument("--trial", dest="series_trial", metavar="NAME", help="use this trial of `tool patch_series` as the base kernel")
    p.add_argument("--traceback", action="store_true", help="show full Python tracebacks on errors")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("init", help="scaffold device.toml from an extracted firmware directory")
    s.add_argument("source", type=Path, help="directory containing extracted stock kernel and/or .ko modules")
    s.add_argument("--name", help="device display name (default: folder name)")
    s.add_argument("--work", default="work", help="work directory path (default: work)")
    s.add_argument("--force", action="store_true", help="overwrite an existing device.toml")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser("legacy", help="list or run legacy ARM32 recovery commands")
    s.add_argument("subcommand", nargs="?")
    s.add_argument("args", nargs=argparse.REMAINDER)
    sub.add_parser("import-ota").add_argument("archive", type=Path)
    s = sub.add_parser("capture-module-sources")
    s.add_argument("name", help="module trial in device.toml")
    s.add_argument("directory", type=Path, help="external build containing .tmp_versions")
    s.add_argument("stem", help="Kbuild output name without .ko")
    s.add_argument("--check", action="store_true")
    for cmd in ("snapshot-corpus", "compare-corpus"):
        s = sub.add_parser(cmd)
        s.add_argument("run")
        s.add_argument("name")
        if cmd == "compare-corpus":
            s.add_argument("--check", action="store_true")
    s = sub.add_parser("profile-corpus")
    s.add_argument("run", help="linked build to compare with the stock images")
    s.add_argument("--stage", help="separate profile label under WORK/corpus-staging/RUN")
    s.add_argument("--reconcile", help="require every candidate from this scout checkpoint in the staged census")
    s.add_argument("--check", action="store_true", help="recompute and verify the saved profile and explorer")
    for cmd in ("explain-registers", "explain-inline", "explain-repeated", "probe-module"):
        s = sub.add_parser(cmd)
        s.add_argument("run")
        s.add_argument("trial")
        s.add_argument("--check", action="store_true")
    s = sub.add_parser("review-inventory")
    s.add_argument("run")
    s.add_argument("trial")
    for cmd in ("recover-unit", "recover-adc"):
        s = sub.add_parser(cmd)
        s.add_argument("name")
        s.add_argument("--check", action="store_true")
        if cmd == "recover-unit":
            s.add_argument("--preview", action="store_true",
                           help="verify under reports/unit-probes before adding the unit to the next profile")
    s = sub.add_parser("scan-policy")
    s.add_argument("--check", action="store_true")
    s = sub.add_parser("replay-policy")
    s.add_argument("name")
    s.add_argument("--check", action="store_true")
    s = sub.add_parser("recover-policy")
    s.add_argument("name")
    s.add_argument("--check", action="store_true")
    s = sub.add_parser("explain-order")
    s.add_argument("run")
    s.add_argument("--check", action="store_true")
    s = sub.add_parser("explain-module-order")
    s.add_argument("run")
    s.add_argument("--checkpoint")
    s.add_argument("--check", action="store_true")
    s = sub.add_parser("explain-filenames")
    s.add_argument("run")
    s.add_argument("alternate")
    s.add_argument("--check", action="store_true")
    s = sub.add_parser("explain-module")
    s.add_argument("run")
    s.add_argument("stem", help="internal module name from modules.tsv")
    s.add_argument("symbol")
    s.add_argument("--check", action="store_true")
    s = sub.add_parser("link-trial")
    s.add_argument("run", help="new trial directory name under work/linked")
    s.add_argument("-j", "--jobs", type=int, default=4)
    s = sub.add_parser("verify-linked")
    s.add_argument("run")
    s.add_argument("name")
    s.add_argument("--check", action="store_true")
    s = sub.add_parser("source-trial")
    s.add_argument("name")
    s.add_argument("--explain", action="store_true", help="analyze store order and local branch differences")
    s.add_argument("--check", action="store_true")
    s.add_argument("--require-all", action="store_true")
    s = sub.add_parser("audit-controls")
    s.add_argument("run")
    s.add_argument("--check", action="store_true")
    s = sub.add_parser("explain-linked")
    s.add_argument("run")
    s.add_argument("--check", action="store_true")
    s = sub.add_parser("audit-linked")
    s.add_argument("run")
    s.add_argument("--check", action="store_true")
    s.add_argument("--preserve-imports", metavar="EARLIER_RUN",
                   help="replay an earlier audit and fail if imported coverage or matches are lost")
    sub.add_parser("calibrate-arm").add_argument("--check", action="store_true",
                                                  help="reproduce the donor comparison without modifying it")
    s = sub.add_parser("recover")
    s.add_argument("--join-scheduling", action="store_true",
                   help="recheck the baseline and try shared success paths with the pinned A32 compiler")
    s.add_argument("name", nargs="?", help="driver group from [drivers.NAME]")
    s.add_argument("--discover", action="store_true", help="discover sysfs callbacks without a driver group")
    s.add_argument("--missing-from", type=Path, metavar="IMAGE", help="recover stock text names absent in a donor build")
    s.add_argument("--check", action="store_true", help="replay against saved results without updating them")
    s.add_argument("--require-all", action="store_true", help="exit 1 if any selected function is open")
    s = sub.add_parser("driver")
    s.add_argument("name", help="driver group from [drivers.NAME]")
    s.add_argument("--object", type=Path, help="compare functions in an isolated ARM ELF object")
    s.add_argument("--only", action="append", help="narrow object comparison to symbol glob, repeatable")
    s = sub.add_parser("builtins")
    s.add_argument("--trial", type=Path, help="rebuilt ARM Image, zImage or boot.img")
    s.add_argument("--only", action="append", help="symbol glob, repeatable")
    s.add_argument("--donor", action="append", default=[], help="search a pinned donor for symbol references")
    s = sub.add_parser("builtin-edit")
    s.add_argument("donor")
    s.add_argument("file", nargs="+")
    s.add_argument("--new", action="store_true", help="start files absent from the donor")
    s = sub.add_parser("compare-kernel")
    s.add_argument("stock", type=Path)
    s.add_argument("trial", type=Path)
    sub.add_parser("facts")
    s = sub.add_parser("next")
    s.add_argument("run", nargs="?", help="census to read, default the latest")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser("tool", help="run any standalone krlib tool, or list them")
    s.add_argument("name", nargs="?")
    s.add_argument("args", nargs=argparse.REMAINDER)
    s = sub.add_parser("explain-drift", help="find causes shared by several open functions in one source file")
    s.add_argument("run")
    s.add_argument("--trial", help="linked build to compare, default the primary run")
    s.add_argument("--minimum", type=int, default=3)
    s.add_argument("--only", default="", help="part of a source path")
    s.add_argument("--check", action="store_true")
    s = sub.add_parser("split-config", help="move experiment recipes from device.toml to experiments/")
    s.add_argument("--apply", action="store_true")
    s = sub.add_parser("scratch", help="create, list or run a one-off investigation script")
    s.add_argument("name", nargs="?")
    s.add_argument("--title", default="")
    s.add_argument("--run", action="store_true")
    sub.add_parser("doctor").add_argument("--json", action="store_true")
    s = sub.add_parser("compiler-trial")
    s.add_argument("compiler", nargs="*", type=Path, help="candidate clang or its sandbox launcher. Omit to show the ranking")
    s.add_argument("--run", help="take the sample from a linked trial instead of the base build")
    s.add_argument("--units", type=int, default=12, help="number of C files to sample")
    s.add_argument("--prefix", help="folder with the assembler, replaces the recorded --prefix")
    s = sub.add_parser("leads")
    s.add_argument("--only", action="append")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser("sweep")
    s.add_argument("--only", action="append", help="module name or glob, repeatable")
    s.add_argument("--donor", action="append")
    s.add_argument("--include-adopted", action="store_true", help="also try donors for adopted modules")
    s.add_argument("--retry", action="store_true", help="forget cached failures and derived options")
    s.add_argument("--dry-run", action="store_true", help="report donor recipe coverage without compiling")
    s.add_argument("--json", action="store_true", help="emit JSON summary (with --dry-run)")
    s.add_argument("--rounds", type=int, default=3, help="automatic repair attempts per module, 0 disables")
    s.add_argument("-j", "--jobs", type=int, default=max(1, (os.cpu_count() or 4)*3//4))
    s = sub.add_parser("edit")
    s.add_argument("stem", nargs="+")
    s.add_argument("--donor")
    s = sub.add_parser("try")
    s.add_argument("stem", nargs="*")
    s.add_argument("-j", "--jobs", type=int, default=8)
    s.add_argument("--top", type=int, default=10)
    s = sub.add_parser("adopt")
    s.add_argument("stem", nargs="+")
    s.add_argument("--debug-only", metavar="REASON", help="adopt if only debug text differs. Say how each listed constant was "
                   "confirmed to be a line number. Refused if anything else differs")
    s = sub.add_parser("compare")
    s.add_argument("stock", type=Path)
    s.add_argument("trial", type=Path)
    s.add_argument("--json", action="store_true")
    s.add_argument("--show", metavar="FUNCTION", help="print a relocation-annotated disassembly diff for one function")
    sub.add_parser("status").add_argument("--json", action="store_true")
    release.cli(sub)
    args = p.parse_args(argv)
    if args.series_trial:
        os.environ["KR_TRIAL"] = args.series_trial         # standalone tools load the device themselves
    try:
        if args.command == "init":
            from krlib import init_device
            info = init_device.scaffold(args.device, args.source, name=args.name, work=args.work, force=args.force)
            if args.json:
                print(json.dumps(info, indent=1))
            else:
                print(f"Wrote {info['device_file']} (arch={info['arch']}, modules={info['module_count']}, "
                      f"kernel={'found' if info['kernel'] else 'none'})")
                print(f"Next: kr.py -d {info['device_file']} facts")
            return
        if args.command == "legacy":
            return cmd_legacy(args)
        if args.command == "compare-kernel":
            result = image.compare(args.stock, args.trial)
            print(json.dumps(result, indent=2))
            raise SystemExit(int(result["status"] != "match"))
        if args.command == "tool":
            from krlib import toolbox
            if toolbox.standalone(args.name, args.args):   # the list and the help also serve a new user
                return cmd_tool(args)
        dev = None if args.command == "compare" else Device(args.device)
        if dev:
            gate(dev, args)
        if args.command == "next":
            from krlib import next_step
            if args.json:
                items = [dict(title=t, details=d) for t, d in next_step.steps(dev, args.run)]
                print(json.dumps(dict(device=dev.name, steps=items), indent=1))
                return
            return next_step.show(dev, args.run)
        if args.command == "tool":
            return cmd_tool(args)
        if args.command == "explain-drift":
            return cmd_explain_drift(dev, args)
        if args.command == "split-config":
            from krlib import experiments
            groups, before, after = experiments.migrate(dev, args.apply)
            print(", ".join(f"{g} {n}" for g, n in groups.items()) or "nothing to move")
            print(f"device.toml {before:,} -> {after:,} characters"+("" if args.apply else ". Nothing written, add --apply"))
            return
        if args.command == "scratch":
            return cmd_scratch(dev, args)
        if args.command == "compiler-trial":
            return cmd_compiler_trial(dev, args)
        if args.command == "capture-module-sources":
            from krlib import corpus_modules
            with locked(dev):
                print(corpus_modules.capture_manifest(dev, args.name, args.directory, args.stem, args.check))
            return
        if args.command == "explain-module-order":
            from krlib import module_order
            with locked(dev):
                print(module_order.run(dev, args.run, args.check, args.checkpoint)["groups"])
            return
        if args.command == "probe-module":
            from krlib import module_probe
            with locked(dev):
                result = module_probe.run(dev, args.run, args.trial, args.check)
                print("Additional agreements", len(result["gains"]), "losses", len(result["losses"]))
            return
        if args.command == "explain-repeated":
            from krlib import corpus_repeated
            with locked(dev):
                report = corpus_repeated.follow(dev, args.run, args.trial, args.check)
                print("Verified seed bodies and callback additions by round", report["rounds"])
            return
        if args.command == "explain-inline":
            from krlib import inline_paths
            with locked(dev):
                results = inline_paths.run(dev, args.run, args.trial, args.check)
                print({name: r["status"] for name, r in results.items()})
            return
        if args.command == "explain-registers":
            from krlib import corpus_registers
            with locked(dev):
                result = corpus_registers.run(dev, args.run, args.trial, args.check)
                print(result["reproduced"], "of", result["candidates"], "register hypotheses reproduced,",
                      result["regressions"], "direct stock matches lost in probes")
            return
        if args.command == "review-inventory":
            from krlib import corpus_branches
            with locked(dev):
                changed, digest = corpus_branches.review(dev, args.run, args.trial)
                for path in changed:
                    print(path)
                print(len(changed), "units changed counts,", args.trial, digest)
            return
        if args.command in ("recover-unit", "recover-adc"):
            from krlib import adc_recovery, unit_recovery
            recovery = adc_recovery if args.command == "recover-adc" else unit_recovery
            with locked(dev):
                options = {"preview": args.preview} if args.command == "recover-unit" else {}
                result = recovery.run(dev, args.name, args.check, **options)
                print("Stock agreements added to the source file",
                      result["kernel_trial"]["bindings"]["gained"])
                if sections := result["kernel_trial"].get("sections"):
                    print("Additional function-section agreements", sections["added"])
            return
        if args.command == "scan-policy":
            from krlib import policy_attr
            with locked(dev):
                result = policy_attr.scan(dev, args.check)
                print("Policy candidates", sorted(result["candidates"]), "other pairs", len(result["pending"]))
            return
        if args.command == "replay-policy":
            from krlib import policy_replay
            with locked(dev):
                result = policy_replay.run(dev, args.name, args.check)
                print(len(result["traces"]), "matching policy callback traces with modeled sscanf")
            return
        if args.command == "recover-policy":
            from krlib import policy_attr
            with locked(dev):
                result = policy_attr.run(dev, args.name, args.check)
                print(", ".join(sorted(result["functions"])), "verified with",
                      len(result["preserved_direct"]), "donor agreements preserved")
            return
        if args.command == "explain-order":
            from krlib import corpus_order
            with locked(dev):
                report = corpus_order.run(dev, args.run, args.check)
                print(report["findings"], "open instruction-order leads among", report["candidates"])
            return
        if args.command == "explain-filenames":
            from krlib import corpus_diagnostics
            with locked(dev):
                result = corpus_diagnostics.run(dev, args.run, args.alternate, args.check)
                print(result["explained"], "existing gains reproduced by changing only the filename")
            return
        if args.command == "explain-module":
            from krlib import module_context
            with locked(dev):
                print(module_context.run(dev, args.run, args.stem, args.symbol, args.check))
            return
        if args.command in ("snapshot-corpus", "compare-corpus"):
            from krlib import corpus_delta
            with locked(dev):
                if args.command == "snapshot-corpus":
                    print(corpus_delta.checkpoint(dev, args.run, args.name))
                else:
                    print(corpus_delta.compare(dev, args.run, args.name, args.check))
            return
        if args.command == "profile-corpus":
            from krlib import corpus_profile, corpus_view
            from krlib.workspace import identifier
            run = identifier(args.run)
            folder = dev.reports/"corpus"/run
            if args.reconcile and not args.stage:
                raise ConfigError("use --stage with --reconcile to protect the published inventory")
            with locked(dev):
                if args.stage:
                    folder = dev.work/"corpus-staging"/run/identifier(args.stage)
                    if not folder.resolve().is_relative_to(dev.work.resolve()):
                        raise ConfigError("stage outside the device work area")
                    if not args.check:
                        if folder.exists():
                            raise ConfigError("stage label already used, choose a new label or use --check")
                        folder.mkdir(parents=True)
                if args.reconcile:
                    from krlib import scout_queue, scout_reconcile
                    scout_queue.run(dev, run, args.reconcile, check=True)
                summary = corpus_profile.run(dev, run, check=args.check, destination=folder)
                path = corpus_view.write(folder, dev.name, run, args.check)
                if args.reconcile:
                    print(scout_reconcile.run(dev, run, args.reconcile, folder, args.check)["counts"])
                counts = summary["overall"]
                print(f"{counts['verified']:,} verified of {counts['total']:,} named locations, "
                      f"{counts['remaining']:,} open, {summary['absent_candidates']:,} stock-only leads")
                print(path)
            return
        if args.command == "explain-linked":
            from krlib import arm_differences
            with locked(dev):
                arm_differences.explain(dev, args.run, args.check)
            return
        if args.command == "audit-controls":
            from krlib import control_audit
            with locked(dev):
                control_audit.audit(dev, args.run, args.check)
            return
        if args.command == "audit-linked":
            from krlib import linked, link_audit
            with locked(dev):
                if args.preserve_imports:
                    if args.preserve_imports == args.run:
                        raise ConfigError("choose two different linked runs")
                    previous = link_audit.audit(dev, args.preserve_imports, check=True)
                result = link_audit.audit(dev, args.run, args.check)
                if args.preserve_imports:
                    changes = linked.import_delta(previous, result)
                    print(json.dumps(changes, sort_keys=True, indent=2))
                    if any(row["lost"] or row["dropped"] for row in changes.values()):
                        raise SystemExit(1)
            return
        if args.command == "verify-linked":
            from krlib import linked
            with locked(dev):
                linked.verify(dev, args.run, args.name, args.check)
            return
        if args.command == "link-trial":
            from krlib import linked
            with locked(dev):
                linked.trial(dev, args.run, args.jobs)
            return
        if args.command == "source-trial":
            from krlib import source_trial
            with locked(dev):
                report = source_trial.run(dev, args.name, args.check)
                if args.explain:
                    from krlib import arm_differences
                    arm_differences.explain_source(dev, args.name, report, args.check)
                if args.require_all and (report["open"] or report["open_tables"] or report["missing_imports"]):
                    raise SystemExit(1)
            return
        if args.command == "calibrate-arm":
            from krlib import calibration
            with locked(dev):
                calibration.run(dev, args.check)
            return
        if args.command == "recover":
            from krlib import recover
            if sum(map(bool, (args.name, args.discover, args.missing_from))) != 1:
                raise ConfigError("choose one driver name, --discover or --missing-from IMAGE")
            with locked(dev):
                if args.join_scheduling:
                    if not args.name:
                        raise ConfigError("join scheduling requires a named supply driver")
                    from krlib import supply_join
                    report = supply_join.run(dev, args.name, args.check)
                elif dev.raw.get("drivers", {}).get(args.name, {}).get("kernel_family") == "sysfs-boolean":
                    from krlib import arm_boolean
                    report = arm_boolean.run(dev, args.name, args.check)
                else:
                    report = recover.recover(dev, args.name, args.discover, args.missing_from, args.check)
                if args.require_all and (report["open"] or report["replay_open"] or report.get("kernel_trial", {}).get("open")):
                    raise SystemExit(1)
            return
        if args.command == "driver":
            from krlib import driver
            with locked(dev):
                return driver.collect(dev, args.name, args.object, args.only)
        if args.command == "builtins":
            with locked(dev):
                result = builtins.inventory(dev, args.trial, args.only, donors=args.donor)
                release.report(dev, "builtins", result)
                print(dict(result["counts"]))
                if args.trial and result["counts"].keys() != {"identical"}:
                    raise SystemExit(1)
            return
        if args.command == "builtin-edit":
            return builtins.edit(dev, dev.donor(args.donor), args.file, args.new)
        if args.command == "import-ota":
            with locked(dev):
                print(ota.capture(dev, args.archive))
            return cmd_facts(dev, args)
        if args.command in ("doctor", "sweep", "edit", "try", "adopt"):
            required = [dev.base/"Makefile", dev.out/".config"]
            if args.command != "doctor":
                required.append(dev.out/"Module.symvers")
            for path in required:
                if not path.is_file():
                    raise ConfigError(f"{path} is missing. Build the base kernel with its modules first, see [base] in {dev.file.name}")
        if args.command in ("native", "layout", "placement", "dependencies", "assemble", "manifest", "release-check"):
            for path in [dev.base, *(d.path for d in dev.donors)]:
                if any(dest.resolve().is_relative_to(path.resolve()) for dest in (dev.work, dev.reports)):
                    raise ConfigError("keep work and reports outside donor projects")
            with locked(dev):
                release.dispatch(dev, args)
        elif args.command == "status":
            summary = write_status(dev)
            if getattr(args, "json", False):
                print(json.dumps(summary, indent=1))
        else:
            globals()["cmd_"+args.command](dev, args)
    except ConfigError as e:
        if getattr(args, "traceback", False):
            raise
        raise SystemExit(f"kr: {e}")
    except FileNotFoundError as e:
        if getattr(args, "traceback", False):
            raise
        raise SystemExit(f"kr: {e.filename} not found. Check the paths in device.toml, or run the earlier step that creates it")


if __name__ == "__main__":
    main()

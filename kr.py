#!/usr/bin/env python3
"""kr: rebuild a device's vendor kernel modules from donor source, by evidence.

  facts     inventory the stock modules and kernel image
  doctor    check that the base kernel is good enough to start (gate 1)
  leads     find source files for modules no donor rule covers
  sweep     build every module from every donor, compare, rank
  edit      make a private editable copy of the best candidate
  try       rebuild one or all edits and compare (seconds)
  adopt     record a matching build as recipe + patch in modules/
  compare   compare any two .ko files
  native    build a pinned donor workspace in a disposable checkout
  layout    inventory native donor workspaces, build labels and shipped inputs
  placement resolve native project and package ownership
  dependencies check module providers and record build labels
  assemble  create independent local release projects
  manifest  pin clean local projects in an Android repo manifest
  release-check verify a fresh checkout, native build and stock comparisons
  status    regenerate STATUS.md from the last sweep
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
from krlib import build, recipes, repair, stock, release                       # noqa: E402
from krlib.config import ConfigError, Device, git, norm       # noqa: E402
from krlib.elfmod import compare                              # noqa: E402

COMPARATOR = sha256((HERE/"krlib/elfmod.py").read_bytes()).hexdigest()    # as loaded, not as edited later
STATUSES = ("match", "meta-diff", "abi-diff", "code-diff", "invalid-elf", "build-failed", "no-recipe")
TARGETS = ("stem status hint donor loaded consumers sections total changed functions imports exports versions "
           "text_delta matching method directory sources repairs debug detail").split()
FUNCTIONS = "stem donor section function reason stock trial imm".split()


@contextmanager
def locked(dev):
    import fcntl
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
    facts = dict(device=dev.name)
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
    (dev.reports/"facts.json").write_text(json.dumps(facts, indent=1)+"\n")
    print(json.dumps(facts, indent=1))
    if facts.get("source_commit"):
        print(f"\nFind the base source by commit {facts['source_commit']} before looking at version tags.")


def cmd_doctor(dev, args):
    bad = []

    def check(ok, text, fix=""):
        print(("ok    " if ok else "FAIL  ")+text+("" if ok or not fix else f"\n      -> {fix}"))
        if not ok:
            bad.append(text)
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
    want = dev.stock_config
    if not want and (dev.reports/"stock.config").is_file():
        want = dev.reports/"stock.config"
    if want:
        def options(path):
            return set(re.findall(r"^(?:CONFIG_\w+=.*|# CONFIG_\w+ is not set)$", path.read_text().replace("\r", ""), re.M))
        a, b = options(want), options(dev.out/".config")
        drift = sorted(a ^ b)
        check(not drift, f"kernel config equals stock ({len(a)} lines)",
              f"{len(drift)} lines differ, e.g. {drift[:3]}. Usually a different compiler or missing host tool")
    if dev.stock_kernel:
        facts, _ = stock.kernel_facts(dev.stock_kernel)
        header = dev.out/"include/generated/compile.h"
        text = (dev.out/".config").read_text()+(header.read_text() if header.is_file() else "")
        m = re.search(r'CONFIG_CC_VERSION_TEXT="(.*)"', text) or re.search(r'LINUX_COMPILER "(.*)"', text)
        built = m[1] if m else "unknown"
        version = re.search(r"[\d.]{3,}", facts.get("compiler", ""))
        check(bool(version) and version[0] in built, f"compiler matches stock banner: {facts.get('compiler', '?')}",
              f"base was built with {built}")
    rows, parsed, _ = stock.inventory(dev)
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
        print(f"note  {counts['other', 'unresolved']} unresolved imports in modules not seen running")
    if clash:
        print(f"note  {len(clash)} symbols have several owners and are left out of links: {clash[:4]}")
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
        r = next(r for r in found if r.directory == c["directory"] and " ".join(r.sources) == c["sources"])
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


def cmd_leads(dev, args):
    """Source paths compiled into stock modules, then plain file names."""
    path = dev.reports/"targets.tsv"
    rows, _, _ = stock.inventory(dev)
    todo = targets(rows, args.only)
    if path.is_file() and not args.only:
        missing = {r["stem"] for r in stock.read(path) if r["status"] == "no-recipe"}
        todo = {k: v for k, v in todo.items() if k in missing}
    trees = {}
    for d in dev.donors:
        top = git(d.path, "rev-parse", "--show-toplevel")    # also see siblings outside a sparse checkout
        trees[d.name] = [f for f in git(top, "ls-tree", "-r", "--name-only", d.rev).splitlines() if f.endswith(".c")]
    out = []
    for stem, copies in sorted(todo.items()):
        blob = (dev.stock/copies[0]["file"]).read_bytes()
        seen = {m.decode() for m in re.findall(rb"[\w./+-]*/[\w+-]+\.c(?=\0)", blob)}
        tails = {"/".join([p for p in s.split("/") if p not in ("", ".", "..")][-3:]) for s in seen}
        hits = []
        for donor, files in trees.items():
            exact = [f for f in files if any(("/"+f).endswith("/"+t) for t in tails)]
            named = [f for f in files if norm(Path(f).stem) == norm(stem)]
            if exact or named:
                hits.append(dict(stem=stem, donor=donor, evidence="embedded-path" if exact else "filename",
                                 matched=len(exact), embedded=len(tails), source=" ".join((exact or named)[:6])))
        out += sorted(hits, key=lambda h: -h["matched"]) or [dict(stem=stem, donor="-", evidence="none", matched=0,
                                                                  embedded=len(tails), source=" ".join(sorted(tails)[:3]))]
    stock.write(dev.reports/"leads.tsv", out, "stem donor evidence matched embedded source".split())
    count = Counter({s: e for s, e in ((r["stem"], r["evidence"]) for r in reversed(out))}.values())
    print(f"{dev.reports/'leads.tsv'}: {len(todo)} modules, {dict(count)}")


def cmd_compare(dev, args):
    row = compare(args.stock, args.trial)
    if args.json:
        print(json.dumps(row, indent=1))
    else:
        print(row["status"], row["hint"], f"sections {row['sections']}/{row['total']}")
        print(" ", row["detail"])
        for f in row.get("function_rows", [])[:20]:
            print(f"  {f['reason']:10} {f['section']} {f['function']} {f['stock']}/{f['trial']} {','.join(f['imm'])}")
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


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-d", "--device", default="device.toml", help="device.toml path")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("facts")
    sub.add_parser("doctor")
    s = sub.add_parser("leads")
    s.add_argument("--only", action="append")
    s = sub.add_parser("sweep")
    s.add_argument("--only", action="append", help="module name or glob, repeatable")
    s.add_argument("--donor", action="append")
    s.add_argument("--include-adopted", action="store_true", help="also try donors for adopted modules")
    s.add_argument("--retry", action="store_true", help="forget cached failures and derived options")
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
    sub.add_parser("status")
    release.cli(sub)
    args = p.parse_args()
    try:
        dev = None if args.command == "compare" else Device(args.device)
        if args.command in ("doctor", "sweep", "edit", "try", "adopt"):
            for path in (dev.base/"Makefile", dev.out/".config", dev.out/"Module.symvers"):
                if not path.is_file():
                    raise ConfigError(f"{path} is missing. Build the base kernel with its modules first, see [base] in {dev.file.name}")
        if args.command in ("native", "layout", "placement", "dependencies", "assemble", "manifest", "release-check"):
            for path in [dev.base, *(d.path for d in dev.donors)]:
                if any(dest.resolve().is_relative_to(path.resolve()) for dest in (dev.work, dev.reports)):
                    raise ConfigError("keep work and reports outside donor projects")
            with locked(dev):
                release.dispatch(dev, args)
        elif args.command == "status":
            write_status(dev)
        else:
            globals()["cmd_"+args.command](dev, args)
    except (ConfigError, KeyError, ValueError, SyntaxError) as e:
        raise SystemExit(f"kr: {e}")
    except FileNotFoundError as e:
        raise SystemExit(f"kr: {e.filename} not found. Check the paths in device.toml, or run the earlier step that creates it")


if __name__ == "__main__":
    main()

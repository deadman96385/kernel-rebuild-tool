"""Immutable census checkpoints and location-level changes across recovery passes."""
from collections import Counter
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import tempfile

from .corpus_profile import LEVELS, checked_file, require, save, tsv
from .workspace import identifier


IDENTITY = "scope image section offset size symbol aliases".split()
FILES = ("summary.json", "functions.tsv")


def basis(dev, run, checkpoint=None):
    """Select a census and keep derived historical reports separate from live ones."""
    root = dev.reports/"corpus"/identifier(run)
    if checkpoint is None:
        return root, root
    snapshot = dev.work/"corpus-snapshots"/run/identifier(checkpoint)
    return snapshot, root/"scouts"/checkpoint


def attachment(dev, run, checkpoint, summary, name, check):
    """Before promotion retain a large optional input by its checkpoint digest."""
    import shutil
    digest = summary["reports"][name]
    require(Path(name).name == name and len(digest) == 64 and
            all(c in "0123456789abcdef" for c in digest), "invalid attachment")
    path = dev.reports/"corpus"/identifier(run)/name
    if checkpoint is not None:
        dest = dev.work/"corpus-inputs"/run/digest
        if not check and not dest.exists():
            checked_file(path, digest)
            dest.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
                copy = Path(tmp)/"input"
                shutil.copyfile(path, copy)
                checked_file(copy, digest)
                copy.rename(dest)
        path = dest
    checked_file(path, digest)
    return path


def read(folder):
    raw = {name: (folder/name).read_bytes() for name in FILES}
    report = json.loads(raw["summary.json"])
    require(sha256(raw["functions.tsv"]).hexdigest() == report["reports"]["functions.tsv"],
            "function inventory does not match its summary")
    rows = {}
    for row in csv.DictReader(io.StringIO(raw["functions.tsv"].decode()), delimiter="\t"):
        site = tuple(row[k] for k in IDENTITY[:4])
        require(site not in rows, f"duplicate stock location {site}")
        rows[site] = row
    require(len(rows) == report["overall"]["total"] and
            sum(r["status"] in LEVELS for r in rows.values()) == report["overall"]["verified"],
            "summary totals do not reconcile")
    return raw, report, rows


def checkpoint(dev, run, name, folder=None):
    root = dev.work/"corpus-snapshots"/identifier(run)
    dest = root/identifier(name)
    raw, report, _ = read(folder or dev.reports/"corpus"/run)
    require(report["run"] == run and report["device"] == dev.name, "wrong census for checkpoint")
    root.mkdir(exist_ok=True, parents=True)
    if dest.exists():
        require(all((dest/f).read_bytes() == raw[f] for f in FILES), "checkpoint label already used")
    else:
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            stage = Path(tmp)/"checkpoint"
            stage.mkdir()
            for f, contents in raw.items():
                (stage/f).write_bytes(contents)
            stage.rename(dest)
    return dest


def changes(old, new):
    require(old.keys() == new.keys(), "stock locations differ")
    rows = []
    for site, row in new.items():
        prior = old[site]
        require(all(row[k] == prior[k] for k in IDENTITY), f"changed stock identity {site}")
        before, after = prior["status"], row["status"]
        if before in LEVELS:
            require(after in LEVELS and LEVELS.index(after) >= LEVELS.index(before),
                    f"lost verification for {site} {row['symbol']}")
        if after not in LEVELS or before == after:
            continue
        kind = "upgrade" if before in LEVELS else "new"
        methods = sorted(set(row["evidence"].split("|"))-set(prior["evidence"].split("|")))
        rows.append(dict(**{k: row[k] for k in IDENTITY}, change=kind, before=before, after=after,
                         source=row["source"], evidence="|".join(methods)))
    return rows


def compare(dev, run, name, check=False):
    root = dev.reports/"corpus"/identifier(run)
    _, a, old = read(dev.work/"corpus-snapshots"/run/identifier(name))
    _, b, new = read(root)
    require(a["run"] == b["run"] == run and a["device"] == b["device"] == dev.name
            and a["stock_sha256"] == b["stock_sha256"]
            and a["inputs"]["modules.tsv"] == b["inputs"]["modules.tsv"], "different stock or module set")
    rows = changes(old, new)
    added = [r for r in rows if r["change"] == "new"]
    total = b["overall"]
    require(total["verified"]-a["overall"]["verified"] == len(added), "change counts do not reconcile")
    stem = "changes-"+name
    lines = [f"# Recovery since {name}", "",
             f"{total['verified']:,} of {len(new):,} named locations verified "
             f"({100*total['verified']/len(new):.2f}%). {len(new)-total['verified']:,} remain.",
             f"All {a['overall']['verified']:,} earlier agreements retained their verification level or improved.",
             f"{len(added):,} newly verified locations. {len(rows)-len(added):,} upgraded locations.",
             "", "| Scope | Before | Added | Verified | Remaining |", "| --- | ---: | ---: | ---: | ---: |"]
    for key, label in (("builtin", "Built-ins"), ("module", "Modules")):
        count = sum(r["scope"] == key for r in added)
        after = b[key]["verified"]
        require(after-a[key]["verified"] == count, f"unreconciled {key} count")
        lines.append(f"| {label} | {after-count:,} | {count:,} | {after:,} | {b[key]['total']-after:,} |")
    lines.extend(["", "## New agreements by evidence", "",
                  "Each location counts once. Multiple proofs for the same body share one row.", "",
                  "| Evidence | Locations |", "| --- | ---: |"])
    for key, count in Counter(r["evidence"] for r in added).most_common():
        lines.append(f"| {key.replace('|', ' + ')} | {count:,} |")
    lines.extend(["", f"[Full change list]({stem}.tsv) · [Current census](index.html)", "",
                  "These counts cover visible stock locations. An inlined operation has no separate count.",
                  "", f"Baseline inventory `{a['reports']['functions.tsv']}`",
                  "", f"Current inventory `{b['reports']['functions.tsv']}`", ""])
    fields = IDENTITY+"change before after source evidence".split()
    save(root, {stem+".tsv": tsv(rows, fields), stem+".md": "\n".join(lines)}, check)
    return root/(stem+".md")

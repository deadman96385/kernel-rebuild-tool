"""Kernel trials as a list of patches. One source tree and one output serve them all, so a new trial builds incrementally.

`series.tsv` beside device.toml records parent, patch, tree and commit of each trial. The same patches give the same
commit on every machine. `kr.py --trial NAME COMMAND` runs any command on that trial without another device.toml.
"""
import argparse
from contextlib import contextmanager
import csv
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from . import link_guard
from .config import ConfigError, Device

FIELDS = "name parent patch sha256 tree commit title".split()
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,60}")
COMMIT = re.compile(r"[0-9a-f]{40}")
STAMP = ".kr-trial"


def folder(dev):
    return dev.work/"series"


def git(*args, cwd, index=None, check=True):
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    for side in ("AUTHOR", "COMMITTER"):                   # fixed, so the commit depends on the content only
        env.update({f"GIT_{side}_NAME": "kernel trial", f"GIT_{side}_EMAIL": "trial@localhost", f"GIT_{side}_DATE": "@0 +0000"})
    if index:
        env["GIT_INDEX_FILE"] = str(index)
    p = subprocess.run(["git", "-C", str(cwd), *map(str, args)], capture_output=True, env=env)
    if check and p.returncode:
        raise ConfigError(f"git {args[0]}: {p.stderr.decode(errors='replace').strip()[:1500]}")
    return p.stdout if check else p


def line(*args, **kw):
    return git(*args, **kw).decode().strip()


def rows(dev):
    path = dev.root/"series.tsv"
    if not path.is_file():
        return {}
    with path.open(encoding="utf-8", newline="") as stream:
        found = list(csv.DictReader(stream, delimiter="\t"))
    names = {r["name"]: r for r in found}
    if len(names) != len(found):
        raise ConfigError("series.tsv: a trial name is repeated")
    return names


def write(dev, table):
    new = dev.root/"series.tsv.new"
    with new.open("w", encoding="utf-8", newline="") as stream:
        out = csv.DictWriter(stream, FIELDS, delimiter="\t", lineterminator="\n")
        out.writeheader()
        out.writerows(table.values())
    new.replace(dev.root/"series.tsv")


def find(dev, name):
    table = rows(dev)
    if name not in table:
        raise ConfigError(f"no trial {name} in {dev.root/'series.tsv'}. Known: {', '.join(list(table)[-6:]) or 'none'}")
    return table[name]


def place(dev, name):
    """Point a device at one trial. Called while device.toml is loaded."""
    row = find(dev, name)
    same = dev.base == dev.out
    dev.base = folder(dev)/"tree"
    dev.out = dev.base if same else folder(dev)/"out"
    dev.base_rev = row["commit"]
    dev.reports = dev.reports/"trials"/name


@contextmanager
def alone(dev):
    """The tree and output are shared, so only one checkout or build runs at a time."""
    try:
        import fcntl
    except ImportError as exc:
        raise ConfigError("patch_series requires Linux or WSL for locking; run via `wsl python3 kr.py ...`") from exc
    folder(dev).mkdir(parents=True, exist_ok=True)
    with (folder(dev)/"lock").open("a") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ConfigError("another trial is being built or checked out") from None
        yield


def store(dev):
    """A private object store that borrows from the base kernel's repository, which stays untouched."""
    path = folder(dev)/"store.git"
    if not (path/"objects/info/alternates").is_file():
        base = dev.expand_path(dev.raw["base"]["src"])
        shared = Path(line("rev-parse", "--git-common-dir", cwd=base))
        shared = shared if shared.is_absolute() else base/shared
        path.parent.mkdir(parents=True, exist_ok=True)
        line("init", "-q", "--bare", path, cwd=path.parent)
        line("config", "gc.auto", "0", cwd=path)
        if (shared/"shallow").is_file():
            (path/"shallow").write_bytes((shared/"shallow").read_bytes())
        (path/"objects/info/alternates").write_text(f"{(shared/'objects').resolve()}\n")
    return path


def parent_commit(table, parent):
    if parent in table:
        return table[parent]["commit"]
    if COMMIT.fullmatch(parent):
        return parent
    raise ConfigError(f"parent {parent} is neither a trial nor a full commit")


def apply(repo, index, parent, patch, message, loaded=None):
    """(tree, commit) of one patch on its parent, without a checkout. `loaded` names the commit the index already holds."""
    if loaded != parent:
        line("read-tree", parent, cwd=repo, index=index)
    line("apply", "--cached", "--whitespace=nowarn", patch, cwd=repo, index=index)
    tree = line("write-tree", cwd=repo, index=index)
    if tree == line("rev-parse", parent+"^{tree}", cwd=repo):
        raise ConfigError(f"{patch.name} changes nothing")
    return tree, line("commit-tree", tree, "-p", parent, "-m", message, cwd=repo)


def fresh(dev, name, title):
    """Refuse a name or title that cannot be recorded."""
    if not NAME.fullmatch(name) or COMMIT.fullmatch(name) or ".." in name or name.endswith((".", ".lock")):
        raise ConfigError(f"bad trial name {name}")
    if name in rows(dev):
        raise ConfigError(f"trial {name} exists. A trial never changes, add a new one")
    if re.search(r"[\t\r\n]", title):
        raise ConfigError("the title must be one line")


def add(dev, name, patch, parent, title=""):
    fresh(dev, name, title)
    table, patch = rows(dev), Path(patch).resolve()
    if dev.root not in patch.parents:
        raise ConfigError(f"keep the patch below {dev.root}, so that the series can be repeated")
    repo, start = store(dev), parent_commit(table, parent)
    with tempfile.TemporaryDirectory(dir=folder(dev)) as tmp:
        tree, commit = apply(repo, Path(tmp)/"index", start, patch, title or name)
    line("update-ref", f"refs/series/{name}", commit, cwd=repo)
    table[name] = dict(name=name, parent=parent, patch=patch.relative_to(dev.root).as_posix(),
                       sha256=sha256(patch.read_bytes()).hexdigest(), tree=tree, commit=commit, title=title)
    write(dev, table)
    return table[name]


def check(dev, only=None):
    """Replay the patches and compare every tree and commit. Returns the names that were checked."""
    table, wanted = rows(dev), set()
    while only:                                            # a trial needs its ancestors only
        if only in wanted:
            raise ConfigError(f"series.tsv: {only} is its own ancestor")
        wanted.add(find(dev, only)["name"])
        only = table[only]["parent"] if table[only]["parent"] in table else None
    names = [n for n in table if not wanted or n in wanted]
    repo, loaded, done = store(dev), None, {}
    with tempfile.TemporaryDirectory(dir=folder(dev)) as tmp:
        for name in names:
            row, patch = table[name], dev.root/table[name]["patch"]
            if not patch.is_file() or sha256(patch.read_bytes()).hexdigest() != row["sha256"]:
                raise ConfigError(f"{name}: {row['patch']} is missing or was changed")
            if row["parent"] in table and row["parent"] not in done:
                raise ConfigError(f"{name}: its parent {row['parent']} comes later in series.tsv")
            start = done.get(row["parent"]) or parent_commit({}, row["parent"])
            result = apply(repo, Path(tmp)/"index", start, patch, row["title"] or name, loaded)
            if result != (row["tree"], row["commit"]):
                raise ConfigError(f"{name}: the patch gives tree {result[0]}, commit {result[1]}. series.tsv has other values")
            loaded = done[name] = result[1]
            line("update-ref", f"refs/series/{name}", loaded, cwd=repo)
    return names


def checkout(dev, name):
    """Move the shared tree to a trial. Only files that differ are written, so only their objects are rebuilt."""
    row, tree = find(dev, name), folder(dev)/"tree"
    if git("cat-file", "-e", row["commit"], cwd=store(dev), check=False).returncode:
        check(dev, name)
    if not (tree/".git").exists():
        line("worktree", "add", "-q", "--detach", tree, row["commit"], cwd=store(dev))
        return tree
    if changed := line("status", "--porcelain", "--untracked-files=no", cwd=tree):
        raise ConfigError(f"{tree} has edits. Keep them with `save`, or undo them:\n{changed[:600]}")
    line("checkout", "-q", "--detach", row["commit"], cwd=tree)
    return tree


def save(dev, name, title=""):
    """Turn the edits in the shared tree into the next trial."""
    fresh(dev, name, title)
    tree = folder(dev)/"tree"
    if not (tree/".git").exists():
        raise ConfigError("there is no shared tree yet. Run `checkout` first")
    head = line("rev-parse", "HEAD", cwd=tree)
    parent = next((r["name"] for r in rows(dev).values() if r["commit"] == head), head)
    patch = dev.root/"patches"/f"{name}.patch"
    if patch.exists():
        raise ConfigError(f"{patch} exists")
    with tempfile.TemporaryDirectory(dir=folder(dev)) as tmp:
        index = Path(tmp)/"index"
        line("read-tree", head, cwd=tree, index=index)
        line("add", "-A", cwd=tree, index=index)
        text = git("diff", "--cached", "--binary", "--no-ext-diff", "--no-renames", head, cwd=tree, index=index)
        wanted = line("write-tree", cwd=tree, index=index)
    if not text:
        raise ConfigError("the shared tree has no edits")
    patch.parent.mkdir(exist_ok=True)
    patch.write_bytes(text)
    try:
        row = add(dev, name, patch, parent, title)
    except ConfigError:
        patch.unlink()
        raise
    if row["tree"] != wanted:
        raise ConfigError(f"{patch} does not reproduce the shared tree")
    line("reset", "-q", row["commit"], cwd=tree)           # the files stay as they are, including their times
    return row


def require_built(dev):
    """A shared output says nothing about a trial that was not built last."""
    path = dev.out/STAMP
    if not path.is_file() or json.loads(path.read_text())["commit"] != dev.base_rev:
        raise ConfigError(f"the shared output does not hold trial {dev.trial}. Run `tool patch_series build {dev.trial}`")


def parent_report(dev, name):
    """The same report of the closest ancestor that has one."""
    table, at = rows(dev), find(dev, dev.trial)["parent"]
    while at in table:
        path = dev.reports.parent/at/name
        if path.is_file():
            return path
        at = table[at]["parent"]
    return None


def build(dev, targets, jobs, configure=(), floor=link_guard.FLOOR):
    """Check out and build the trial this device points at."""
    checkout(dev, dev.trial)
    dev.reports.mkdir(parents=True, exist_ok=True)
    dev.out.mkdir(parents=True, exist_ok=True)
    (dev.out/STAMP).unlink(missing_ok=True)
    image = "Image" if dev.arch == "arm64" else "zImage"
    parts = [("configure", list(configure))] if configure else []
    parts.append(("build", [image, *(t for t in targets if t != image)]))
    for part, names in parts:
        if part == "build" and not (dev.out/".config").is_file():
            raise ConfigError(f"{dev.out} has no .config. Use --configure TARGET once, or copy the stock config there")
        log = dev.reports/f"{part}.log"
        if link_guard.run(dev.make(f"-j{jobs}", *names), log, dev.reports/"link-memory.tsv", dev.environment(), floor):
            text = log.read_text(encoding="utf-8", errors="replace").splitlines()
            errors = [r for r in text if re.search(r"\berror:|\*\*\*|undefined reference", r)]
            raise ConfigError("\n".join([f"{part} failed, see {log}", *(errors[:12] or text[-12:])]))
    (dev.out/STAMP).write_text(json.dumps(dict(trial=dev.trial, commit=dev.base_rev))+"\n")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("device")
    sub = p.add_subparsers(dest="action", required=True)
    sub.add_parser("list", help="every trial, oldest first")
    s = sub.add_parser("add", help="record a patch as a trial")
    s.add_argument("name")
    s.add_argument("patch")
    s.add_argument("--parent", required=True, help="a trial, or the full base commit")
    s.add_argument("--title", default="")
    s = sub.add_parser("save", help="record the edits in the shared tree as the next trial")
    s.add_argument("name")
    s.add_argument("--title", default="")
    sub.add_parser("check", help="replay the patches and compare every tree").add_argument("name", nargs="?")
    sub.add_parser("checkout", help="move the shared tree to a trial").add_argument("name")
    s = sub.add_parser("build", help="check out and build a trial, with the memory guard")
    s.add_argument("name")
    s.add_argument("targets", nargs="*", help="more make targets. The kernel image is always built")
    s.add_argument("--configure", action="append", default=[], metavar="TARGET", help="run this target first, such as a defconfig")
    s.add_argument("-j", "--jobs", type=int, default=os.cpu_count())
    s.add_argument("--floor", type=int, default=link_guard.FLOOR, help="MiB of memory that must stay available")
    args = p.parse_args(argv)
    if args.action == "build":
        os.environ["KR_TRIAL"] = args.name
    dev = Device(args.device)
    if args.action == "list":
        for r in rows(dev).values():
            print(f"{r['name']:20} {r['commit'][:12]}  from {r['parent'][:20]:20} {r['title']}")
        return
    with alone(dev):
        if args.action == "add":
            print(add(dev, args.name, args.patch, args.parent, args.title)["commit"])
        elif args.action == "save":
            print(save(dev, args.name, args.title)["commit"])
        elif args.action == "check":
            print(f"{len(check(dev, args.name))} trials reproduce their recorded trees and commits.")
        elif args.action == "checkout":
            print(checkout(dev, args.name))
        else:
            build(dev, args.targets, args.jobs, args.configure, args.floor)
            print(f"Built {args.name}. Compare it with `kr.py --trial {args.name} tool kernel_report`.")


if __name__ == "__main__":
    main()

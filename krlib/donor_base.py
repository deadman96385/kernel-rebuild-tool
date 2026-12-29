"""Rank the commits of a full-history donor by how little real code differs from a finished source tree.

A vendor kernel usually starts from one release merge. Starting from that commit, and not from the newest
branch, avoids reverting fixes that the vendor never had."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from .config import ConfigError


def git(repo, *args, data=None, **env):
    run = subprocess.run(["git", "-C", str(repo), *args], input=data, capture_output=True, env={**os.environ, **env})
    if run.returncode:
        raise ConfigError(run.stderr.decode(errors="replace").strip() or f"git {args[0]} failed")
    return run.stdout


def code(data):
    """Count the lines that matter: no comments, blank lines, spacing or #line markers."""
    data = re.sub(rb"/\*.*?\*/", b"", data, flags=re.S)
    lines = (re.sub(rb"\s+", b" ", x).strip() for x in data.split(b"\n"))
    return Counter(x for x in lines if x and not x.startswith(b"//") and not re.match(rb"#line \d", x))


def write_tree(repo, folder):
    """Store the folder as a Git tree without touching the donor's index, branches or files."""
    with TemporaryDirectory() as tmp:
        env = dict(GIT_INDEX_FILE=str(Path(tmp)/"index"), GIT_WORK_TREE=str(Path(folder).resolve()))
        git(repo, "add", "-A", "-f", ".", **env)
        return git(repo, "write-tree", **env).decode().strip()


def blobs(repo, names):
    raw = git(repo, "cat-file", "--batch", data=("\n".join(names)+"\n").encode()) if names else b""
    result, at = {}, 0
    while at < len(raw):
        end = raw.index(b"\n", at)
        name, kind, size = raw[at:end].split()
        result[name.decode()] = code(raw[end+1:end+1+int(size)]) if kind == b"blob" else Counter()
        at = end+2+int(size)
    return result


def rank(repo, folder, since=None, skip=None, revisions=("--all",)):
    """Rows of (changed lines, changed files, commit, [(path, lines)]), best first. Added and removed files do not count."""
    tree = write_tree(repo, folder)
    commits = git(repo, "log", "--format=%H", *([f"--since={since}"] if since else []), *revisions).decode().split()

    def changed(commit):
        out = git(repo, "diff-tree", "-r", "--diff-filter=M", "--no-renames", commit, tree).decode()
        rows = ((line.split("\t", 1)[1], *line.split()[2:4]) for line in out.splitlines())
        return [r for r in rows if not (skip and re.search(skip, r[0]))]
    with ThreadPoolExecutor(8) as pool:
        table = dict(zip(commits, pool.map(changed, commits)))
    pairs = {(a, b) for rows in table.values() for _, a, b in rows}
    text = blobs(repo, sorted({x for p in pairs for x in p}))
    cost = {(a, b): sum(((text[a]-text[b])+(text[b]-text[a])).values()) for a, b in pairs}
    result = []
    for commit, rows in table.items():
        files = [(p, cost[a, b]) for p, a, b in rows if cost[a, b]]
        result.append((sum(n for _, n in files), len(files), commit, files))
    return sorted(result, key=lambda r: r[:2])


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("repo", type=Path, help="donor clone with full history")
    p.add_argument("source", type=Path, help="finished source tree")
    p.add_argument("--since", help="only commits after this date")
    p.add_argument("--skip", help="ignore paths that match this expression, such as replaced drivers")
    p.add_argument("--refs", choices=("all", "remotes", "tags"), default="all", help="which references to search")
    p.add_argument("--limit", type=int, default=12)
    args = p.parse_args(argv)
    for lines, files, commit, changed in rank(args.repo, args.source, args.since, args.skip, ["--"+args.refs])[:args.limit]:
        title = git(args.repo, "log", "-1", "--format=%h %cs %s", commit).decode(errors="replace").strip()
        print(f"{lines} lines in {files} files\t{title[:90]}", *([f"{p}:{n}" for p, n in changed] if files < 9 else []), sep="\t")


if __name__ == "__main__":
    try:
        main()
    except ConfigError as error:
        raise SystemExit(f"error: {error}")

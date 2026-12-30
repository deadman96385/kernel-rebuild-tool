"""Versions of one C file from Git sources, and a private place to compile them with the recorded kernel command."""
from difflib import SequenceMatcher
from functools import partial
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

from .config import ConfigError

# Donor clones may lack old files. Reading them must not download into them.
READ_ONLY = {"GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "none"}
SAME_NAME = 6                                              # files of one name to take from a source that has other folders


def git(repo, *args, text=True, stdin=""):
    done = subprocess.run(["git", "-C", str(repo), *args], input=stdin.encode(), capture_output=True,
                          env={**os.environ, **READ_ONLY})
    if done.returncode:
        raise ConfigError(f"git {args[0]}: {done.stderr.decode(errors='replace').strip()[-300:]}")
    return done.stdout.decode(errors="replace") if text else done.stdout


def history(repo, revs, path, limit=40):
    """Every distinct version of a file, newest first, as (label, blob, revision)."""
    # A full kernel history has a million commits. Merges and commits that restore a version need some room.
    log = git(repo, "log", f"--max-count={4*limit}", "--format=%H%x09%p%x09%as%x09%s", *(revs or ["HEAD"]), "--", path)
    commits = [line.split("\t", 3) for line in log.splitlines()]
    asked = "".join(f"{rev}:{path}\n" for rev, *_ in commits)
    blobs = git(repo, "cat-file", "--batch-check=%(objectname)", stdin=asked).splitlines() if commits else []
    result = {}
    for (rev, parents, date, title), blob in zip(commits, blobs, strict=True):
        if " " in blob:
            continue                                       # this commit removes the file
        merge = " " in parents
        # The commit that made a version says more than the merge that brought it in.
        if blob not in result or result[blob][3] and not merge:
            result[blob] = f"{rev[:12]} {date} {title[:70]}", blob, rev, merge
    return [entry[:3] for entry in result.values()][:limit]


def contents(repo, rev, paths):
    """[(path, content)] with one Git process."""
    data, at, result = git(repo, "cat-file", "--batch", text=False, stdin="".join(f"{rev}:{p}\n" for p in paths)), 0, []
    for path in paths:
        head, _, _ = data[at:at+1000].partition(b"\n")
        if not head.split()[-1].isdigit():
            raise ConfigError(f"{repo} lacks {path} at {rev}")
        at += len(head)+1
        size = int(head.split()[-1])
        result.append((path, data[at:at+size]))
        at += size+1
    return result


def beside(repo, rev, path):
    """Headers in the folder of a file at one revision."""
    folder = Path(path).parent.as_posix()
    names = [n for n in git(repo, "ls-tree", "--name-only", rev, *([] if folder == "." else [folder+"/"])).splitlines()
             if n.endswith(".h")]
    return [(Path(n).name, blob) for n, blob in contents(repo, rev, names)]


def related(repo, rev, path):
    """Headers under include/ that carry the name of the file or its folder, such as linux/f2fs_fs.h for fs/f2fs."""
    wanted = {w for w in (Path(path).stem, Path(path).parent.name) if len(w) > 2}
    names = git(repo, "ls-tree", "-r", "--name-only", rev, "--", "include/").splitlines()
    return beside(repo, rev, path)+contents(repo, rev, [n for n in names if n.endswith(".h") and wanted & {
        Path(n).stem, Path(n).parent.name, *re.split("[_-]", Path(n).stem)}])


def elsewhere(repo, rev, path):
    """Files of the same name in other folders. Those that share the most parent folders come first."""
    parts = Path(path).parts
    names = [n for n in git(repo, "ls-tree", "-r", "--name-only", rev).splitlines() if n.rpartition("/")[2] == parts[-1]]
    return sorted(names, key=lambda n: (-len(set(Path(n).parts) & set(parts)), n))[:SAME_NAME]


def collect(places, path, limit=40):
    """([(label, content, headers)], number of versions a clone lacks) from several REPO[@REV] places.

    `headers` holds functions that read more and more of the headers that belong to the version.
    """
    seen, versions, lost = set(), [], 0
    for place in places:
        repo, _, rev = place.partition("@")
        found = [(path, v) for v in history(repo, [rev] if rev else [], path, limit)]
        if not found:
            # A fetched clone can lack HEAD.
            tip = rev if rev and not rev.startswith("-") else git(
                repo, "for-each-ref", "--count=1", "--sort=-committerdate", "--format=%(objectname)").strip()
            for other in elsewhere(repo, tip, path) if tip else ():
                found += [(other, (f"{other} {label}", blob, commit))
                          for label, blob, commit in history(repo, [rev] if rev else [], other, limit)]
        for where, (label, blob, commit) in found[:limit]:
            if blob in seen:
                continue
            seen.add(blob)
            try:
                content = git(repo, "cat-file", "blob", blob, text=False)
            except ConfigError:
                lost += 1                                  # a partial clone
                continue
            versions.append((label, content, [partial(read, repo, commit, where) for read in (beside, related)]))
    return versions, lost


def definition(text, name):
    """Start and end of a function in C text of kernel style, or None."""
    found = re.search(rb"^[A-Za-z_](?:(?!\n\n)[^;{}])*?\b"+re.escape(name.encode())+rb"\((?:(?!\n\n)[^;{}])*\)[^;{}()]*\n\{\n.*?^\}",
                      text, re.M | re.S)
    return found.span() if found else None


def pieces(ours, theirs):
    """The other body, and ours with each separate group of its changes alone."""
    yield "", theirs
    a, b = ours.splitlines(True), theirs.splitlines(True)
    groups = list(SequenceMatcher(None, a, b, False).get_grouped_opcodes(2))
    for n, group in enumerate(groups if len(groups) > 1 else (), 1):
        _, start, _, first, _ = group[0]
        _, _, end, _, last = group[-1]
        yield f", change {n} of {len(groups)}", b"".join(a[:start]+b[first:last]+a[end:])


def grafts(text, versions, names, limit=48):
    """Our file with one function of another version, or one group of changes in it. Newest first, without repeats."""
    result, names = [], [n for n in names if definition(text, n)]
    for name in names:
        ours, room = definition(text, name), max(limit//len(names), 2)
        body = text[slice(*ours)]
        seen = {body}
        for label, other, _ in versions:
            theirs = definition(other, name)
            for note, new in pieces(body, other[slice(*theirs)]) if theirs else ():
                whole = text[:ours[0]]+new+text[ours[1]:]
                if new not in seen and whole != other and len(seen) <= room:
                    seen.add(new)
                    result.append((f"{label} [only {name}{note}]", whole, None))
    return result


def command(out, source):
    """The recorded compile command of one kernel object."""
    obj = Path(source).with_suffix(".o")
    record = out/obj.parent/f".{obj.name}.cmd"
    if not record.is_file():
        raise ConfigError(f"no recorded command for {obj}")
    line = record.read_text().split("\n", 1)[0].split(":=", 1)[1].split(" ; ")[0].strip().rstrip(";")
    parts = ["-Wp,-MD,/dev/null" if p.startswith("-Wp,-MD,") else p for p in shlex.split(line)]
    if parts.count("-o") != 1 or not parts[-1].endswith(source):
        raise ConfigError(f"unexpected command for {obj}")
    return parts


class Bench:
    """Compiles versions of one file in a private folder. The source and output trees are only read."""

    def __init__(self, trees, out, source, environment, folder):
        self.out, self.source, self.folder = Path(out), source, Path(folder)
        self.parts, self.env = command(self.out, source), dict(environment, TMPDIR=str(folder))
        self.homes = [p for p in dict.fromkeys((Path(t)/source).parent for t in (*trees, out)) if p.is_dir()]
        self.original = next((p for p in (Path(t)/source for t in (*trees, out)) if p.is_file()), None)
        if self.original is None:
            raise ConfigError(f"no source file {source}")

    def compile(self, place, text, headers=()):
        """Path of the object, or the first errors as text."""
        place = Path(place)
        for name, blob in headers:
            (place/name).parent.mkdir(parents=True, exist_ok=True)
            (place/name).write_bytes(blob)
        file, obj = place/Path(self.source).name, place/"try.o"
        # Keep __FILE__ and line numbers as in the kernel.
        file.write_bytes(b'#line 1 "%s"\n' % self.parts[-1].encode()+text)
        line = [self.parts[0], *(f"-I{place/d}" for d in ("include", "include/uapi") if (place/d).is_dir()),
                *self.parts[1:-1], f"-iquote{place}", *(f"-iquote{h}" for h in self.homes), str(file)]
        line[line.index("-o")+1] = str(obj)
        done = subprocess.run(line, cwd=self.out, env=self.env, capture_output=True, text=True, errors="replace")
        if done.returncode or not obj.is_file():
            return "; ".join(re.findall(r"error: (.*)", done.stderr)[:2]) or done.stderr.strip()[-200:] or "no object"
        return obj

    def attempt(self, version, read):
        """(label, result of read(object)). Our headers come first, then more and more of those of the version."""
        label, text, headers = version
        error = None
        for note, source in (("", None), *zip((" [own headers]", " [own headers and include]"), headers or ())):
            try:
                extra = source() if source else ()
            except ConfigError:
                break                                      # a partial clone
            with tempfile.TemporaryDirectory(dir=self.folder) as place:
                obj = self.compile(place, text, extra)
                result = obj if isinstance(obj, str) else read(obj)
            if not isinstance(result, str):
                return label+note, result
            error = error or result
        return label, error

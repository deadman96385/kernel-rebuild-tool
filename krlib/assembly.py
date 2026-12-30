"""Build new Git trees from pinned sources. Only operate inside an empty staging area."""
from hashlib import sha256
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from . import builtins
from .build import digest
from .config import ConfigError, git
from .native import relative
from .plan import tracked
from .workspace import destinations, identifier, manifest


def output(dev):
    return dev.expand_path(dev.raw.get("release", {}).get("directory", "release")).resolve()


def check_path(root, rel):
    """Disallow following a donor symlink while writing a patch or a graft."""
    path = root/relative(str(rel))
    for parent in (path, *path.parents):
        if parent == root:
            break
        if parent.is_symlink():
            raise ConfigError(f"symlink in destination: {rel}")
    return path


def checkout(source, revision, dest, history=False):
    if dest.exists() or dest.is_symlink():
        raise ConfigError(f"checkout already exists: {dest}")
    dest.mkdir(parents=True)
    git(dest, "init", "-q", "-b", "main")
    git(dest, "fetch", "-q", "--no-tags", *([] if history else ["--depth=1"]),
        source.resolve().as_uri(), revision)
    git(dest, "reset", "--hard", "-q", revision)
    if history and git(dest, "rev-parse", "--is-shallow-repository") == "true":
        raise ConfigError(f"{dest.name}: seed history is incomplete, use a full seed or import a package")
    if git(dest, "rev-parse", "HEAD") != revision:
        raise ConfigError(f"checkout revision mismatch: {dest.name}")


def audit(dev, project, repo):
    """Check the Git index including seed files. Keep normal upstream docs and scripts."""
    problems, approved = [], dev.raw.get("release", {}).get("binary", {})
    forbidden = tuple(relative(x).rstrip("/")+"/" for x in dev.raw.get("release", {}).get("forbid", []))
    for entry in git(repo, "ls-files", "--stage", "-z").split("\0"):
        if not entry:
            continue
        header, name = entry.split("\t", 1)
        file = repo/name
        key = f"{project}/{name}"
        # Android kernels use a Make include named scripts/Makefile.dtbo.
        # Identify only text Kbuild rules at this path. Other overlays are outputs.
        overlay_rules = (name == "scripts/Makefile.dtbo" and not file.is_symlink() and
                         file.is_file() and file.read_bytes().isascii() and
                         b"\0" not in file.read_bytes() and b"%.dtbo:" in file.read_bytes())
        if header.startswith("160000"):
            problems.append(f"undeclared Git submodule {key}")
        elif file.is_symlink():
            target = Path(os.readlink(file))
            if target.is_absolute() or not file.resolve().is_relative_to(repo.resolve()):
                problems.append(f"external symlink {key}")
        elif file.name in {"kr.py", "device.toml", "STATUS.md", "NOTES.md", "DONORS.md", "CLUES.md",
                          "Module.symvers", "modules.order", "result.json", "compare.json", "build.log",
                          "SKILL.md", "STARTER.md", "module-dependencies.tsv", "repairs.json", "HANDOFF.md"} or \
                set(Path(name).parts) & {"kr-generated", "kr-shadow", "kr-primary", "krlib", "__pycache__"} or \
                name.startswith(("reports/", "notes/", "work/")+forbidden) or \
                file.name.startswith("kr_primary") or (file.suffix in (".ko", ".img", ".dtb", ".dtbo", ".pyc") and not overlay_rules):
            problems.append(f"recovery or output file {key}")
        elif file.suffix in (".o_shipped", ".o", ".a", ".bin", ".fw", ".so") or key in approved:
            if approved.get(key) != digest(file):
                problems.append(f"unapproved binary {key}")
        elif overlay_rules or file.name in ("Kbuild", "Makefile", "Android.mk", "BUILD.bazel", "Kconfig") or \
                file.suffix in (".bzl", ".mk", ".config", ".dts", ".dtsi", ".dtso"):
            for line in file.read_text(errors="replace").splitlines():
                if line.strip().startswith(("#", "//", "*")):
                    continue
                if re.search(r"kr-(?:generated|shadow)|/providers/[^ ]*\.symvers|/(?:home|Users|mnt/[a-z]/Users)/[\w.-]+/|[A-Za-z]:[\\/]Users[\\/]", line):
                    problems.append(f"development path in {key}")
                    break
    for key in approved:
        if "/" not in key or key.split("/", 1)[0] not in destinations(dev):
            raise ConfigError(f"invalid binary approval {key}")
        if key.startswith(project+"/") and not (repo/relative(key.split("/", 1)[1])).is_file():
            problems.append(f"missing binary {key}")
    if problems:
        raise ConfigError(f"{len(problems)} source audit failures: " + " | ".join(problems[:8]))


def transfer(donor, source, project, directory, replace, root, written):
    src = donor.path/source
    names = tracked(donor, source)
    if not names:
        raise ConfigError(f"{donor.name}: no tracked files at {source}")
    for name in names:
        original = donor.path/name
        rel = Path(directory)/Path(name).relative_to(source) if src.is_dir() else Path(directory)
        dest = check_path(root/project, rel)
        if not original.resolve().is_relative_to(donor.path.resolve()) or original.is_symlink() or not original.is_file():
            raise ConfigError(f"review non-regular donor file {name} before transfer")
        if dest.exists():
            if dest.is_file() and digest(dest) == digest(original):
                continue
            if not replace or dest in written:
                raise ConfigError(f"conflicting sources for {project}/{rel}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(original, dest)
        written.add(dest)


def apply_patches(plan, root):
    applied = set()
    for project, directory, file in plan.patches:
        package = check_path(root/project, directory)
        text = file.read_text()
        key = (package, sha256(text.encode()).digest())
        if key in applied:
            continue
        applied.add(key)
        headers = re.findall(r"^(?:---|\+\+\+) (\S+)", text, re.M)
        if not headers:
            raise ConfigError(f"invalid patch {file.name}")
        for header in headers:
            side, _, path = header.partition("/")
            if side not in ("orig", "tree") or not path:
                raise ConfigError(f"unsupported patch path {header}")
            check_path(package, path)
            if path == "Kbuild" or path.startswith(("kr-", "kr_primary")):
                raise ConfigError(f"{file.name}: port isolated build changes into native build files")
        result = subprocess.run(["patch", "-p1", "--batch", "--forward", "--fuzz=0", "--no-backup-if-mismatch"],
                                cwd=package, input=text, text=True, capture_output=True)
        if result.returncode or "offset " in result.stdout:
            raise ConfigError(f"{file.name}: patch conflicts with native package {project}/{directory}")


def assemble(plan, dry_run=False, commit=False):
    plan.require()
    dev, dest = plan.dev, output(plan.dev)
    if any(p.name == "manifest" for p in plan.projects.values()):
        raise ConfigError("manifest is reserved for the manifest repository")
    if not dry_run and dest.exists():
        raise ConfigError(f"{dest} already exists, use a new release.directory")
    if any(dest.is_relative_to(d.path.resolve()) for d in dev.donors):
        raise ConfigError("release.directory must be outside donors")
    if not dry_run:
        dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dev.work if dry_run else dest.parent, prefix=".kr-") as tmp:
        root = Path(tmp)/"projects"
        root.mkdir()
        written = set()
        for p in plan.projects.values():
            target = root/p.name
            donor = dev.donor(p.seed) if p.seed else None
            if donor and not git(donor.path, "rev-parse", "--show-prefix"):
                checkout(donor.path, donor.rev, target, True)
            else:
                target.mkdir()
                git(target, "init", "-q", "-b", "main")
                if donor:
                    transfer(donor, ".", p.name, ".", False, root, written)
        for name, source, project, directory, replace in dict.fromkeys(plan.moves):
            transfer(dev.donor(name), source, project, directory, replace, root, written)
        apply_patches(plan, root)
        for p in plan.projects.values():
            repo = root/p.name
            if p.role == "base" and p.seed and dev.raw.get("builtins", {}).get("integrate"):
                builtins.overlay(dev, dev.donor(p.seed), repo)
            git(repo, "add", "--force", "--all")
            if not git(repo, "ls-files"):
                raise ConfigError(f"empty release project {p.name}")
            audit(dev, p.name, repo)
            if commit and not dry_run and git(repo, "diff", "--cached", "--name-only"):
                git(repo, "commit", "-q", "-m", f"Integrate native sources for {p.name}")
        if not dry_run:
            root.rename(dest)


def write_manifest(dev, commit=False):
    root = output(dev)
    xml = ET.Element("manifest")
    ET.SubElement(xml, "remote", name="local", fetch=".")
    ET.SubElement(xml, "default", remote="local", revision="refs/heads/main")
    for p in destinations(dev).values():
        repo = root/p.name
        if not (repo/".git").is_dir() or git(repo, "status", "--porcelain"):
            raise ConfigError(f"{p.name} missing or has uncommitted files, review and commit it first")
        audit(dev, p.name, repo)
        node = ET.SubElement(xml, "project", name=p.name, path=p.mount,
                             revision=git(repo, "rev-parse", "HEAD"), upstream="refs/heads/main")
        if p.seed:
            for link in dev.donor(p.seed).links:
                ET.SubElement(node, "linkfile", src=relative(link["src"]), dest=relative(link["dest"]))
    if not xml.findall("project"):
        raise ConfigError("no release projects")
    ET.indent(xml)
    path = root/"manifest/default.xml"
    if path.parent.is_symlink() or path.is_symlink():
        raise ConfigError("refuse symlinked manifest output")
    path.parent.mkdir(exist_ok=True)
    if not (path.parent/".git").is_dir():
        git(path.parent, "init", "-q", "-b", "main")
    ET.ElementTree(xml).write(path, encoding="utf-8", xml_declaration=True)
    if commit:
        git(path.parent, "add", "--", path.name)
        if git(path.parent, "diff", "--cached", "--name-only", "--", path.name):
            git(path.parent, "commit", "-q", "-m", "Pin local kernel projects", "--", path.name)
    return path


def restore(dev, root):
    """Offline subset of repo sync for the generated local manifest."""
    base = output(dev)
    projects = destinations(dev)
    nodes = list(manifest(base/"manifest/default.xml"))
    if not projects or len(nodes) != len(projects) or {n.get("name") for n in nodes} != projects.keys():
        raise ConfigError("manifest project set changed")
    links = []
    for node in sorted(nodes, key=lambda n: len(Path(n.attrib["path"]).parts)):
        name = identifier(node.attrib["name"])
        source = base/name
        if node.get("path") != projects[name].mount or not (source/".git").is_dir():
            raise ConfigError(f"wrong mount or missing source for {name}")
        rev = node.attrib["revision"]
        if git(source, "rev-parse", "HEAD") != rev or git(source, "status", "--porcelain"):
            raise ConfigError(f"{name} changed since manifest was generated")
        dest = check_path(root, node.attrib["path"])
        checkout(source, rev, dest)
        audit(dev, name, dest)
        links.extend((dest/relative(link.attrib["src"]), link.attrib["dest"]) for link in node.findall("linkfile"))
    make_links(root, links)


def make_links(root, links):
    for src, name in links:
        dest = check_path(root, name)
        if not src.exists() or not src.resolve().is_relative_to(root) or dest.exists():
            raise ConfigError(f"invalid linkfile {name}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.symlink_to(os.path.relpath(src, dest.parent))

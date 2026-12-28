"""Pinned donor projects, their logical mounts, and release destinations."""
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
import re
import xml.etree.ElementTree as ET

from .config import ConfigError, git, tomllib
from .build import digest
from .native import relative


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_][\w.+-]*", value):
        raise ConfigError(f"invalid project identifier: {value!r}")
    return value


def manifest(path, seen=None):
    """Read local Android manifests. Never follow remote URLs or fetch branches."""
    seen = set() if seen is None else seen
    path = path.resolve()
    if path in seen:
        raise ConfigError(f"duplicate or cyclic manifest include: {path.name}")
    seen.add(path)
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as e:
        raise ConfigError(f"{path.name}: {e}") from e
    for node in root:
        if node.tag == "include":
            sub = (path.parent / relative(node.attrib["name"])).resolve()
            if not sub.is_relative_to(path.parent):
                raise ConfigError("manifest include escapes its directory")
            yield from manifest(sub, seen)
        elif node.tag == "project":
            yield node
        elif node.tag not in ("remote", "default", "notice", "superproject", "contactinfo"):
            raise ConfigError(f"unsupported manifest directive {node.tag}, expand the manifest first")


def profile(raw, version):
    name = identifier(raw.get("profile", "generic"))
    path = Path(__file__).resolve().parents[1]/"profiles"/(name+".toml")
    if not path.is_file():
        raise ConfigError(f"unknown profile {name}")
    return {role: relative(mount.replace("{version}", version))
            for role, mount in tomllib.loads(path.read_text())["mounts"].items()}


def projects(dev):
    """Expand project groups into the existing discovery interface."""
    seen = set()
    for group in dev.raw.get("workspace", []):
        name = identifier(group["name"])
        if name in seen:
            raise ConfigError(f"duplicate workspace {name}")
        seen.add(name)
        mounts = profile(group, str(dev.vars.get("kernel_version", "")))
        root = dev.expand_path(group.get("root", "."))
        items = group.get("project", [])
        if "manifest" in group:
            nodes = list(manifest(dev.expand_path(group["manifest"])))
            by_name = {node.get("name"): node for node in nodes}
            if len(nodes) != len(by_name):
                raise ConfigError("ambiguous manifest project name, provide explicit projects")
            items = items or [dict(name=key.replace("/", "_"), manifest_name=key) for key in by_name]
        for item in items:
            data = dict(item, workspace=name)
            source = "explicit"
            if "manifest" in group:
                node = by_name.get(item.get("manifest_name", item["name"]))
                if node is None:
                    raise ConfigError(f"{item['name']} missing from manifest")
                for k, value in (("mount", node.get("path", node.get("name"))), ("rev", node.get("revision"))):
                    if value and k in data and data[k] != value:
                        raise ConfigError(f"conflicting manifest {k} for {item['name']}")
                    if value:
                        data[k] = value
                data["links"] = [dict(x.attrib) for x in node.findall("linkfile")]
                source = "manifest"
            if "mount" not in data:
                role = data.get("role")
                if role not in mounts:
                    raise ConfigError(f"{item['name']} needs an explicit mount")
                data["mount"], source = mounts[role], "profile"
            mount = relative(data["mount"])
            data["role"] = data.get("role", next((r for r, m in mounts.items() if m == mount), "other"))
            if not re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", data.get("rev", "")):
                raise ConfigError(f"{item['name']} requires a pinned Git commit")
            data["path"] = str(dev.expand_path(data["path"]) if "path" in data else root/mount)
            if "subdir" in data:
                data["path"] = str(Path(data["path"])/relative(data["subdir"]))
            yield dict(data, mount=mount, evidence=source)


@dataclass(frozen=True)
class Project:
    name: str
    mount: str
    role: str
    seed: str = ""


def destinations(dev):
    cfg = dev.raw.get("release", {})
    items = cfg.get("project", [])
    if not items:
        groups = {d.workspace for d in dev.donors if d.workspace}
        selected = cfg.get("workspace") or (next(iter(groups)) if len(groups) == 1 else None)
        items = [dict(name=d.name, mount=d.mount, role=d.role, seed=d.name)
                 for d in dev.donors if selected and d.workspace == selected]
    result = {}
    for item in items:
        p = Project(identifier(item["name"]), relative(item["mount"]), item.get("role", "other"),
                    item.get("seed", ""))
        if p.seed:
            dev.donor(p.seed)
        if p.mount == "." or p.name in result or p.mount in {x.mount for x in result.values()}:
            raise ConfigError(f"duplicate project or invalid release mount {p}")
        result[p.name] = p
    return result


def place(dev, recipe):
    donor = dev.donor(recipe.donor)
    outputs = destinations(dev)
    choices = [x for x in dev.raw.get("placement", []) if fnmatchcase(recipe.stem, x["match"])]
    if len(choices) > 1:
        raise ConfigError(f"conflicting placement rules for {recipe.stem}")
    if choices:
        item = choices[0]
        if item["project"] not in outputs:
            raise ConfigError(f"unknown release project {item['project']}")
        return dict(project=item["project"], directory=relative(item.get("directory", recipe.directory)),
                    evidence="explicit")
    source = Path(donor.mount)/relative(recipe.directory)
    matches = [p for p in outputs.values() if donor.mount and source.is_relative_to(p.mount)]
    if matches:
        p = max(matches, key=lambda p: len(Path(p.mount).parts))
        return dict(project=p.name, directory=str(source.relative_to(p.mount)), evidence="mount")
    roles = [p for p in outputs.values() if p.role == donor.role != "other"]
    if len(roles) == 1:
        return dict(project=roles[0].name, directory=relative(recipe.directory), evidence="role")
    return {}


def inferred_mount(donor, files, packages):
    if donor.mount:
        return donor.mount, donor.evidence
    if donor.prefix and donor.prefix.startswith("../"):
        return relative(donor.prefix[3:]), "source-prefix"
    # Recognize a workspace prefix only when the complete trailing package exists.
    paths = set(files)
    candidates = set()
    for package in packages:
        parts = package.split("/")
        for i in range(1, len(parts)):
            if "/".join(parts[i:]+["BUILD.bazel"]) in paths:
                candidates.add("/".join(parts[:i]))
                break
    if len(candidates) == 1:
        return candidates.pop(), "label-hint"
    return "", "unresolved"


def catalog(dev):
    """Read native build evidence without running donor scripts."""
    rows = []
    for d in dev.donors:
        d.check()
        files = git(d.path, "ls-files", "-z", "--", ".").strip("\0").split("\0")
        labels, assets, rules = set(), [], set()
        for name in files:
            if name.endswith(".o_shipped"):
                assets.append(name)
            if Path(name).name in ("BUILD.bazel", "Kbuild", "Makefile", "Kconfig", "Android.mk") or name.endswith(".bzl"):
                file = d.path/name
                if file.is_symlink() or not file.is_file():
                    continue
                rules.add(file.name if file.suffix != ".bzl" else "*.bzl")
                if file.suffix in (".bzl", ".bazel"):
                    labels.update(re.findall(r'["\x27]//([\w.+/-]+):', file.read_text(errors="replace")))
        mount, source = inferred_mount(d, files, labels)
        rows.append(dict(workspace=d.workspace, donor=d.name, revision=d.rev, mount=mount,
                         role=d.role, evidence=source, files=len(files), build=sorted(rules),
                         packages=sorted(labels), shipped=assets,
                         sha256={name: digest(d.path/name) for name in assets if not (d.path/name).is_symlink()}))
    return rows

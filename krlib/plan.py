"""Resolve a release plan without touching source checkouts."""
import ast
from elftools.elf.elffile import ELFFile
from collections import defaultdict
from pathlib import Path
import re

from . import build
from .config import ConfigError, git, norm, tomllib
from .elfmod import legacy_name
from .native import relative
from .workspace import destinations, place


def tracked(donor, directory="."):
    return [s for s in git(donor.path, "ls-files", "-z", "--", relative(directory)).split("\0") if s]


def packages(donor, wanted):
    """Static native build evidence only. Never run make to decide ownership."""
    for path in tracked(donor):
        file = donor.path/path
        if file.name not in ("Kbuild", "Makefile", "BUILD.bazel") or file.is_symlink():
            continue
        text = file.read_text(errors="replace").replace("\\\n", " ")
        if file.name == "BUILD.bazel":
            names = re.findall(r'^\s*out\s*=\s*"([\w.-]+)\.ko"', text, re.M)
        else:
            names = []
            for line in re.findall(r"^\s*obj-(?:[ym]|\$[({]CONFIG_\w+[)}])\s*[:+]?=([^#\n]+)", text, re.M):
                names.extend(re.findall(r"(?:^|\s)([\w.-]+)\.o\b", line))
        for name in names:
            if norm(name) in wanted:
                yield norm(name), str(Path(path).parent)


def inventory(dev):
    """Stream the stock partitions. Keep duplicate locations, release each ELF promptly."""
    result = {}
    for path in sorted(dev.stock.rglob("*.ko")):
        rel = path.relative_to(dev.stock)
        part = rel.parts[0] if len(rel.parts) > 1 else "."
        if dev.partitions and part not in dev.partitions:
            continue
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            section = elf.get_section_by_name(".modinfo")
            if section is None:
                raise ConfigError(f"missing .modinfo in {rel}")
            info = dict(s.split("=", 1) for s in section.data().decode(errors="replace").split("\0") if "=" in s)
            name = norm(info.get("name") or legacy_name(elf) or path.stem)
        record = result.setdefault(name, dict(files=[], depends=set()))
        record["files"].append(str(rel))
        record["depends"].update(norm(x) for x in info.get("depends", "").split(",") if x)
    return result


class Plan:
    def __init__(self, dev):
        self.dev = dev
        self.projects = destinations(dev)
        self.errors, self.moves, self.patches, self.rows, self.edges = [], [], [], [], []
        if not self.projects:
            raise ConfigError("select release.workspace or declare release.project entries")
        self.stock = inventory(dev)
        if not self.stock and not dev.raw.get("release", {}).get("kernel_only", False):
            self.errors.append("no selected stock modules, check paths or explicitly select release.kernel_only")
        self.owners = {}
        self.inputs = set()
        self._recipes()
        self._native()
        self._dependencies()
        for item in dev.raw.get("component", []):
            self.add(item["donor"], item["source"], item["project"], item["destination"],
                     item.get("replace", False))
        for name in sorted(self.inputs):
            dev.donor(name).check()

    def add(self, donor, source, project, destination, replace=False):
        if project not in self.projects:
            raise ConfigError(f"unknown release project {project}")
        d = self.dev.donor(donor)
        source, destination = relative(source), relative(destination)
        if not (d.path/source).exists():
            raise ConfigError(f"{donor}: missing {source}")
        self.inputs.add(donor)
        if donor != self.projects[project].seed or source != destination:
            self.moves.append((donor, source, project, destination, replace))

    def _recipes(self):
        for path in sorted(self.dev.modules.glob("*.toml")):
            raw = tomllib.loads(path.read_text())
            r = build.load_recipe(raw)
            d = self.dev.donor(r.donor)
            origin = raw.get("origin", {})
            if origin and (origin["revision"] != d.rev or origin["project"] != d.name or
                           origin["directory"] != r.directory or origin["mount"] != d.mount):
                self.errors.append(f"{r.stem}: origin changed, review the pinned recipe")
            dest = place(self.dev, r)
            if raw.get("destination") and dest != raw["destination"]:
                self.errors.append(f"{r.stem}: destination changed, review the recipe")
            if not dest:
                self.errors.append(f"{r.stem}: unresolved destination")
                continue
            name = norm(r.stem)
            if name in self.owners:
                self.errors.append(f"{name}: multiple adopted recipes")
            project, directory = dest["project"], dest["directory"]
            self.owners[name] = (project, directory, dest["evidence"], r.donor)
            self.add(d.name, r.directory, project, directory)
            for binary in raw.get("binary", []):
                file = d.path/relative(r.directory)/relative(binary["path"])
                if not file.is_file() or build.digest(file) != binary["sha256"]:
                    self.errors.append(f"{r.stem}: shipped object differs from recipe")
            if raw.get("patch"):
                self.patches.append((project, directory, self.dev.modules/relative(raw["patch"])))
            for label in r.dependencies:
                self.edges.append(dict(module=name, needs=label, kind="build-label"))

    def _native(self):
        candidates = defaultdict(set)
        names = set(self.stock)-self.owners.keys()
        for project in self.projects.values():
            if project.seed:
                self.inputs.add(project.seed)
                donor = self.dev.donor(project.seed)
                for name, directory in packages(donor, names):
                    candidates[name].add((project.name, directory))
        base = [p for p in self.projects.values() if p.role == "base"]
        # A common kernel and its external replacement can both contain obj-$(CONFIG_...).
        # A selected Kleaf output list identifies which one the product actually builds.
        declared = {norm(k): v for k, v in self.dev.raw.get("release", {}).get("owners", {}).items()}
        for item in self.dev.raw.get("component", []):
            for module in item.get("modules", []):
                if declared.setdefault(norm(module), item["project"]) != item["project"]:
                    self.errors.append(f"{module}: conflicting component owners")
        for group in self.dev.raw.get("release", {}).get("outputs", []):
            d = self.dev.donor(group["donor"])
            self.inputs.add(d.name)
            file = d.path/relative(group["file"])
            tree = ast.parse(file.read_text())
            values = [ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                      and any(isinstance(t, ast.Name) and t.id == group["variable"] for t in n.targets)]
            if len(values) != 1 or not isinstance(values[0], list):
                raise ConfigError(f"expected one literal output list in {file.name}")
            for item in values[0]:
                if not isinstance(item, str) or not item.endswith(".ko"):
                    raise ConfigError(f"invalid module output {item!r}")
                name = norm(Path(item).stem)
                if declared.setdefault(name, group["project"]) != group["project"]:
                    self.errors.append(f"{name}: conflicting native outputs")
        for name in sorted(names | declared.keys()):
            if name in self.owners:
                if self.owners[name][0] != declared[name]:
                    self.errors.append(f"{name}: recipe conflicts with native outputs")
                continue
            opts = candidates[name]
            explicit = declared.get(name)
            if explicit:
                if explicit not in self.projects:
                    raise ConfigError(f"unknown module owner {explicit}")
                paths = [d for p, d in opts if p == explicit]
                self.owners[name] = (explicit, paths[0] if len(paths) == 1 else ".", "declared", self.projects[explicit].seed)
            elif name in self.dev.ignore and len(base) == 1:
                self.owners[name] = (base[0].name, ".", "base_modules", base[0].seed)
            elif len(opts) == 1:
                project, directory = next(iter(opts))
                self.owners[name] = (project, directory, "native-rule", self.projects[project].seed)
            else:
                self.errors.append(f"{name}: " + (f"ambiguous {sorted(opts)}" if opts else "unplaced"))
        for name in sorted(set(self.stock) | self.owners.keys()):
            project, directory, evidence, donor = self.owners.get(name, ("", "", "unresolved", ""))
            self.rows.append(dict(module=name, project=project, directory=directory,
                                  evidence=evidence, donor=donor, files=self.stock.get(name, {}).get("files", [])))

    def _dependencies(self):
        for name, info in sorted(self.stock.items()):
            for dep in sorted(info["depends"]):
                actual = norm(self.dev.raw.get("release", {}).get("provider", {}).get(dep, dep))
                provider = self.owners.get(actual, ("",))[0]
                if not provider:
                    self.errors.append(f"{name}: missing provider {dep}")
                self.edges.append(dict(module=name, needs=dep, resolved=actual, provider=provider, kind="module"))

    def require(self):
        if self.errors:
            raise ConfigError(f"{len(self.errors)} unresolved release issues: " + " | ".join(self.errors[:5]))

    def report(self):
        return dict(placements=self.rows, dependencies=self.edges, transfers=self.moves, issues=self.errors)

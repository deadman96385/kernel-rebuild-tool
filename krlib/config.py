"""device.toml loading. Everything device-specific lives there, never in code."""
from fnmatch import fnmatchcase
import os
from pathlib import Path
import re
import subprocess

try:
    import tomllib
except ModuleNotFoundError:          # Python < 3.11
    try:
        import tomli as tomllib
    except ModuleNotFoundError:
        from pip._vendor import tomli as tomllib


class ConfigError(Exception):
    pass


def norm(name):
    return name.replace("-", "_")


def git(root, *args):
    p = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)
    if p.returncode:
        raise ConfigError(f"git {args[0]} in {root}: {p.stderr.strip()}")
    return p.stdout.strip()


class Donor:
    def __init__(self, device, raw):
        from .workspace import identifier
        self.name = identifier(raw["name"])
        self.workspace = raw.get("workspace", "")
        self.mount = raw.get("mount", "")
        self.role = raw.get("role", "other")
        self.evidence = raw.get("evidence", "legacy")
        self.links = raw.get("links", [])
        self.path = device.expand_path(raw["path"])
        self.rev = raw["rev"]
        self.url = raw.get("url", "")
        self.defconfig = raw.get("defconfig", [])
        self.prefix = raw.get("source_prefix")

    def check(self):
        """A donor that is dirty or on another revision is not evidence."""
        if not self.path.is_dir():
            raise ConfigError(f"donor {self.name}: {self.path} is missing (git clone {self.url}, checkout {self.rev})")
        if git(self.path, "rev-parse", "HEAD") != self.rev:
            raise ConfigError(f"donor {self.name}: HEAD is not the pinned {self.rev}")
        if git(self.path, "status", "--porcelain", "--untracked-files=no", "--", "."):
            raise ConfigError(f"donor {self.name}: tracked files are modified. Keep edits in work/edits")


class Device:
    def __init__(self, path):
        self.file = Path(path).resolve()
        if not self.file.is_file():
            raise ConfigError(f"{self.file} not found. Start from device.example.toml")
        self.root = self.file.parent
        try:
            self.raw = self.parse(self.file.read_text(encoding="utf-8"))
        except (ValueError, SyntaxError) as exc:
            raise ConfigError(f"{self.file}: invalid TOML ({exc})") from exc
        try:
            self.name = self.raw["name"]
            self.work = Path(os.path.expanduser(self.raw["work"]))
            stock, base = self.raw["stock"], self.raw["base"]
            stock_modules = stock["modules"]
            base_src, base_out, base_arch = base["src"], base["out"], base["arch"]
        except KeyError as exc:
            raise ConfigError(f"{self.file}: missing required key {exc}") from exc
        if not self.work.is_absolute():
            self.work = self.root/self.work
        if mount := self.raw.get("work_mount"):
            mount = Path(mount)
            if not mount.is_mount() or not self.work.resolve().is_relative_to(mount.resolve()):
                raise ConfigError(f"work must be on the mounted filesystem {mount}, check findmnt")
        if re.search(r"\s", str(self.work)):
            raise ConfigError("work: Kbuild cannot use a path containing spaces")
        self.stock = self.expand_path(stock_modules)
        self.partitions = stock.get("partitions", [])
        self.ignore = {norm(s) for s in stock.get("base_modules", [])}
        self.stock_kernel = self.optional(stock.get("kernel"))
        self.stock_config = self.optional(stock.get("config"))
        self.stock_loaded = self.optional(stock.get("loaded"))
        self.stock_dtb = self.optional(stock.get("dtb"))
        self.base = self.expand_path(base_src)
        self.out = self.expand_path(base_out)
        for label, p in (("base.src", self.base), ("base.out", self.out)):
            if re.search(r"\s", str(p)):
                raise ConfigError(f"{label}: Kbuild cannot use a path containing spaces")
        self.base_rev = base.get("rev")
        self.arch = base_arch
        self.vars = self.raw.get("vars", {})
        self.build = self.raw.get("build", {})
        self.donors = [Donor(self, d) for d in self.raw.get("donor", [])]
        from .workspace import projects
        self.donors.extend(Donor(self, d) for d in projects(self))
        for d in self.donors:
            if re.search(r"\s", str(d.path)):
                raise ConfigError(f"donor {d.name}: Kbuild cannot use a path containing spaces")
        if len({d.name for d in self.donors}) != len(self.donors):
            raise ConfigError("donor names must be unique across workspaces")
        mounts = [(d.workspace, d.mount) for d in self.donors if d.workspace]
        if len(set(mounts)) != len(mounts):
            raise ConfigError("duplicate workspace mount")
        for donor in self.donors:
            if donor.prefix is None and donor.workspace and donor.mount:
                base_mount = next((p.mount for p in self.donors
                                   if p.workspace == donor.workspace and p.role == "base"), None)
                if base_mount and donor.role != "base":
                    donor.prefix = os.path.relpath(donor.mount, base_mount)
        self.rules = self.raw.get("rule", [])
        # Large inventories are slow on a Windows mount. `reports` can move them to a Linux folder.
        self.reports = self.expand_path(self.raw["reports"]) if "reports" in self.raw else self.root/"reports"
        # `kr.py --trial NAME` moves source, output and reports to one entry of series.tsv.
        self.trial = os.environ.get("KR_TRIAL") or None
        if self.trial:
            from .patch_series import place
            place(self, self.trial)
        self.modules = self.root/"modules"

    def parse(self, text):
        """device.toml text combined with experiments/*.toml."""
        from .experiments import merge
        return merge(self.root, text)

    def optional(self, value):
        return self.expand_path(value) if value else None

    def expand(self, value):
        return value.replace("${work}", str(self.work)).replace("${root}", str(self.root))

    def expand_path(self, value):
        path = Path(os.path.expanduser(self.expand(value)))
        return path if path.is_absolute() else self.work/path

    def donor(self, name):
        for d in self.donors:
            if d.name == name:
                return d
        raise ConfigError(f"unknown donor {name}")

    def environment(self):
        env = dict(os.environ)
        env.update({k: self.expand(str(v)) for k, v in self.build.get("env", {}).items()})
        extra = [str(self.expand_path(p)) for p in self.build.get("path", [])]
        env["PATH"] = os.pathsep.join(extra + ([env["PATH"]] if env.get("PATH") else []))
        return env

    def make(self, *args):
        output = [] if self.base == self.out else [f"O={self.out}"]
        return ["make", "-C", str(self.base), *output, f"ARCH={self.arch}",
                *(self.expand(a) for a in self.build.get("make", [])), *args]

    def expand_flag(self, flag):
        return re.sub(r"\{project:([\w.+-]+)\}", lambda m: str(self.donor(m[1]).path), flag)

    def freeze_flag(self, donor, flag):
        paths = {str(p.path): "{project:"+p.name+"}" for p in self.donors}
        paths[str(self.base)] = "{srctree}"
        paths[str(donor.path)] = "{donor}"
        for path in sorted(paths, key=len, reverse=True):
            flag = re.sub(re.escape(path)+r"(?=/|$|\s)", lambda _: paths[path], flag)
        return flag

    def rules_for(self, stem):
        """Flags learned from earlier diagnoses, matched by module stem."""
        flags, configs = [], []
        for rule in self.rules:
            if any(fnmatchcase(stem, p) for p in rule["match"]):
                flags += rule.get("flags", [])
                configs += rule.get("config", [])
        return flags, configs

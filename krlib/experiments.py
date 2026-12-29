"""One file per experiment beside device.toml, so parallel work never edits the same file."""
from hashlib import sha256
import json
from pathlib import Path
import re

from . import build
from .config import ConfigError, tomllib

# Groups of named recipes. Selections that change results stay in device.toml.
GROUPS = ("module_trial", "source_trial", "overlay_trial", "source_revision", "driver_benchmark", "control_evidence",
          "compiler_benchmark", "source_bundle", "scout_queue", "field_scout", "unit_trial", "adc_trial",
          "policy_trial", "drivers")


def files(root):
    folder = root/"experiments"
    return sorted(p for p in folder.glob("*.toml") if p.is_file()) if folder.is_dir() else []


def merge(root, text):
    """Combine device.toml with every experiment file. A repeated name is an error, never an override."""
    raw = tomllib.loads(text)
    owner = {(g, n): "device.toml" for g in GROUPS for n in raw.get(g, {})}
    for path in files(root):
        extra = tomllib.loads(path.read_text(encoding="utf-8"))
        for group, items in extra.items():
            if group not in GROUPS or not isinstance(items, dict) or not all(isinstance(v, dict) for v in items.values()):
                raise ConfigError(f"{path.name}: [{group}] is not an experiment group. Keep it in device.toml")
            for name, spec in items.items():
                if (group, name) in owner:
                    raise ConfigError(f"{path.name}: [{group}.{name}] already exists in {owner[group, name]}")
                owner[group, name] = path.name
                raw.setdefault(group, {})[name] = spec
    return raw


def pins(root):
    return {p.name: sha256(p.read_bytes()).hexdigest() for p in files(root)}


def unchanged(root, before):
    """New files are fine while a stage runs. Changed or removed ones are not."""
    now = pins(root)
    return all(now.get(name) == digest for name, digest in before.items())


def split(text):
    """Move experiment tables out of device.toml. Return the shorter text and one text per group."""
    kept, moved, pending, target = [], {}, [], None
    for line in text.splitlines(keepends=True):
        if re.match(r"\s*(#|$)", line):
            pending.append(line)                           # a comment belongs to the table that follows it
            continue
        if m := re.match(r"\s*\[\[?\s*([\w-]+)", line):
            target = moved.setdefault(m[1], []) if m[1] in GROUPS else None
        (kept if target is None else target).extend([*pending, line])
        pending = []
    (kept if target is None else target).extend(pending)
    return "".join(kept), {g: "".join(lines).strip("\n")+"\n" for g, lines in moved.items()}


def migrate(dev, apply=False):
    text = dev.file.read_text(encoding="utf-8")
    short, groups = split(text)
    before, after = tomllib.loads(text), tomllib.loads(short)
    for group, body in groups.items():
        for key, value in tomllib.loads(body).items():
            after.setdefault(key, {}).update(value)
    if before != after:
        raise ConfigError("the split would change a setting. A value may contain a line that looks like a table header")
    folder = dev.root/"experiments"
    for group in groups:
        if (folder/(group+".toml")).exists():
            raise ConfigError(f"experiments/{group}.toml already exists")
    if apply and groups:
        for group, body in groups.items():
            build.put(folder/(group+".toml"), body)
        try:
            build.put(dev.file, short)
            if merge(dev.root, short) != dev.raw:
                raise ConfigError("configuration changed during the split")
        except BaseException:
            build.put(dev.file, text)
            for group in groups:
                (folder/(group+".toml")).unlink()
            raise
    return {g: len(tomllib.loads(b)[g]) for g, b in groups.items()}, len(text), len(short)


SCRIPT = '''"""{title}

Question:
Result:
"""
import sys

from krlib.config import Device

dev = Device(sys.argv[1])
print(dev.name)
'''


def scratch(dev, name, title=""):
    """Create work/scratch/NAME/run.py on the Linux filesystem, ready to import krlib."""
    from .workspace import identifier
    folder = dev.work/"scratch"/identifier(name)
    path = folder/"run.py"
    if not path.exists():
        build.put(path, SCRIPT.format(title=title or name))
    return path


def scratch_list(dev):
    """Name, title and whether a result was written down."""
    for path in sorted((dev.work/"scratch").glob("*/run.py")):
        text = path.read_text(errors="replace")
        result = re.search(r"^Result:[ \t]*(\S.*)$", text, re.M)
        yield path.parent.name, text.lstrip('"').splitlines()[0], result[1] if result else ""

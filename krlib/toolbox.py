"""Reach every standalone krlib tool from kr.py. New modules with a __main__ block appear by themselves."""
import ast
from pathlib import Path
import re
import runpy
import sys
import warnings

from .config import ConfigError

HERE = Path(__file__).resolve().parent
# These run without a device file, or are copied into an exported bundle.
NO_DEVICE = {"independent_build", "image_diff", "donor_base", "overlay_source"}


# Categorized display for `kr.py tool` so users and LLMs aren't hit with a 62-line flat wall.
CATEGORIES = (
    ("Kernel & Image Analysis", (
        "kernel_report", "image_diff", "kernel_exports", "kernel_calls", "kernel_debug",
        "kernel_drift", "kernel_bugs", "arm64_sites", "open_report", "overlay_source",
        "overlay_trial", "initramfs_trial", "hardware_observe",
    )),
    ("Trials, Builds & Source Attribution", (
        "patch_series", "source_versions", "try_source", "link_guard", "reclaim",
        "donor_base", "independent_build", "source_bundle", "source_control",
        "source_drift", "source_revision", "module_diff", "module_incremental",
        "compiler_benchmark", "compiler_regressions", "driver_benchmark",
    )),
    ("Bundles & Staging Queues", (
        "bundle_audit", "bundle_dependencies", "bundle_layer", "bundle_profile",
        "bundle_registration", "bundle_supplement", "publish_queue", "stage_queue",
        "replay_supplement",
    )),
    ("Legacy ARM Scouting & Corpus", ()),
)


def categorized():
    """Return [(category_name, [(tool_name, summary, style), ...]), ...]."""
    tools = index()
    assigned = set()
    groups = []
    for title, names in CATEGORIES:
        if names:
            items = [(n, *tools[n]) for n in names if n in tools]
            assigned.update(n for n, _, _ in items)
            if items:
                groups.append((title, items))
        else:
            rest = [(n, *tools[n]) for n in sorted(tools) if n not in assigned]
            if rest:
                groups.append((title, rest))
    return groups
# Former names, so that notes and scripts keep working. They are not listed.
FORMER = {"arm64_report": "kernel_report", "arm64_versions": "source_versions", "arm64_calls": "kernel_calls",
          "arm64_drift": "kernel_drift", "arm64_exports": "kernel_exports", "arm64_debug": "kernel_debug",
          "arm64_source": "kernel_bugs"}


def _detect_style(stem, tree, text):
    """Determine how a standalone tool receives device.toml: none, option, or positional."""
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "TOOL_DEVICE" and isinstance(node.value, ast.Constant):
                    if node.value.value in ("none", "option", "positional"):
                        return node.value.value
    if stem in NO_DEVICE:
        return "none"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            for arg in node.args:
                if isinstance(arg, ast.Constant) and arg.value == "--device":
                    return "option"
    return "positional"


def index():
    """Module name to (summary, how it takes the device)."""
    found = {}
    for path in sorted(HERE.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        if not re.search(r'^if __name__ == ["\']__main__["\']:', text, re.M):
            continue
        tree = ast.parse(text)
        doc = (ast.get_docstring(tree) or "").splitlines()
        style = _detect_style(path.stem, tree, text)
        found[path.stem] = doc[0] if doc else "", style
    return found


def standalone(name, args):
    """True for the list, for help and for tools that take no device file."""
    if not name or bool({"-h", "--help"} & set(args)):
        return True
    resolved = FORMER.get(name.replace("-", "_"), name.replace("-", "_"))
    tools = index()
    return resolved in NO_DEVICE or (resolved in tools and tools[resolved][1] == "none")


def run(device, name, args):
    name = name.replace("-", "_")
    name = FORMER.get(name, name)
    tools = index()
    if name not in tools:
        raise ConfigError(f"unknown tool {name}. Run `tool` for the list")
    style = tools[name][1]
    # Keep the module's own parser and checks. Its help works without a device.
    prefix = [] if style == "none" or {"-h", "--help"} & set(args) else (
        ["--device", str(device)] if style == "option" else [str(device)])
    before = sys.argv
    sys.argv = [f"kr.py tool {name}", *prefix, *args]
    try:
        with warnings.catch_warnings():
            # Running a module that something else imported is fine here. Both copies only define functions.
            warnings.filterwarnings("ignore", category=RuntimeWarning, module="runpy")
            runpy.run_module("krlib."+name, run_name="__main__", alter_sys=False)
    finally:
        sys.argv = before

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
NO_DEVICE = {"independent_build"}


# Former names, so that notes and scripts keep working. They are not listed.
FORMER = {"arm64_report": "kernel_report", "arm64_versions": "source_versions", "arm64_calls": "kernel_calls",
          "arm64_drift": "kernel_drift", "arm64_exports": "kernel_exports", "arm64_debug": "kernel_debug",
          "arm64_source": "kernel_bugs"}


def index():
    """Module name to (summary, how it takes the device)."""
    found = {}
    for path in sorted(HERE.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        if not re.search(r'^if __name__ == "__main__":', text, re.M):
            continue
        doc = (ast.get_docstring(ast.parse(text)) or "").splitlines()
        style = "none" if path.stem in NO_DEVICE else "option" if '"--device"' in text else "positional"
        found[path.stem] = doc[0] if doc else "", style
    return found


def standalone(name, args):
    """True for the list, for help and for tools that take no device file."""
    return not name or bool({"-h", "--help"} & set(args)) or name.replace("-", "_") in NO_DEVICE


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

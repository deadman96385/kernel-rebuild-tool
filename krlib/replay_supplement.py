"""Check additional evidence without modifying a configuration used by a running stage."""
import argparse

from . import bundle_audit, bundle_dependencies, bundle_registration, control_evidence, driver_benchmark
from .config import Device, tomllib
from .corpus_profile import require
from .workspace import identifier


def attach(dev, extra):
    allowed = {"source_bundle", "control_evidence", "driver_benchmark", "module_trial", "overlay_trial"}
    require(extra and extra.keys() <= allowed, "expected supplemental proof recipes")
    for group, items in extra.items():
        require(isinstance(items, dict) and items, "empty or invalid recipe group")
        for name, spec in items.items():
            existing = dev.raw.get(group, {})
            require(identifier(name) == name and isinstance(spec, dict) and spec
                    and (name not in existing or existing[name] == spec), "recipe would replace an existing control")
            if group == "module_trial":
                from .corpus_modules import probe_parent
                require("unit_donor" in spec and probe_parent(spec) in existing,
                        "expected a pinned unit donor with an established compiler control")
    for group, items in extra.items():
        dev.raw.setdefault(group, {}).update(items)
    return dev


def replay(dev, supplement, recipe, runs):
    supplement, recipe = identifier(supplement), identifier(recipe)
    root = dev.root/"trials"
    path = root/(supplement+".toml")
    require(path.resolve() == path and path.is_file(), "unexpected supplement path")
    extra = tomllib.loads(path.read_text())
    attach(dev, extra)
    groups = [group for group, items in extra.items() if recipe in items]
    require(len(groups) == 1, "unknown or ambiguous recipe")
    group, = groups
    if group == "source_bundle":
        require(1 <= len(runs) <= 2, "select one or two archived builds")
        audit = bundle_audit.audit(dev, recipe, runs, check=True)
        out = dev.reports/"source-bundles"/recipe
        for label in runs:
            for prefix, method in (("dependencies", bundle_dependencies.run),
                                   ("registrations", bundle_registration.run)):
                directory = out/(prefix+"-"+label)
                if directory.exists():
                    options = dict(output=directory) if prefix == "dependencies" else {}
                    method(dev, recipe, label, check=True, **options)
        return audit.get("repeat", audit["runs"][runs[0]]["elf_status"])
    if group == "module_trial":
        from .module_probe import run
        require(len(runs) == 1, "select the primary module build")
        report = run(dev, runs[0], recipe, check=True)
        return {k: len(report[k]) for k in ("gains", "losses")}
    require(not runs, "unexpected build arguments")
    if group == "overlay_trial":
        from .overlay_trial import run
        report = run(dev, recipe, check=True)
        return {src: len(unit["changes"]["stock"]) for src, unit in report["units"].items()}
    if group == "driver_benchmark":
        return driver_benchmark.run(dev, recipe, check=True)["changes"]
    return len(control_evidence.run(dev, recipe, check=True)["callers"])


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("device", "supplement", "recipe"):
        p.add_argument(name)
    p.add_argument("runs", nargs="*")
    args = p.parse_args()
    print(replay(Device(args.device), args.supplement, args.recipe, args.runs))

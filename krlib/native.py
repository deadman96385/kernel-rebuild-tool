"""Native builds run in a disposable workspace, never in a source checkout."""
import os
from pathlib import Path
import re
import subprocess

from .config import ConfigError


def relative(value):
    if not isinstance(value, str) or not re.fullmatch(r"[\w.+/-]+", value) or \
            Path(value).is_absolute() or ".." in Path(value).parts or ".git" in Path(value).parts:
        raise ConfigError(f"unsafe workspace path: {value!r}")
    return Path(value).as_posix()


def tree_goals(cfg):
    """Kbuild accepts flat ARM and vendor-prefixed ARM64 DT targets."""
    goals = []
    for goal in cfg.get("goals", []):
        if goal == "dtbs":
            goals.append(goal)
        elif isinstance(goal, str) and goal.endswith((".dtb", ".dtbo")):
            if relative(goal) != goal or goal.startswith("-"):
                raise ConfigError(f"invalid device tree target {goal!r}")
            goals.append(goal)
    return goals


def trees_only(cfg):
    if cfg.get("backend") != "kbuild":
        raise ConfigError("--dtbs-only requires native.backend = kbuild")
    return dict(cfg, goals=tree_goals(cfg) or ["dtbs"], external=[])


def tree_outputs(root, cfg, arch):
    """Resolve selected outputs and parse each flattened tree before accepting it."""
    if cfg.get("backend") != "kbuild" or not (goals := tree_goals(cfg)):
        return []
    base = root/"out/kernel/arch"/relative(arch)/"boot/dts"
    files = {base/g for g in goals if g != "dtbs"}
    if "dtbs" in goals:
        files.update(p for p in base.rglob("*") if p.suffix in (".dtb", ".dtbo"))
    if not files:
        raise ConfigError("dtbs produced no device trees, check defconfig and board selection")
    for rel in cfg.get("artifacts", {}):
        target = root/relative(rel)
        if target.is_relative_to(base) and target.suffix in (".dtb", ".dtbo") and target not in files:
            raise ConfigError(f"declared device tree missing from selected outputs: {rel}")
    for path in sorted(files):
        if not path.resolve().is_relative_to(root) or not path.is_file():
            raise ConfigError(f"missing or unsafe device tree {path.relative_to(root)}")
        check = subprocess.run(["dtc", "-q", "-I", "dtb", "-O", "dts", "-o", os.devnull, str(path)],
                               capture_output=True, text=True)
        if check.returncode:
            raise ConfigError(f"invalid device tree {path.name}: {check.stderr.strip()}")
    return sorted(files)


def commands(root, cfg, arch, jobs):
    """Yield argv and cwd pairs. No shell, fallback to stock objects or implicit download."""
    if jobs < 1:
        raise ConfigError("jobs must be positive")
    backend = cfg.get("backend")
    if backend == "kleaf":
        label = cfg.get("target", "")
        if not re.fullmatch(r"//[\w./+-]*:[\w.+-]+", label):
            raise ConfigError("native.target must be a Kleaf label")
        yield root, ["tools/bazel", "--batch", "run", "--config=local", "--repository_disable_download",
                     f"--jobs={jobs}", f"--action_env=KLEAF_MAKE_JOBS={jobs}", label]
    elif backend == "kbuild":
        src = root / relative(cfg["kernel"])
        trees = tree_goals(cfg)
        goals = cfg.get("goals", ["all", "modules"])
        options = [cfg["defconfig"], *cfg.get("make", []), *(g for g in goals if g not in trees)]
        for value in options:
            if not isinstance(value, str) or value.startswith("-") or "/" in value or \
                    not re.fullmatch(r"[\w.+-]+(?:=[\w.,+=-]+)?", value) or \
                    value.partition("=")[0] in {"M", "O", "TOP", "ARCH", "KBUILD_OUTPUT", "KBUILD_EXTMOD",
                                                  "KBUILD_EXTRA_SYMBOLS", "KBUILD_MIXED_TREE", "KCONFIG_CONFIG"}:
                raise ConfigError(f"unsupported native make argument {value!r}")
        args = ["make", f"O={root}/out/kernel", f"ARCH={arch}", f"-j{jobs}", *cfg.get("make", [])]
        yield src, args + [cfg["defconfig"]]
        yield src, args + goals
        for item in cfg.get("external", []):
            yield src, args + [f"M={root / relative(item)}", f"TOP={root}", "modules"]
    else:
        raise ConfigError("set native.backend to kleaf or kbuild")


def run_build(root, cfg, arch, jobs, env, log):
    clean = {k: v for k, v in env.items() if k not in (
        "KBUILD_EXTRA_SYMBOLS", "KBUILD_MIXED_TREE", "KBUILD_EXTMOD", "KBUILD_OUTPUT",
        "KCONFIG_CONFIG", "MAKEFLAGS", "M", "O", "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")}
    clean.update(GIT_ALLOW_PROTOCOL="file", GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")
    with log.open("w") as stream:
        for cwd, argv in commands(root, cfg, arch, jobs):
            print("+", *argv, file=stream, flush=True)
            result = subprocess.run(argv, cwd=cwd, env=clean, stdout=stream, stderr=subprocess.STDOUT)
            if result.returncode:
                raise ConfigError(f"{argv[0]} exited {result.returncode}, see {log}")

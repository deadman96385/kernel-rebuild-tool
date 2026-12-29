"""Offline release verification and machine-readable reports."""
from collections import Counter
import json
import os
import re
from pathlib import Path
import shutil
import tempfile

from . import assembly, build, builtins, image, native, stock as firmware, workspace
from .config import ConfigError, git, norm
from .elfmod import Module, compare
from .plan import Plan, inventory
from types import SimpleNamespace


def report(dev, name, data, *, quiet=False):
    path = dev.reports/(name+".json")
    data["hardware"] = dev.raw.get("boot_test", {}).get("result", "never booted")
    build.put(path, json.dumps(data, sort_keys=True, indent=2)+"\n")
    if not quiet:
        print(path)


def tools(dev, root):
    """Mount only declared, pinned local build dependencies, outside release Git trees."""
    cfg = dev.raw["native"]
    projects = list(cfg.get("tool", []))
    links = list(cfg.get("link", []))
    if "tool_manifest" in cfg:
        mirror = dev.expand_path(cfg["tool_root"])
        for node in workspace.manifest(dev.expand_path(cfg["tool_manifest"])):
            if node.get("remote") != cfg.get("tool_remote", "aosp"):
                continue
            mount = native.relative(node.get("path", node.attrib["name"]))
            projects.append(dict(path=str(mirror/mount), mount=mount, rev=node.get("revision", "")))
            for link in node.findall("linkfile"):
                if link.get("dest") in cfg.get("skip_tool_links", []):
                    continue
                links.append(dict(src=str(Path(mount)/native.relative(link.attrib["src"])),
                                  dest=link.attrib["dest"]))
    for tool in projects:
        source = dev.expand_path(tool["path"])
        dest = assembly.check_path(root, tool["mount"])
        if "rev" in tool:
            if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", tool["rev"]):
                raise ConfigError(f"unverified tool revision for {tool['mount']}")
            assembly.checkout(source, tool["rev"], dest)
        elif source.is_file() and tool.get("sha256") == build.digest(source):
            if dest.exists():
                raise ConfigError(f"tool collides with {dest}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, dest)
        else:
            raise ConfigError(f"tool {tool['mount']} needs a pinned Git revision or matching file digest")
    for link in links:
        src = root/native.relative(link["src"])
        dest = assembly.check_path(root, link["dest"])
        if not src.exists() or not src.resolve().is_relative_to(root) or dest.exists():
            raise ConfigError(f"invalid native link {link['dest']}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.symlink_to(os.path.relpath(src, dest.parent))


def inspect(plan, root, cfg):
    """Verify built providers, kernel exports, stock copies and declared artifacts separately."""
    files, errors, copies = {}, [], []
    kernel = {}
    for rel in cfg.get("symvers", []):
        for line in (root/native.relative(rel)).read_text().splitlines():
            cols = line.split()
            if len(cols) >= 3 and cols[2] == "vmlinux":
                kernel[cols[1]] = int(cols[0], 16)
    for rel in cfg["outputs"]:
        directory = root/native.relative(rel)
        if not directory.is_dir():
            errors.append(f"missing output directory {rel}")
        for file in sorted(directory.rglob("*.ko")):
            if not file.resolve().is_relative_to(root):
                raise ConfigError(f"output escapes workspace: {file.name}")
            name = norm(file.stem)
            if name in files and files[name] != file:
                errors.append(f"duplicate module {name}")
            files[name] = file
    providers, users, needs = {}, {}, {}
    for name, file in files.items():
        mod = Module(file)
        actual = norm((mod.field("name") or [file.stem])[0])
        if name != actual:
            errors.append(f"{file.name}: declares {actual}")
        for symbol, crc in mod.exports.items():
            if symbol in providers and providers[symbol][0] != name:
                errors.append(f"multiple providers for {symbol}")
            providers[symbol] = (name, crc)
        users[name] = (mod.imports, mod.versions)
        needs[name] = {norm(dep) for v in mod.field("depends") for dep in v.split(",") if dep}
    for name, (imports, versions) in users.items():
        for dep in sorted(needs[name]-files.keys()):
            errors.append(f"{name}: missing built dependency {dep}")
        for symbol in sorted(imports | versions.keys()):
            have = providers.get(symbol, ("vmlinux", kernel.get(symbol)))[1]
            if have is None and kernel:
                errors.append(f"{name}: unresolved symbol {symbol}")
            elif have is not None and symbol in versions and versions[symbol] != have:
                errors.append(f"{name}: incompatible symbol {symbol}")
    if files and not kernel:
        errors.append("set native.symvers to fresh outputs containing the vmlinux exports")
    for name in sorted(plan.owners.keys()-files.keys()):
        errors.append(f"missing built module {name}")
    for name in sorted(files.keys()-plan.owners.keys()):
        errors.append(f"undeclared built module {name}")
    for name, item in plan.stock.items():
        if name not in files:
            continue
        aliases = plan.dev.raw.get("release", {}).get("provider", {})
        for dep in item["depends"] & aliases.keys():
            if norm(aliases[dep]) not in needs[name]:
                errors.append(f"{name}: mapped dependency {aliases[dep]} absent from built module")
        for rel in item["files"]:
            row = compare(plan.dev.stock/rel, files[name])
            copies.append(dict(file=rel, module=name, status=row["status"], detail=row.get("detail", "")))
    artifacts = {}
    for rel, expected in cfg.get("artifacts", {}).items():
        path = root/native.relative(rel)
        if not path.is_file() or not path.stat().st_size or not path.resolve().is_relative_to(root):
            errors.append(f"missing artifact {rel}")
            continue
        artifacts[rel] = build.digest(path)
        if expected != "present" and expected != artifacts[rel]:
            errors.append(f"artifact mismatch {rel}")
    if not files and not artifacts:
        errors.append("no native outputs found")
    return dict(built_modules=len(files), artifacts=artifacts, issues=errors, comparisons=copies,
                binary=Counter(c["status"] for c in copies))


def build_workspace(dev, root, jobs, dtbs_only=False, builtins_only=False):
    cfg = dev.raw.get("native", {})
    if not cfg:
        raise ConfigError("configure [native] first")
    if dtbs_only:
        cfg = native.trees_only(cfg)
    if builtins_only:
        target = cfg.get("compare_kernel", "")
        if cfg.get("backend") != "kbuild" or Path(target).name not in ("Image", "zImage"):
            raise ConfigError("--builtins requires Kbuild and native.compare_kernel pointing to Image or zImage")
        cfg = dict(cfg, goals=[Path(target).name], external=[])
    tools(dev, root)
    if cfg.get("stock_config"):
        if cfg.get("backend") != "kbuild" or cfg["defconfig"] != "olddefconfig":
            raise ConfigError("native.stock_config requires Kbuild with defconfig = olddefconfig")
        config = assembly.check_path(root, "out/kernel/.config")
        config.parent.mkdir(parents=True, exist_ok=True)
        with config.open("xb") as stream:
            stream.write(firmware.config_bytes(dev))
    env = {key: os.environ[key] for key in ("HOME", "USER", "LOGNAME", "TERM", "LANG", "TZ")
           if key in os.environ}
    extra = [str(root/native.relative(p)) for p in cfg.get("path", [])]
    env["PATH"] = os.pathsep.join(extra + [os.defpath, "/usr/sbin"])
    dev.reports.mkdir(parents=True, exist_ok=True)
    log = "dtbs.log" if dtbs_only else "native.log"
    native.run_build(root, cfg, dev.arch, jobs, env, dev.reports/log)
    trees = {}
    for path in native.tree_outputs(root, cfg, dev.arch):
        rel = path.relative_to(root).as_posix()
        trees[rel] = build.digest(path)
        expected = cfg.get("artifacts", {}).get(rel, "present")
        if expected not in ("present", trees[rel]):
            raise ConfigError(f"device tree digest mismatch {rel}")
    return trees


def kernel_result(dev, root, cfg):
    result = {}
    if cfg.get("stock_config"):
        expected = firmware.options(firmware.config_bytes(dev))
        current = firmware.options((root/"out/kernel/.config").read_bytes())
        result["config_delta"] = dict(removed=sorted(expected-current), added=sorted(current-expected))
    if "compare_kernel" in cfg:
        if not dev.stock_kernel:
            raise ConfigError("native.compare_kernel requires stock.kernel")
        path = root/native.relative(cfg["compare_kernel"])
        if not path.resolve().is_relative_to(root) or not path.is_file():
            raise ConfigError(f"missing or unsafe built kernel: {path}")
        result["kernel"] = image.compare(dev.stock_kernel, path)
    return result


def native_trial(dev, args):
    """Exercise original build rules before adopting any single module."""
    donors = [d for d in dev.donors if d.workspace == args.workspace]
    if not donors:
        raise ConfigError(f"unknown workspace {args.workspace}")
    report(dev, "dtbs" if args.dtbs_only else "native", dict(workspace=args.workspace, build="incomplete"), quiet=True)
    with tempfile.TemporaryDirectory(dir=dev.work, prefix="native-") as tmp:
        root = Path(tmp)
        links = []
        for d in sorted(donors, key=lambda x: len(Path(x.mount).parts)):
            d.check()
            dest = assembly.check_path(root, d.mount)
            if dest.exists():
                raise ConfigError(f"overlapping mount {d.mount}")
            if git(d.path, "rev-parse", "--show-prefix"):
                dest.mkdir(parents=True)
                assembly.transfer(d, ".", d.mount, ".", False, root, set())
            else:
                assembly.checkout(d.path, d.rev, dest)
            for item in d.links:
                links.append((dest/native.relative(item["src"]), item["dest"]))
        assembly.make_links(root, links)
        edits = {}
        if args.builtins or dev.raw.get("builtins", {}).get("integrate"):
            base = [d for d in donors if d.role == "base"]
            if len(base) != 1 or base[0].mount != dev.raw.get("native", {}).get("kernel"):
                raise ConfigError("select a workspace with one base mounted at native.kernel")
            edits = builtins.overlay(dev, base[0], root/base[0].mount)
        trees = build_workspace(dev, root, args.jobs, args.dtbs_only, args.builtins)
        if args.dtbs_only:
            dest = Path(tempfile.mkdtemp(prefix="dtbs-", dir=dev.work))
            for rel in trees:
                (dest/rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(root/rel, dest/rel)
            report(dev, "dtbs", dict(workspace=args.workspace, build="completed",
                                      directory=str(dest), artifacts=trees))
            print(dest)
            return
        cfg = dev.raw["native"]
        result = kernel_result(dev, root, cfg)
        if edits:
            result["edits"] = edits
        if args.builtins:
            trial = root/native.relative(cfg["compare_kernel"])
            patterns = dev.raw.get("builtins", {}).get("symbols")
            result["builtins"] = builtins.inventory(dev, trial, patterns, "native-builtins")
            print(dict(result["builtins"]["counts"]))
        files = [str(p.relative_to(root)) for folder in cfg.get("outputs", [])
                 for p in (root/native.relative(folder)).rglob("*.ko")]
        report(dev, "native", dict(workspace=args.workspace, build="completed",
                                    modules=sorted(files), device_trees=trees, **result))


def verify(dev, args):
    # Read the reviewed plan and assembled projects. The original donors may be offline.
    cfg = dev.raw.get("native", {})
    path = assembly.output(dev)/"manifest/default.xml"
    lock = json.loads((dev.reports/"release-lock.json").read_text())
    if lock["manifest"] != build.digest(path):
        raise ConfigError("manifest changed since planning, run manifest again")
    with tempfile.TemporaryDirectory(dir=dev.work, prefix="verify-") as tmp:
        root = Path(tmp)
        assembly.restore(dev, root)
        result = dict(checkout="verified", build="not run", issues=[])
        if not args.audit_only:
            if "outputs" not in cfg:
                raise ConfigError("configure [native] and outputs first")
            stock = inventory(dev)
            if sorted(stock) != lock["stock"]:
                raise ConfigError("stock selection changed, run manifest again")
            plan = SimpleNamespace(dev=dev, stock=stock, owners=lock["owners"])
            result["device_trees"] = build_workspace(dev, root, args.jobs)
            result.update(kernel_result(dev, root, cfg))
            if "kernel" in result:
                cfg = dict(cfg, artifacts={cfg["compare_kernel"]: "present", **cfg.get("artifacts", {})})
            if result["device_trees"]:
                cfg = dict(cfg, artifacts={**result["device_trees"], **cfg.get("artifacts", {})})
            result.update(inspect(plan, root, cfg), build="completed")
            if args.require_match and any(r["status"] != "match" for r in result["comparisons"]):
                result["issues"].append("binary comparison differs from stock")
            if args.require_match and result.get("kernel", {}).get("status") == "different":
                result["issues"].append("kernel comparison differs from stock")
            if args.require_match and any(result.get("config_delta", {}).values()):
                result["issues"].append("Kbuild config differs from stock")
        return result


def cli(sub):
    trial = sub.add_parser("native")
    trial.add_argument("workspace")
    mode = trial.add_mutually_exclusive_group()
    mode.add_argument("--builtins", action="store_true", help="apply built-in edits, build the ARM kernel and compare text")
    mode.add_argument("--dtbs-only", action="store_true",
                       help="build and retain Kbuild DT targets only (defaults to dtbs)")
    trial.add_argument("-j", "--jobs", type=int, default=4)
    for name in ("layout", "placement", "dependencies"):
        sub.add_parser(name)
    sub.add_parser("manifest").add_argument("--commit", action="store_true", help="commit the local manifest")
    parser = sub.add_parser("assemble")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--dry-run", action="store_true", help="check in disposable Git trees")
    group.add_argument("--commit", action="store_true", help="commit the new local trees after checking")
    parser = sub.add_parser("release-check")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--audit-only", action="store_true", help="only restore and audit the pinned projects")
    group.add_argument("--require-match", action="store_true", help="also fail on binary differences")
    parser.add_argument("-j", "--jobs", type=int, default=4)


def dispatch(dev, args):
    cmd = args.command
    if cmd == "layout":
        return report(dev, cmd, dict(projects=workspace.catalog(dev)))
    if cmd == "native":
        return native_trial(dev, args)
    if cmd == "release-check":
        report(dev, cmd, dict(checkout="pending", build="not verified", issues=["verification incomplete"]))
        result = verify(dev, args)
        report(dev, cmd, result)
        if result["issues"]:
            raise ConfigError(f"{len(result['issues'])} release issues: " + " | ".join(result["issues"][:4]))
        print("Checkout audit passed" if args.audit_only else f"Native build passed. Binary comparisons {dict(result['binary'])}")
        return
    plan = Plan(dev)
    if cmd == "manifest":
        plan.require()
        path = assembly.write_manifest(dev, args.commit)
        report(dev, "release-lock", dict(manifest=build.digest(path), owners=plan.owners, stock=sorted(plan.stock)))
        print(path)
    elif cmd in ("placement", "dependencies"):
        report(dev, cmd, plan.report())
        plan.require()
    elif cmd == "assemble":
        report(dev, cmd, plan.report())
        assembly.assemble(plan, args.dry_run, args.commit)
        print("Preview verified" if args.dry_run else assembly.output(dev))

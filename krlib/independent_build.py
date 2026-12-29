"""Build the exported source without a donor checkout, stock files or kernel-rebuild."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess


def digest(path):
    h = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sources(root):
    index = {}
    for base, dirs, files in os.walk(root):
        for name in sorted(dirs+files):
            path = Path(base)/name
            if path.is_symlink():
                require(path.resolve().is_relative_to(root), f"external source link {path}")
                item = ["link", os.readlink(path)]
            elif path.is_dir():
                continue
            else:
                require(path.is_file(), f"unexpected source entry {path}")
                item = ["file", path.stat().st_mode & 0o111, digest(path)]
            index[path.relative_to(root).as_posix()] = item
    return index


def sdk_launcher(sdk, cfg):
    for rel, key in (("isolated-clang", "launcher_sha256"), ("metadata/package.json", "manifest_sha256"),
                     ("isolation/root/usr/bin/bwrap", "sandbox_sha256")):
        require(digest(sdk/rel) == cfg[key], f"changed {rel}")
    expected = json.loads((sdk/"metadata/package.json").read_bytes())["files"]
    package = sdk/"package"
    found = {}
    for path in package.rglob("*"):
        require(not path.is_symlink(), "unexpected compiler link")
        if not path.is_dir():
            found[path.relative_to(package).as_posix()] = digest(path)
    require(found == expected, "changed compiler package")
    return sdk/"isolated-clang"


def binutils_flags(folder, pins):
    """Make variables for a pinned set of GNU binary utilities. The linker decides section and symbol layout."""
    if not pins:
        require(folder is None, "this bundle uses the installed binary utilities")
        return []
    require(folder is not None, "this bundle needs --binutils")
    require(not any(c.isspace() for c in str(folder)), "unsafe binary utility path")
    for name, entry in pins.items():
        require(digest(folder/entry["file"]) == entry["sha256"], f"changed {entry['file']}")
    return [f"{name}={folder/entry['file']}" for name, entry in sorted(pins.items())]


KBUILD_FILTER = "ifdef KR_MODULES\nobj-m := $(filter $(KR_MODULES),$(obj-m))\nendif\n"


def module_steps(steps, files):
    """Check an ordered list of partial module builds. Each sees only the exports of the steps it names.

    Vendors often build each folder of an external module package separately. Imports from a folder that a
    build cannot see get no version record and no dependency entry in the finished module."""
    done, used = [], []
    for step in steps:
        require(step.keys() == {"name", "files", "sees"} and re.fullmatch(r"[\w-]+", step["name"])
                and step["name"] not in done and set(step["sees"]) <= set(done) and step["files"], "invalid module step")
        done.append(step["name"])
        used += step["files"]
    require(sorted(used) == sorted(files), "module steps must cover every module once")
    return steps


def debug_flags(selection, run, sdk):
    """GNU as writes its own DWARF for .S inputs when clang uses -no-integrated-as."""
    if not selection.get("stable_debug_paths"):
        require(not selection.get("map_assembler_paths"), "assembler mapping requires stable debug paths")
        return [], []
    roots = [str(run)+"=/kernel"]
    if selection.get("map_assembler_paths"):
        roots.append(str(sdk/"package")+"=/sdk")
        require(all(not any(c.isspace() or c in ",=" for c in str(p)) for p in (run, sdk)),
                "unsafe debug prefix")
    flags = ["-fdebug-prefix-map="+root for root in roots]
    assembler = ["-Wa,--debug-prefix-map="+root for root in roots] if len(roots) > 1 else []
    return flags, flags+assembler


def run(base, sdk, output, jobs, binutils=None):
    recipe = json.loads((base/"build.json").read_bytes())
    require(jobs > 0 and not output.exists() and not output.is_relative_to(base)
            and not any(c.isspace() for c in str(output)), "choose a fresh output outside the source bundle")
    launcher = sdk_launcher(sdk, recipe["sdk"])
    linker = binutils_flags(binutils, recipe.get("binutils"))
    inputs = base/"inputs"
    require(sources(inputs) == json.loads((base/"sources.json").read_bytes()), "changed source bundle")
    run = output/"linked/rebuild"
    tree = run/"tree"
    out = run/"out/kernel"
    tmp = run/"tmp"
    output.mkdir(parents=True)
    shutil.copytree(inputs/"tree", tree, symlinks=True)
    shutil.copytree(inputs/"bin", run/"bin")
    tmp.mkdir()
    out.mkdir(parents=True)
    shutil.copyfile(inputs/"seed.config", out/".config")
    env = dict(recipe["environment"], PATH=str(run/"bin")+":/usr/bin:/bin", LC_ALL="C",
               TZ="UTC", KR_TRIAL_CC=str(launcher), TMPDIR=str(tmp))
    opts = ["make", "--output-sync=target", "-C", str(tree), "O="+str(out), "-j"+str(jobs),
            *recipe["make"], *linker, "LOCALVERSION="+recipe["suffix"],
            "CONFIG_MODULE_SIG_KEY=certs/reproduction.x509.pem"]
    artifacts = {}

    def make(goal, args=(), **extra):
        with (output/"build.log").open("ab") as log:
            subprocess.run([*opts, *args, goal], cwd=tree, env=dict(env, **extra),
                           stdout=log, stderr=subprocess.STDOUT, check=True)

    make("olddefconfig")
    debug, asm_flags = debug_flags(recipe["selection"], run, sdk)
    if asm_flags:
        env["KAFLAGS"] = " ".join(asm_flags)
    make("zImage", KCFLAGS=" ".join(recipe["flags"]+debug))
    for name in (".config", "Module.symvers", "arch/arm/boot/Image", "arch/arm/boot/zImage",
                 "usr/initramfs_data.cpio.gz", "certs/signing_key.x509", "vmlinux"):
        artifacts[name] = digest(out/name)
    require(artifacts["certs/signing_key.x509"] == recipe["public_certificate"], "different build certificate")
    require(artifacts[".config"] == recipe["config"], "kernel configuration drift")
    require((out/"include/config/kernel.release").read_text().strip() == recipe["release"], "release drift")
    for label, group in recipe["modules"].items():
        folder = output/"module-trials"/label/"build"
        shutil.copytree(inputs/"modules"/label, folder)
        flags = group["flags"]+debug+["-fdebug-prefix-map="+str(folder)+"=/external"]
        common = dict(TMPDIR=str(folder), KCFLAGS=" ".join(flags))
        if group.get("steps"):
            symbols = output/"module-trials"/label/"symbols"
            symbols.mkdir()
            with (folder/"Kbuild").open("a") as kbuild:
                kbuild.write("\n"+KBUILD_FILTER)
            for step in module_steps(group["steps"], group["files"]):
                (folder/"Module.symvers").unlink(missing_ok=True)       # modpost would read the previous step
                make("modules", ["M="+str(folder), "CC=kr-module-cc",
                                 "KR_MODULES="+" ".join(f.removesuffix(".ko")+".o" for f in step["files"]),
                                 "KBUILD_EXTRA_SYMBOLS="+" ".join(str(symbols/(s+".symvers")) for s in step["sees"])],
                     **common)
                shutil.copyfile(folder/"Module.symvers", symbols/(step["name"]+".symvers"))
        else:
            make("modules", ["M="+str(folder), "CC=kr-module-cc"], **common)
        found = {p.relative_to(folder).as_posix() for p in folder.rglob("*.ko")}
        require(found == set(group["files"]), "module set drift")
        for name in sorted(found):
            artifacts["modules/"+label+"/"+name] = digest(folder/name)
    (output/"artifacts.json").write_text(json.dumps(artifacts, sort_keys=True, indent=2)+"\n")
    print(output/"artifacts.json")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--sdk", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--binutils", type=Path, help="folder with the pinned GNU binary utilities, when the bundle names them")
    p.add_argument("-j", type=int, default=6)
    args = p.parse_args()
    run(Path(__file__).resolve().parent, args.sdk.resolve(), args.output.resolve(), args.j,
        args.binutils and args.binutils.resolve())

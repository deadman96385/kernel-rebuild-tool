"""Build the exported source without a donor checkout, stock files or kernel-rebuild."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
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


def run(base, sdk, output, jobs):
    recipe = json.loads((base/"build.json").read_bytes())
    require(jobs > 0 and not output.exists() and not output.is_relative_to(base)
            and not any(c.isspace() for c in str(output)), "choose a fresh output outside the source bundle")
    launcher = sdk_launcher(sdk, recipe["sdk"])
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
            *recipe["make"], "LOCALVERSION="+recipe["suffix"],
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
        make("modules", ["M="+str(folder), "CC=kr-module-cc"], TMPDIR=str(folder), KCFLAGS=" ".join(flags))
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
    p.add_argument("-j", type=int, default=6)
    args = p.parse_args()
    run(Path(__file__).resolve().parent, args.sdk.resolve(), args.output.resolve(), args.j)

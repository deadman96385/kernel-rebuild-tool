"""Free disk space from finished kernel outputs by removing their intermediate files. Lists them unless --apply is given."""
import argparse
import os
from pathlib import Path
import re

from .config import ConfigError, Device

# Everything else stays: images, vmlinux, modules, device trees, configs, symbol tables, logs and the .cmd evidence.
INTERMEDIATE = re.compile(r".*\.(o|a|o\.symversions|dwo)")


def users(path):
    """Processes that work in this folder or name it."""
    found = []
    for proc in Path("/proc").glob("[0-9]*"):
        if int(proc.name) in (os.getpid(), os.getppid()):
            continue
        try:
            where = Path(os.readlink(proc/"cwd"))
            named = os.fsencode(path) in (proc/"cmdline").read_bytes()
        except OSError:
            continue
        if named or where == path or path in where.parents:
            found.append(int(proc.name))
    return found


def inspect(dev, text):
    """The output folder, or the reason it must not be touched."""
    path = Path(text) if Path(text).is_absolute() else dev.work/text
    if path.is_symlink() or not path.is_dir():
        raise ConfigError(f"{path} is not a folder")
    path = path.resolve()
    if dev.work.resolve() not in path.parents:
        raise ConfigError(f"{path} is outside {dev.work}")
    if path in (dev.out.resolve(), dev.base.resolve()):
        raise ConfigError(f"{path} is the current build of this device")
    if (path/".git").exists():
        raise ConfigError(f"{path} is a source tree")
    if not (path/".config").is_file() or not (path/"vmlinux").is_file():
        raise ConfigError(f"{path} is not a finished kernel output, it needs .config and vmlinux")
    if busy := users(path):
        raise ConfigError(f"{path} is in use by process {', '.join(map(str, busy[:5]))}")
    return path


def files(path):
    """(file, allocated bytes) of every intermediate. Links are never followed."""
    for top, _, names in os.walk(path):
        for name in names:
            item = Path(top)/name
            if INTERMEDIATE.fullmatch(name) and not item.is_symlink():
                info = item.stat()
                yield item, info.st_blocks*512 if info.st_nlink == 1 else 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("device")
    p.add_argument("output", nargs="+", help="finished output folders, below work")
    p.add_argument("--apply", action="store_true", help="remove the listed files. The next build there starts from zero")
    args = p.parse_args(argv)
    dev = Device(args.device)
    paths = dict.fromkeys(inspect(dev, o) for o in args.output)    # refuse everything before removing anything
    total = 0
    for path in paths:
        found = list(files(path))
        size = sum(n for _, n in found)
        total += size
        print(f"{size/2**30:7.2f} GiB  {len(found):7,} files  {path}")
        if args.apply:
            inspect(dev, path)                             # a build may have started while the files were listed
            for item, _ in found:
                item.unlink(missing_ok=True)
    print(f"{total/2**30:7.2f} GiB {'removed' if args.apply else 'can be removed. Nothing was changed, add --apply'}")


if __name__ == "__main__":
    main()

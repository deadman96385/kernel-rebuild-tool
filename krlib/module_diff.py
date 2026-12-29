"""Compare whole rebuilt module files with stock after removing debug data and the appended signature."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from . import image_diff, linked
from .config import ConfigError, Device

MAGIC = b"~Module signature appended~\n"


def unsigned(data):
    """Split off the kernel's appended signature. Returns the module and the signature length."""
    if not data.endswith(MAGIC):
        return data, 0
    end = len(data)-len(MAGIC)-12
    size = struct.unpack(">I", data[end+8:end+12])[0] if end > 0 else 0
    if not 0 < size < end:
        raise ConfigError("invalid module signature")
    return data[:end-size], size


def compare(old, new):
    body, signature = unsigned(old)
    ident = image_diff.build_id(body)
    if ident != image_diff.build_id(new):
        ident = None
    places = [i for i, (a, b) in enumerate(zip(body, new)) if a != b]
    outside = [i for i in places if not ident or not ident[0] <= i < ident[1]]
    return dict(stock_bytes=len(body), rebuilt_bytes=len(new), stock_signature_bytes=signature,
                different_bytes=len(places), outside_build_id=len(outside), first_outside=outside[0] if outside else None,
                identical_except_build_id=len(body) == len(new) and not outside)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("device")
    p.add_argument("bundle")
    p.add_argument("run")
    p.add_argument("--strip", type=Path, required=True, help="stock's own strip tool, from the same package as the linker")
    args = p.parse_args(argv)
    dev = Device(args.device)
    base = dev.work/"source-bundles"/linked.identifier(args.bundle)
    recipe = json.loads((base/"build.json").read_bytes())
    pin = recipe.get("binutils", {}).get("STRIP")
    if pin and sha256(args.strip.read_bytes()).hexdigest() != pin["sha256"]:
        raise ConfigError("strip tool differs from the one pinned by the bundle")
    built = dev.work/"independent"/args.bundle/linked.identifier(args.run)/"module-trials"
    result = {}
    with TemporaryDirectory() as folder:
        for name, target in sorted(recipe["module_files"].items()):
            label, file = target.split("/", 1)
            out = Path(folder)/"module.ko"
            subprocess.run([args.strip, "--strip-debug", "-o", out, built/label/"build"/file], check=True)
            result[name] = compare((dev.stock/name).read_bytes(), out.read_bytes())
            print(name, "equal except the build ID" if result[name]["identical_except_build_id"] else result[name])
    good = sum(r["identical_except_build_id"] for r in result.values())
    print(f"{good} of {len(result)} modules equal stock except the build ID and signature")
    report = dev.reports/"source-bundles"/args.bundle/f"modules-{args.run}.json"
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(json.dumps(result, sort_keys=True, indent=1)+"\n")
    return 0 if good == len(result) else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ConfigError as error:
        raise SystemExit(f"error: {error}")

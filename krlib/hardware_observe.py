"""Record read-only Android observations for a selected physical device. Never install or boot anything."""
import argparse
from hashlib import sha256
import json
import re
import subprocess

from . import build, stock
from .config import Device
from .corpus_profile import require
from .workspace import identifier


def observe(read, product, version):
    """Stop on identity drift before collecting any driver or kernel state."""
    identity = {key: read("getprop", "ro.product."+key).strip() for key in ("model", "device")}
    require(product and product.casefold() in {s.casefold() for s in identity.values()},
            "device identity does not match requested product")
    banner = read("cat", "/proc/version").strip()
    require(banner == "Linux version "+version.strip(), "kernel banner differs from selected reference")
    modules = {}
    for line in read("cat", "/proc/modules").splitlines():
        fields = line.split()
        require(len(fields) >= 6 and fields[1].isdigit() and re.fullmatch(r"[a-zA-Z0-9_+-]+", fields[0])
                and fields[0] not in modules, "malformed loaded module list")
        modules[fields[0]] = dict(size=int(fields[1]), state=fields[4])
    require(modules, "empty or inaccessible module list")
    observations = {}
    for category in ("input", "power_supply", "net", "graphics", "sound"):
        names = read("ls", "-1", "/sys/class/"+category).splitlines()
        require(all(re.fullmatch(r"[A-Za-z0-9_.:+@-]+", n) for n in names), "unexpected class device name")
        observations[category] = sorted(names)
    return dict(identity=identity, banner=banner, modules=modules, classes=observations)


def compare(a, b):
    require(a["target"] == b["target"] and a["identity"] == b["identity"], "different observed devices")
    require(a["reference"] == "stock" and b["reference"] != "stock", "need stock and candidate observations")
    result = {}
    for label, x, y in [("modules", a["modules"], b["modules"]), *(
            (key, names, b["classes"][key]) for key, names in a["classes"].items())]:
        result[label] = dict(missing=sorted(set(x)-set(y)), added=sorted(set(y)-set(x)))
    result["changed_modules"] = sorted(k for k in a["modules"].keys() & b["modules"].keys()
                                       if a["modules"][k] != b["modules"][k])
    return result


def capture(dev, serial, label, *, bundle=None, run=None, baseline=None, adb="adb"):
    require(bool(bundle) == bool(run) == bool(baseline) and re.fullmatch(r"[A-Za-z0-9_.-]+", serial)
            and not serial.startswith("emulator-"), "choose a physical USB target and explicit comparison pair")
    folder = dev.reports/"hardware"
    dest = folder/(identifier(label)+".json")
    require(not dest.exists(), "choose a fresh observation name")
    reference, path = "stock", dev.stock_kernel
    if bundle:
        reference = identifier(bundle)+"/"+identifier(run)
        root = dev.work/"independent"/bundle/run
        from .bundle_audit import paths, KERNEL
        cfg = json.loads((dev.work/"source-bundles"/bundle/"build.json").read_bytes())
        require(cfg["selection"] == dev.raw["source_bundle"][bundle], "different candidate selection")
        path = paths(root, cfg)[0][KERNEL]

    def read(*command):
        return subprocess.run([adb, "-s", serial, "shell", *command], stdin=subprocess.DEVNULL,
                              check=True, capture_output=True, text=True, timeout=15).stdout.replace("\r", "")

    version = stock.kernel_facts(path)[0]["banner"]
    result = observe(read, dev.raw["hardware_observation"]["product"], version)
    result.update(reference=reference, reference_sha256=build.digest(path),
                  target=sha256(serial.encode()).hexdigest(),
                  scope="Observed banner, loaded modules and classes only. Running image bytes and behavior unproven.")
    if baseline:
        source = folder/(identifier(baseline)+".json")
        prior = json.loads(source.read_bytes())
        require(prior["reference_sha256"] == build.digest(dev.stock_kernel), "different baseline")
        result.update(difference=compare(prior, result), baseline_sha256=build.digest(source))
    folder.mkdir(parents=True, exist_ok=True)
    with dest.open("x") as out:
        json.dump(result, out, indent=2, sort_keys=True)
        out.write("\n")
    return dest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("device", "serial", "label"):
        parser.add_argument(key)
    for key in ("bundle", "run", "baseline"):
        parser.add_argument("--"+key)
    parser.add_argument("--adb", default="adb")
    args = parser.parse_args()
    print(capture(Device(args.device), args.serial, args.label, bundle=args.bundle, run=args.run,
                  baseline=args.baseline, adb=args.adb))

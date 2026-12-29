"""Rebuild the default, empty Linux initramfs with a separately inferred timestamp."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import zlib

from . import build, builtins, corpus_profile as cp, linked, stock
from .workspace import identifier


def timestamp(blob):
    """Accept only the three default newc entries, a trailer and zero archive tail."""
    decoder = zlib.decompressobj(16+zlib.MAX_WBITS)
    raw = decoder.decompress(blob, 513)
    cp.require(len(raw) == 512 and decoder.eof and not decoder.unused_data, "unexpected default archive")
    times = set()
    cursor = 0
    for name in (b"dev", b"dev/console", b"root", b"TRAILER!!!"):
        hdr = raw[cursor:cursor+110]
        cp.require(len(hdr) == 110 and hdr[:6] == b"070701" and
                   all(b in b"0123456789abcdefABCDEF" for b in hdr[6:]), "malformed newc header")
        fields = [int(hdr[i:i+8], 16) for i in range(6, 110, 8)]
        end = cursor+110+fields[11]
        cp.require(not fields[6] and raw[cursor+110:end] == name+b"\0", "unexpected default entry")
        cursor = (end+3) & ~3
        cp.require(not any(raw[end:cursor]), "nonzero archive alignment")
        if name != b"TRAILER!!!":
            times.add(fields[5])
        else:
            cp.require(not fields[5] and not any(raw[cursor:]), "unexpected archive trailer")
    cp.require(len(times) == 1, "multiple entry times")
    return times.pop()


def archive(data):
    _, table = builtins.symbol_table(data)
    positions = []
    for name in ("__initramfs_start", "__irf_end", "__initramfs_size"):
        sites = [p for p, _, label in table if label == name]
        cp.require(len(sites) == 1, "missing or duplicate archive anchor")
        positions.append(sites[0])
    start, end, info = positions
    cp.require(0 <= start < end <= info <= len(data)-4 and info == (end+3) & ~3
               and struct.unpack_from("<I", data, info)[0] == end-start, "invalid archive bounds")
    return data[start:end]


def run(dev, trial, check=False):
    trial = identifier(trial)
    root = linked.location(dev, trial)
    _, manifest, out, data = linked.artifacts(dev, trial)
    reference = archive(stock.kernel_bytes(dev.stock_kernel))
    prior = archive(data)
    cp.require(prior == (out/"usr/initramfs_data.cpio.gz").read_bytes(), "linked archive changed")
    wanted, baseline = timestamp(reference), timestamp(prior)
    paths = ["scripts/gen_initramfs_list.sh", "usr/gen_init_cpio.c"]
    pins = {}
    for name in paths:
        original = subprocess.check_output(["git", "show", manifest["revision"]+":"+name], cwd=root/"tree")
        pins[name] = sha256(original).hexdigest()
        cp.checked_file(root/"tree"/name, pins[name])
    scripts = root/"tree/scripts/gen_initramfs_list.sh"
    generator = root/"tree/usr/gen_init_cpio.c"
    for repeat in range(2):
        with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as tmp:
            work = Path(tmp)
            (work/"usr").mkdir()
            env = dict(PATH="/usr/bin:/bin", LC_ALL="C", TMPDIR=tmp, TZ="UTC")
            exe = work/"usr/gen_init_cpio"
            subprocess.run(["/usr/bin/gcc", "-O2", generator, "-o", exe], cwd=work, check=True, env=env)
            digest = build.digest(exe)
            if repeat:
                cp.require(digest == previous, "archive generator changed")
            previous = digest
            for epoch, expected in ((baseline, prior), (wanted, reference)):
                dest = work/"default.cpio.gz"
                subprocess.run(["/bin/bash", scripts, "-o", dest, "-d"], check=True, cwd=work,
                               env=dict(env, KBUILD_BUILD_TIMESTAMP="@"+str(epoch)))
                cp.require(dest.read_bytes() == expected, "archive does not reproduce")
                dest.unlink()
    record = dict(run=trial, stock=manifest["stock_sha256"], linked=build.digest(root/"linked.json"),
                  source=pins, generator=digest, gzip=build.digest(Path("/usr/bin/gzip")),
                  control_time=baseline, stock_time=wanted, control_size=len(prior), stock_size=len(reference),
                  stock_archive=sha256(reference).hexdigest(), control_archive=sha256(prior).hexdigest(),
                  repeats=2, scope="Default archive only. Kernel banner, linked files and census unchanged.")
    cp.save(dev.reports/"linked"/trial, {"initramfs.json": json.dumps(record, sort_keys=True, indent=2)+"\n"}, check)
    return record


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("trial")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    print(run(cp.Device(args.device), args.trial, args.check))

"""Measure A32 join/scheduling options on the existing source and holdout panel."""
import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import build, builtins, calibration, kernel_trial, recover, stock, supply_join
from krlib.config import Device, git
from krlib.corpus_profile import checked_file, require, save


def run(dev, check):
    cfg = dev.raw["recovery"]["calibration"]
    base = dev.base.resolve()
    require(git(base, "rev-parse", "HEAD") == dev.base_rev and not git(base, "status", "--porcelain", "-uno"),
            "need an unmodified pinned donor")
    folder = dev.reports/"recovery"
    control = folder/"arm-calibration.json"
    record = json.loads(control.read_bytes())
    require(record["base_revision"] == dev.base_rev, "calibration revision changed")
    checked_file(dev.stock_kernel, record["stock_sha256"])
    checked_file(dev.out/".config", record["config_sha256"])
    asm = Path(cfg["assembler"])
    checked_file(asm, cfg["assembler_sha256"])
    flavor = dev.raw["recovery"]["alternates"][cfg["candidate"]]
    checked_file(Path(flavor["compiler"]), flavor["sha256"])
    flags = kernel_trial.kernel_flags(dev, flavor["compiler"])+["-no-integrated-as", "-B"+str(asm.parent)]
    options = kernel_trial.register_flags(flavor)+list(calibration.KERNEL_C_FLAGS)
    stages = calibration.stages(cfg)
    require(stages and stages[-1][1] == "shared", "need the shared-adds control")
    for _, _, switches in stages:
        options += list(switches)
    previous = record["profiles"]["shared"]
    require(flags == previous["flags"] and options == previous["options"], "calibration flags changed")
    cc, digest = calibration.profile_compiler(cfg, "join_scheduling")
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, table = builtins.symbol_table(data)
    spans = builtins.text_spans(data, None, table)
    addresses = defaultdict(set)
    for pos, _, symbol in table:
        addresses[symbol].add(origin+pos)
    modes = dict(disabled=[], join=supply_join.JOIN, schedule=supply_join.SCHEDULE,
                 both=supply_join.JOIN+supply_join.SCHEDULE)

    def measure(job):
        part, rel, src = job
        old = record["files"][rel]
        require(old["part"] == part, "calibration subset changed")
        checked_file(src, old["source_sha256"])
        with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as tmp:
            objects, hashes, changes = {}, {}, {}
            for name, extra in modes.items():
                out = Path(tmp)/name
                out.mkdir()
                args = flags+["-I"+str(src.parent)]+options+["-mllvm", "-verify-machineinstrs"]+extra
                obj = objects[name] = recover.compile_twice(out, cc, None, args, original=src)
                hashes[name] = build.digest(obj)
                if name == "disabled":
                    require(hashes[name] == old["objects"]["shared"], f"disabled pass changed {rel}")
                    continue
                rows = calibration.compare(objects["disabled"], obj, data, origin, addresses, spans)
                require(rows.keys() == old["functions"].keys() and
                        all(r["baseline"] == old["functions"][k]["shared"] for k, r in rows.items()),
                        f"calibration selection or verdict differs for {rel}")
                changes[name] = {k: r for k, r in rows.items() if r["baseline"] != r["candidate"]}
            return rel, dict(part=part, source_sha256=old["source_sha256"], objects=hashes, changes=changes)

    with ThreadPoolExecutor(3) as pool:
        files = dict(pool.map(measure, calibration.inputs(base, cfg)))
    require(files.keys() == record["files"].keys(), "changed calibration files")
    counts = {}
    for part in ("sources", "holdout"):
        pairs = [(rel, k, r["shared"]) for rel, f in record["files"].items()
                 if f["part"] == part for k, r in f["functions"].items()]
        before = {rel+"/"+k: row for rel, k, row in pairs}
        counts[part] = {}
        for mode in ("join", "schedule", "both"):
            after = {rel+"/"+k: files[rel]["changes"][mode].get(k, {}).get("candidate", row)
                     for rel, k, row in pairs}
            counts[part][mode] = calibration.loop_changes(before, after)
    report = dict(compiler=cc, compiler_sha256=digest, stock_sha256=record["stock_sha256"],
                  verifier_flags=["-mllvm", "-verify-machineinstrs"],
                  control_sha256=build.digest(control), repeated_builds=2, modes=modes, files=files, counts=counts)
    save(folder, {"join-controls.json": json.dumps(report, indent=2, sort_keys=True)+"\n"}, check)
    print(counts)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-d", "--device", required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    run(Device(args.device), args.check)

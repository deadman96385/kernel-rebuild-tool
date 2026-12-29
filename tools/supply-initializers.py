"""Replay isolated C initialization hypotheses against stock. No automatic adoption."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import itertools
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import build, builtins, kernel_trial, linked, stock
from krlib.config import Device
from krlib.corpus_profile import require, checked_file, save
from krlib.workspace import identifier


def variant(source, plans, order, barrier, plain, publish):
    """Generate variants only within the functions identified by the recovery record."""
    for name, plan in plans.items():
        start = source.index("int "+name+"(struct platform_device *pdev)")
        end = source.index("\n}", start)
        fn = source[start:end]
        again, success = (json.dumps(plan[k]) for k in ("again", "success"))
        replacements = [
            ("    int rc;", "    int rc;\n    const char *msg;"),
            (f"        dev_info(dev, {again});\n        return 0;",
             f"        msg = {again};\n        goto success;"),
            (f"    dev_info(dev, {success});",
             f"    msg = {success};\nsuccess:\n    dev_info(dev, msg);")]
        config = re.findall(r"^    cfg\..*?;$", fn, re.M)
        require(len(config) == 3, "unexpected supply configuration")
        replacements.append(("\n".join(config), "\n".join(config[i] for i in order)))
        if not barrier:
            replacements.append(("    barrier();\n    INIT_DELAYED_WORK", "    INIT_DELAYED_WORK"))
        if plain:
            fn, count = re.subn(r"WRITE_ONCE\((data->\w+), (\d+)\);", r"\1 = \2;", fn)
            require(count == len(plan["initial"]), "unrecognized initial stores")
        if publish:
            state = plan["global_name"]
            replacements.append((f"    {state} = state;", f"    WRITE_ONCE({state}, state);"))
        for old, new in replacements:
            require(fn.count(old) == 1, f"unexpected initializer in {name}")
            fn = fn.replace(old, new)
        source = source[:start]+fn+source[end:]
    return source


def run(dev, group, control, check):
    folder = dev.reports/"recovery"
    report = json.loads((folder/(group+".json")).read_bytes())
    trial = report["kernel_trial"]
    meta = trial["bindings"]
    require(meta["family"] == "dual-supply" and meta["initializers"], "need generated dual-supply C")
    checked_file(dev.stock_kernel, report["stock_sha256"])
    checked_file(dev.out/".config", trial["base_config_sha256"])
    checked_file(dev.out/"include/generated/autoconf.h", trial["autoconf_sha256"])
    src = folder/(group+".kernel.c")
    checked_file(src, trial["source_sha256"])
    source = src.read_text()
    _, record, _, _ = linked.artifacts(dev, control)
    cc = Path(record["compiler"])
    checked_file(cc, record["compiler_sha256"])
    flags = trial["flags"]
    require(flags[-2] == "-mllvm" and flags[-1].startswith("-arm-csr-order=")
            and flags[-2:] == record["flags"][:2], "different compiler baselines")
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, table = builtins.symbol_table(data)
    spans = builtins.text_spans(data, list(trial["functions"]), table)
    require(set(spans) == set(trial["functions"]), "stock selection changed")
    addresses = defaultdict(set)
    for pos, _, name in table:
        addresses[name].add(origin+pos)

    def agreements(items):
        return {n for n, row in items.items() if row["status"] == "agree"}

    def attempt(job):
        order, barrier, plain, publish, extra = job
        text = variant(source, meta["initializers"], order, barrier, plain, publish)
        opts = flags[:-2]+record["flags"] if extra else flags
        with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as tmp:
            file, obj = Path(tmp)/"candidate.c", Path(tmp)/"candidate.o"
            file.write_text(text)
            subprocess.run([cc, *opts, "-c", file, "-o", obj], check=True, capture_output=True)
            result = kernel_trial.compare(obj, meta, data, origin, addresses, spans)
            return dict(order=order, barrier=barrier, plain_data_stores=plain, publish_once=publish,
                        control_flags=extra, source_sha256=build.digest(file), object_sha256=build.digest(obj),
                        functions={n: result["functions"][n] for n in meta["initializers"]},
                        lost={key: sorted(agreements(trial[key])-agreements(result[key]))
                              for key in ("functions", "tables")})

    jobs = itertools.product(itertools.permutations(range(3)), *([(True, False)]*4))
    with ThreadPoolExecutor(max_workers=4) as pool:
        rows = list(pool.map(attempt, jobs))
    counts = {n: dict(Counter(r["functions"][n]["status"] for r in rows)) for n in meta["initializers"]}
    summary = dict(stock_sha256=report["stock_sha256"], source_sha256=trial["source_sha256"],
                   compiler_sha256=record["compiler_sha256"], baseline_flags=flags,
                   alternate_flags=flags[:-2]+record["flags"], jobs=rows, counts=counts,
                   scope="Isolated build diagnostics. Changes to publication or store ordering need separate review.")
    filename = group+"-initializers-"+control+".json"
    save(folder, {filename: json.dumps(summary, sort_keys=True, indent=2)+"\n"}, check)
    print(folder/filename, counts)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("-d", "--device", required=True)
    p.add_argument("group")
    p.add_argument("control")
    p.add_argument("--check", action="store_true")
    args = p.parse_args()
    run(Device(args.device), identifier(args.group), identifier(args.control), args.check)

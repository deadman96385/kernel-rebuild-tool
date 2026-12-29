"""Test A32 register choices and kernel C semantics on unmodified donor sources."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile

from . import build, builtins, driver, kernel_trial, recover, stock
from .config import ConfigError, git
from .elfmod import Module
from .workspace import identifier


KERNEL_C_FLAGS = ("-fno-delete-null-pointer-checks", "-fno-strict-overflow")
PHI_FLAGS = ("-mllvm", "-cse-phi-pressure")
IV_FLAGS = ("-mllvm", "-lsr-keep-simple-iv")
ASM_FLAGS = ("-mllvm", "-sched-asm-inputs")
LIVE_FLAGS = ("-mllvm", "-cse-live-phi")
STORE_FLAGS = ("-mllvm", "-arm-order-store-runs")
FRAME_FLAGS = ("-mllvm", "-arm-order-frame-stores")
SHARED_FLAGS = ("-mllvm", "-keep-shared-icmp-adds")
LOOP_FLAGS = ("-mllvm", "-disable-lsr")
STAGES = (("phi_pressure", "phi", PHI_FLAGS), ("simple_iv", "iv", IV_FLAGS),
          ("asm_inputs", "asm", ASM_FLAGS), ("live_phi", "live", LIVE_FLAGS),
          ("store_order", "store", STORE_FLAGS), ("frame_stores", "frame", FRAME_FLAGS),
          ("shared_adds", "shared", SHARED_FLAGS))


def stages(cfg):
    enabled = [stage for stage in STAGES if cfg.get(stage[0])]
    if tuple(enabled) != STAGES[:len(enabled)] or (enabled and not cfg.get("kernel_c_semantics")):
        raise ConfigError("compiler experiments require kernel C semantics and every preceding stage")
    return enabled


def profile_compiler(cfg, key):
    """Keep the previous profile's headers and CPU options fixed."""
    entry = cfg.get(key, {})
    cc = Path(entry.get("compiler", ""))
    if not cc.is_absolute() or not cc.is_file() or build.digest(cc) != entry.get("sha256"):
        raise ConfigError(f"pin the {key} compiler and digest")
    return str(cc), entry["sha256"]


def inputs(root, cfg):
    seen = set()
    for part in ("sources", "holdout"):
        if not isinstance(cfg.get(part), list) or not cfg[part]:
            raise ConfigError(f"recovery.calibration.{part} needs donor C files")
        for rel in cfg[part]:
            src = (root/rel).resolve()
            if (not src.is_relative_to(root) or not src.is_file() or src.suffix != ".c"
                    or src in seen or str(src.relative_to(root)) != rel):
                raise ConfigError(f"invalid or repeated calibration source {rel}")
            seen.add(src)
            yield part, rel, src


def compare(baseline, candidate, data, origin, addresses, spans):
    """Account for missing bodies too. Never drop a symbol from the denominator."""
    versions = [Module(p, named_arm_calls=True).bodies() for p in (baseline, candidate)]
    results = {}
    for key in sorted(versions[0].keys() | versions[1].keys()):
        sec, name = key
        if name not in spans:
            continue
        span = spans[name]
        row = dict(section=sec, symbol=name)
        for label, bodies in zip(("baseline", "candidate"), versions):
            body = bodies.get(key)
            if not body or "reason" in span:
                row[label] = dict(status=span.get("reason", "unresolved"))
            else:
                row[label] = driver.compare_body(data, origin, span, body, addresses)
        results[sec+"/"+name] = row
    return results


def summarize(records):
    totals = Counter()
    for item in records:
        before, after = item["baseline"], item["candidate"]
        totals["compared"] += 1
        totals["baseline"] += int(before["status"] == "agree")
        totals["candidate"] += int(after["status"] == "agree")
        if before["status"] == "agree" and after["status"] != "agree":
            raise ConfigError(f"candidate lost donor match for {item['symbol']}")
        if after["status"] == "agree" and before["status"] != "agree":
            saved = before.get("saved_register_difference")
            if not saved:
                raise ConfigError(f"unexpected non-register gain for {item['symbol']}")
            totals[saved["trial"]+"->"+saved["stock"]] += 1
    if not totals["compared"] or not totals["baseline"]:
        raise ConfigError("no baseline agreements in calibration selection")
    return dict(totals)


def semantics_summary(records, control="candidate", trial="kernel"):
    counts = Counter()
    for row in records:
        before = row[control]["status"] == "agree"
        after = row[trial]["status"] == "agree"
        if before and not after:
            raise ConfigError(f"{trial} flags lost donor match for {row['symbol']}")
        counts["compared"] += 1
        counts[control] += int(before)
        counts[trial] += int(after)
    if not counts[control]:
        raise ConfigError("no comparison baseline for kernel flags")
    return dict(counts)


def loop_changes(before, after):
    """Report both directions for an independent experiment. Never replace the baseline."""
    if before.keys() != after.keys() or not before:
        raise ConfigError("loop control changed the comparison set")
    left = {n for n, row in before.items() if row["status"] == "agree"}
    right = {n for n, row in after.items() if row["status"] == "agree"}
    return dict(compared=len(before), original=len(left), alternate=len(right),
                gained=sorted(right-left), lost=sorted(left-right))


def generated_guard(before, after):
    changes = {}
    for kind in ("functions", "tables"):
        changes[kind] = loop_changes(before[kind], after[kind])
        lost = changes[kind]["lost"]
        if lost:
            raise ConfigError(f"compiler lost reconstructed {kind}: {lost}")
    return changes


def generated_trial(dev, group, profiles, label, data, origin, table, addresses, folder):
    """Recompile prior generated drivers. Keep their assembler, module identity and flags."""
    cfg = dev.raw.get("drivers", {}).get(identifier(group), {})
    root = dev.reports/"recovery"
    report_path, source = root/(group+".json"), root/(group+".kernel.c")
    if not cfg.get("kernel_trial") or not cfg.get("symbols") or not source.is_file() or not report_path.is_file():
        raise ConfigError(f"run recover {group} before compiler calibration")
    base = json.loads(report_path.read_text())
    prior = base.get("kernel_trial", {})
    original = profiles["candidate"]
    if (base.get("selection") != group or base.get("stock_sha256") != build.digest(dev.stock_kernel)
            or prior.get("source_sha256") != build.digest(source)
            or prior.get("compiler_sha256") != original["sha256"]
            or prior.get("base_revision") != dev.base_rev
            or prior.get("base_config_sha256") != build.digest(dev.out/".config")
            or prior.get("autoconf_sha256") != build.digest(dev.out/"include/generated/autoconf.h")):
        raise ConfigError(f"stale generated compiler control for {group}")
    flags = kernel_trial.kernel_flags(dev, original["compiler"])
    meta = prior["bindings"]
    if meta.get("parameter"):
        module = identifier(meta["parameter"]["module"])
        flags[flags.index('-DKBUILD_MODNAME="trial"')] = '-DKBUILD_MODNAME="'+module+'"'
    if prior["flags"] != flags+original["options"]:
        raise ConfigError(f"unexpected generated control options for {group}")
    spans = builtins.text_spans(data, cfg["symbols"], table)
    text = source.read_text()
    rows, objects = {}, {}
    for stage in ("candidate", label):
        tc = profiles[stage]
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            obj = recover.compile_twice(Path(tmp), tc["compiler"], text, flags+tc["options"])
            objects[stage] = build.digest(obj)
            rows[stage] = kernel_trial.compare(obj, meta, data, origin, addresses, spans)
    if objects["candidate"] != prior["object_sha256"]:
        raise ConfigError(f"generated control did not reproduce for {group}")
    generated_guard(prior, rows["candidate"])
    changes = generated_guard(rows["candidate"], rows[label])
    return dict(profile=label, source_sha256=prior["source_sha256"], objects=objects,
                flags=flags, changes=changes, comparisons=rows)


def run(dev, check=False):
    cfg = dev.raw.get("recovery", {}).get("calibration", {})
    if dev.arch != "arm" or not dev.stock_kernel or not dev.base_rev or not cfg:
        raise ConfigError("calibrate-arm needs an ARM kernel, pinned donor and recovery.calibration")
    config = stock.config_bytes(dev).splitlines()
    if b"CONFIG_ARM=y" not in config or b"CONFIG_THUMB2_KERNEL=y" in config:
        raise ConfigError("calibrate-arm requires an ARM-state 32-bit kernel")
    root = dev.base.resolve()
    if git(root, "rev-parse", "HEAD") != dev.base_rev or git(root, "status", "--porcelain", "-uno"):
        raise ConfigError("calibration requires an unmodified pinned donor")
    sources = list(inputs(root, cfg))
    git(root, "ls-files", "--error-unmatch", "--", *(rel for _, rel, _ in sources))
    assembler = Path(cfg.get("assembler", ""))
    if (not assembler.is_absolute() or assembler.name != "as" or not assembler.is_file()
            or build.digest(assembler) != cfg.get("assembler_sha256")):
        raise ConfigError("pin the cross assembler as recovery.calibration.assembler and assembler_sha256")
    profiles = {}
    flavors = dev.raw["recovery"].get("alternates", [])
    for label in ("baseline", "candidate"):
        i = cfg.get(label)
        if type(i) is not int or not 0 <= i < len(flavors):
            raise ConfigError(f"invalid calibration {label} index")
        alt = flavors[i]
        cc = Path(alt["compiler"]).resolve()
        if not cc.is_file() or build.digest(cc) != alt.get("sha256") or alt.get("cpu", "generic") != "generic":
            raise ConfigError(f"calibration needs pinned generic {label} compiler")
        flags = kernel_trial.kernel_flags(dev, cc)+["-no-integrated-as", "-B"+str(assembler.parent)]
        profiles[label] = dict(compiler=str(cc), sha256=build.digest(cc), flags=flags,
                               options=kernel_trial.register_flags(alt))
    if profiles["baseline"]["options"] or not profiles["candidate"]["options"]:
        raise ConfigError("use an unmodified baseline and an arm_csr_order candidate")
    semantics = cfg.get("kernel_c_semantics", False)
    if semantics:
        base = profiles["candidate"]
        profiles["kernel"] = dict(base, options=base["options"]+list(KERNEL_C_FLAGS))
    chain = []
    loop_base = "kernel"
    for key, label, options in stages(cfg):
        cc, digest = profile_compiler(cfg, key)
        base = profiles[loop_base]
        profiles[label+"_off"] = dict(base, compiler=cc, sha256=digest)
        profiles[label] = dict(profiles[label+"_off"], options=base["options"]+list(options))
        chain.append((loop_base, label))
        loop_base = label
    if cfg.get("loop_control"):
        if not chain:
            raise ConfigError("loop comparison needs the PHI profile")
        base = profiles[loop_base]
        profiles["no_lsr"] = dict(base, options=base["options"]+list(LOOP_FLAGS))
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, table = builtins.symbol_table(data)
    spans = builtins.text_spans(data, None, table)
    addresses = defaultdict(set)
    for off, _, name in table:
        addresses[name].add(origin+off)
    folder = dev.work/"recovery/calibration"
    folder.mkdir(parents=True, exist_ok=True)

    def measure(task):
        part, rel, src = task
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            objects = {}
            for label in ["baseline", "disabled"]+[k for k in profiles if k != "baseline"]:
                profile = profiles["candidate" if label == "disabled" else label]
                flags = [*profile["flags"], "-I"+str(src.parent)]
                if label != "disabled":
                    flags += profile["options"]
                path = Path(tmp)/label
                path.mkdir()
                objects[label] = recover.compile_twice(path, profile["compiler"], None, flags, original=src)
            hashes = {label: build.digest(obj) for label, obj in objects.items()}
            if hashes["baseline"] != hashes["disabled"]:
                raise ConfigError(f"rebuilt compiler with preference disabled differs for {rel}")
            rows = compare(objects["baseline"], objects["candidate"], data, origin, addresses, spans)
            for previous, current in chain:
                if hashes[previous] != hashes[current+"_off"]:
                    raise ConfigError(f"disabled {current} pass differs from {previous} control for {rel}")
            for previous, current in (("candidate", "kernel"), *chain, (loop_base, "no_lsr")):
                if current not in objects:
                    continue
                extra = compare(objects[previous], objects[current], data, origin, addresses, spans)
                if rows.keys() != extra.keys():
                    raise ConfigError(f"{current} flags changed calibration selection for {rel}")
                for key, row in rows.items():
                    if row[previous] != extra[key]["baseline"]:
                        raise ConfigError(f"inconsistent calibration control for {rel} {key}")
                    row[current] = extra[key]["candidate"]
            return rel, dict(part=part, source_sha256=build.digest(src), objects=hashes, functions=rows)

    with ThreadPoolExecutor(max_workers=4) as pool:
        files = dict(pool.map(measure, sources))
    counts = {part: summarize(row for f in files.values() if f["part"] == part for row in f["functions"].values())
              for part in ("sources", "holdout")}
    report = dict(stock_sha256=build.digest(dev.stock_kernel), base_revision=dev.base_rev,
                  config_sha256=build.digest(dev.out/".config"), profiles=profiles, counts=counts,
                  assembler=str(assembler), assembler_sha256=build.digest(assembler), files=files,
                  repeated_builds=2, hardware=dev.raw.get("boot_test", {}).get("result", "never booted"))
    if semantics:
        report["semantics_counts"] = {
            part: semantics_summary(row for f in files.values() if f["part"] == part
                                    for row in f["functions"].values())
            for part in ("sources", "holdout")}
    for previous, current in chain:
        report[current+"_counts"] = {
            part: semantics_summary((row for f in files.values() if f["part"] == part
                                     for row in f["functions"].values()), previous, current)
            for part in ("sources", "holdout")}
    if "no_lsr" in profiles:
        report["loop_base"] = loop_base
        report["loop_control"] = {}
        for part in ("sources", "holdout"):
            by_symbol = {rel+"/"+key: row for rel, f in files.items() if f["part"] == part
                         for key, row in f["functions"].items()}
            report["loop_control"][part] = loop_changes(
                *({key: row[k] for key, row in by_symbol.items()} for k in (loop_base, "no_lsr")))
    if groups := cfg.get("generated_controls"):
        if not chain or not isinstance(groups, list) or len(set(groups)) != len(groups):
            raise ConfigError("generated controls require a compiler profile and distinct groups")
        report["generated"] = {name: generated_trial(dev, name, profiles, loop_base, data, origin, table,
                                                     addresses, folder) for name in groups}
    dest = dev.reports/"recovery/arm-calibration.json"
    serialized = json.dumps(report, sort_keys=True, indent=2)+"\n"
    if check:
        if not dest.is_file() or dest.read_text() != serialized:
            raise ConfigError(f"calibration replay differs from {dest}")
    else:
        if dest.is_file():
            old = json.loads(dest.read_text())
            if all(old[k] == report[k] for k in ("stock_sha256", "base_revision", "config_sha256")):
                for name, entry in old.get("generated", {}).items():
                    new = report.get("generated", {}).get(name)
                    if not new:
                        raise ConfigError(f"refusing to drop generated control {name}")
                    generated_guard(entry["comparisons"][entry["profile"]], new["comparisons"][new["profile"]])
                for rel, original in old["files"].items():
                    current = files.get(rel, {}).get("functions", {})
                    for key, item in original["functions"].items():
                        for label in ("baseline", "candidate", "kernel", *(s[1] for s in STAGES), "no_lsr"):
                            if (item.get(label, {}).get("status") == "agree" and
                                    current.get(key, {}).get(label, {}).get("status") != "agree"):
                                raise ConfigError(f"refusing to lose {label} agreement for {rel} {key}")
        build.put(dest, serialized)
    print(dest, counts)
    if semantics:
        print("kernel flags", report["semantics_counts"])
    for _, label in chain:
        print(label, report[label+"_counts"])
    for name, entry in report.get("generated", {}).items():
        print(name, "generated control", {kind: row["alternate"] for kind, row in entry["changes"].items()})
    for part, details in report.get("loop_control", {}).items():
        print("loop control", part, details["original"], details["alternate"],
              "gained", len(details["gained"]), "lost", len(details["lost"]))
    return report

"""Supplemental dual-supply build. Keep the original compiler control intact."""
from collections import defaultdict
import json
from pathlib import Path
import tempfile

from . import arm_supply, build, builtins, calibration, driver, kernel_trial, recover, stock, supply_replay
from .corpus_profile import checked_file, require, save
from .elfmod import Module
from .workspace import identifier

JOIN = ["-mllvm", "-reuse-join-immediates"]
SCHEDULE = ["-mllvm", "-sched-root-fanout"]
CHECKS = ["-mllvm", "-verify-machineinstrs", "-Werror=format-security"]


def render(text, meta):
    """Use two literal success formats and initialize independent readings before publishing."""
    require(meta.get("family") == "dual-supply" and meta.get("initializers"), "need dual-supply bindings")
    fields = {v["offset"]: identifier(v["name"]) for v in meta["fields"]}
    for name, p in meta["initializers"].items():
        header = f"int {identifier(name)}(struct platform_device *pdev)"
        require(text.count(header) == 1, "missing or ambiguous initializer")
        start = text.index(header)
        end = text.index("\n}", start)
        fn = text[start:end]
        require(all("%" not in p[k] and "\0" not in p[k] for k in ("again", "success")),
                "success logs must be literal messages")
        again, success = (recover.c_string(p[k]) for k in ("again", "success"))
        supplied = identifier(p["supplied_to"])
        cfg = [f"    cfg.supplied_to = {supplied};",
               f"    cfg.num_supplicants = ARRAY_SIZE({supplied});", "    cfg.drv_data = state;"]
        initial = p["initial"]
        keys = [fields[item["offset"]] for item in initial]
        require(len(set(keys)) == len(keys) == 8 and keys[0] == "status"
                and keys[1].startswith("field_") and keys[2:] == [
                    "capacity", "voltage_now", "charging_enabled", "charge_type", "interval_ms", "changed"],
                "unsupported reading layout")
        old, new = [], []
        for key, item in zip(keys, initial):
            if key == "changed":
                publish = f"    {identifier(p['global_name'])} = state;"
                old.append(publish)
                new.append(publish)
            value = item["value"]
            require(type(value) is int, "expected integer reading")
            old.append(f"    WRITE_ONCE(data->{key}, {value});")
            new.append(old[-1] if key == "status" else f"    data->{key} = {value};")
        # The compiler may reorder independent stores. Both the linked traces
        # and the complete body must reproduce the stock order before adoption.
        new[:4] = [new[2], new[3], new[1], new[0]]
        edits = [
            ("    int rc;", "    int rc;\n    bool already_initialized;"),
            (f"        dev_info(dev, {again});\n        return 0;",
             "        already_initialized = true;\n        goto success;"),
            ("\n".join(cfg), "\n".join(cfg[1:]+cfg[:1])),
            ("\n".join(old), "\n".join(new)),
            (f"    dev_info(dev, {success});",
             "    already_initialized = false;\nsuccess:\n"
             f"    dev_info(dev, already_initialized ? {again} :\n"
             f"             {success});")]
        for before, after in edits:
            require(fn.count(before) == 1, f"unexpected initializer in {name}")
            fn = fn.replace(before, after)
        text = text[:start]+fn+text[end:]
    return text


def guard(prior, trial, meta):
    changes = calibration.generated_guard(prior, trial)
    require(all(trial["functions"][n]["status"] == "agree" for n in meta["initializers"]),
            "initializer comparison still open")
    traces = trial["replay"]["functions"]
    require(traces.keys() == trial["functions"].keys() and traces == prior["replay"]["functions"]
            and all(t["status"] == "sampled-equal" and t["passed"] > 0 for t in traces.values()),
            "incomplete or changed supply replay")
    return changes


def run(dev, group, check=False):
    import capstone
    group = identifier(group)
    cfg = dev.raw["recovery"]["calibration"]
    cc, digest = calibration.profile_compiler(cfg, "join_scheduling")
    controls = cfg.get("generated_controls", [])
    require(group in controls and len(set(controls)) == len(controls), "missing or duplicate generated control")
    base = recover.recover(dev, group, check=True)
    prior = base.get("kernel_trial", {})
    require("replay" in prior, "need a replayed kernel trial")
    meta = prior["bindings"]
    root = dev.reports/"recovery"
    src = root/(group+".kernel.c")
    checked_file(src, prior["source_sha256"])
    source = render(src.read_text(), meta)
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, table = builtins.symbol_table(data)
    spans = builtins.text_spans(data, dev.raw["drivers"][group]["symbols"], table)
    require(spans.keys() == prior["functions"].keys(), "different stock selection")
    addresses = defaultdict(set)
    for pos, _, name in table:
        addresses[name].add(origin+pos)
    # The serialized verdict occupies the worker's original 'status' key.
    # Decode the field offset from the stock instructions again for replay.
    rows = base["functions"]
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    cs.detail = True
    arm_supply.workers(cs, arm_supply.Image(data, origin, table), rows,
                       driver.callbacks(data, origin, table, spans), {}, recover.c_string)
    require(all(type(r["status"]) is int for r in rows.values()
                if r.get("rule") == "supply-delayed-work" and r["logs"]), "worker decoding failed")
    label = group+"-join"
    work = dev.work/"recovery"/label
    work.mkdir(parents=True, exist_ok=True)
    original = dev.raw["recovery"]["alternates"][cfg["candidate"]]
    checked_file(Path(original["compiler"]), original["sha256"])
    options = kernel_trial.register_flags(original)
    profiles = dict(candidate=dict(**original, options=options),
                    join=dict(compiler=cc, options=options+CHECKS+JOIN+SCHEDULE))
    tests = {n: calibration.generated_trial(dev, n, profiles, "join", data, origin, table, addresses, work)
             for n in controls}
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        reference = recover.compile_twice(Path(tmp), original["compiler"], source, prior["flags"])
        reference_digest = build.digest(reference)
    experiments = {}
    for stage, extra in (("disabled", []), ("join", JOIN), ("schedule", SCHEDULE), ("both", JOIN+SCHEDULE)):
        flags = prior["flags"]+CHECKS+extra
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            obj = recover.compile_twice(Path(tmp), cc, source, flags)
            if stage == "disabled":
                require(build.digest(obj) == reference_digest, "disabled compiler changed the candidate")
            trial = kernel_trial.compare(obj, meta, data, origin, addresses, spans)
            experiments[stage] = dict(flags=flags, object_sha256=build.digest(obj),
                                      functions={n: trial["functions"][n] for n in meta["initializers"]})
            if stage != "both":
                continue
            trial["replay"] = supply_replay.kernel_replay(data, origin, addresses, rows, meta, obj, Module(obj).imports)
            changes = guard(prior, trial, meta)
            trial.update(recover.archive(work, source, obj, check), flags=flags, compiler=cc,
                         compiler_sha256=digest, bindings=meta, base_revision=prior["base_revision"],
                         base_config_sha256=prior["base_config_sha256"], autoconf_sha256=prior["autoconf_sha256"])
    for name, verdict in trial["functions"].items():
        lines = [i for i, line in enumerate(source.splitlines(), 1) if line.startswith(("static ", "int "))
                 and " "+name+"(" in line]
        if len(lines) == 1:
            verdict["source_line"] = lines[0]
    functions = {n: dict(stock=spans[n], status=v["status"]) for n, v in trial["functions"].items()}
    remaining = sum(v["status"] != "agree" for v in functions.values())
    trial["open"] = remaining+sum(v["status"] != "agree" for v in trial["tables"].values())
    report = dict(stock_sha256=base["stock_sha256"], selection=label, comparison={"baseline": group},
                  baseline_sha256=build.digest(root/(group+".json")), implementation_sha256=build.digest(Path(__file__)),
                  reference_object_sha256=reference_digest, experiments=experiments, controls=tests,
                  changes=changes, functions=functions,
                  kernel_trial=trial, open=remaining, replay_open=0)
    dest = root/(label+".json")
    if not check and dest.exists():
        previous = json.loads(dest.read_bytes())
        require(previous.get("selection") == label and previous.get("stock_sha256") == base["stock_sha256"],
                "conflicting supplemental trial")
        calibration.generated_guard(previous["kernel_trial"], trial)
    save(root, {label+".kernel.c": source, dest.name: json.dumps(report, indent=2, sort_keys=True)+"\n"}, check)
    print(dest, changes, sum(t["passed"] for t in trial["replay"]["functions"].values()), "passed cases")
    return report

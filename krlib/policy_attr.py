"""Recover a trailing byte in a cpufreq policy and its two frequency attributes."""
from collections import defaultdict
import json
import re
import struct
import subprocess

from . import arm_callbacks, build, builtins, corpus_diagnostics, driver, kernel_trial, linked
from . import module_context, native, recover, source_infer, source_port, stock
from .corpus_profile import checked_file, require, save
from .config import ConfigError
from .elfmod import Module
from .unit_recovery import archive_files, scratch
from .workspace import identifier


def recognize(reader, writer, fmt):
    """Bind both accesses and both failure edges before attempting a source hypothesis."""
    require(len(reader) == 5 and len(writer) == 34 and fmt == b"%u\0", "unsupported frequency attribute")
    guard = re.fullmatch(r"ldr r1, \[r0, #(0x[0-9a-f]+|\d+)\]", reader[0])
    flag = re.fullmatch(r"ldrb r0, \[r0, #(0x[0-9a-f]+|\d+)\]", reader[1])
    require(guard and flag and reader[2:] == ["cmp r1, #0", "mvneq r0, #0x15", "bx lr"]
            and writer[3] == "mov r5, r0" and writer[5] == "mvn r6, #0x15"
            and writer[8:13] == ["mov r0, #0", "str r0, [sp]", f"ldr r0, [r5, #{guard[1]}]",
                                  "cmp r0, #0", "beq +6c"]
            and writer[13:27] == ["movw r3", "mov r4, r2", "movt r3", "mov r0, r1", "mov r2, sp",
                                   "mov r1, r3", "bl sscanf", "cmp r0, #1", "bne +6c", "ldr r0, [sp]",
                                   "mov r6, r4", "cmp r0, #0", "movwne r0, #1", f"strb r0, [r5, #{flag[1]}]"]
            and writer[-4] == "moveq r0, r6" and writer[-1] == "bl __stack_chk_fail",
            "unrecognized policy read or write")
    return int(guard[1], 0), int(flag[1], 0)


def descriptor(data, origin, table, attr, show, store):
    """Require a named 16-byte descriptor and exactly one enclosing pointer list."""
    at, end = source_infer.unique(table, attr, "dD")
    require(end-at == 16 and 0 <= at < end <= len(data), "attribute extent differs")
    text, mode, getter, setter = struct.unpack_from("<4I", data, at)
    require(mode == 0o644 and text >= origin and data.startswith(attr.encode()+b"\0", text-origin)
            and (getter, setter) == (origin+show, origin+store), "attribute binding differs")
    candidates = []
    for i, (pos, kind, name) in enumerate(table[:-1]):
        if name != "default_attrs" or kind not in "dD" or not 0 < pos < table[i+1][0] <= len(data):
            continue
        stop = table[i+1][0]
        if (i and table[i-1][0] == pos) or (stop-pos) % 4:
            continue
        slots = source_infer.words(data, pos, stop)
        if len(slots) >= 3 and slots[-2:] == [origin+at, 0] and slots.count(origin+at) == 1:
            candidates.append((pos, stop-pos))
    require(len(candidates) == 1, "missing or ambiguous frequency attribute list")
    return candidates[0]


def source(attr, guard, flag):
    source_port.ident(attr)
    return f"""/* Recovered from both attribute callbacks. The reader returns the raw byte. */
static ssize_t show_{attr}(struct cpufreq_policy *policy, char *buf)
{{
	struct cpufreq_governor *governor = policy->governor;
	bool value = READ_ONCE(policy->{attr});

	BUILD_BUG_ON(offsetof(struct cpufreq_policy, governor) != {guard});
	BUILD_BUG_ON(offsetof(struct cpufreq_policy, {attr}) != {flag});
	return governor ? value : -EINVAL;
}}

static ssize_t store_{attr}(struct cpufreq_policy *policy,
				const char *buf, size_t count)
{{
	unsigned int value = 0;

	if (!policy->governor)
		return -EINVAL;
	if (sscanf(buf, "%u", &value) != 1)
		return -EINVAL;
	policy->{attr} = !!value;
	return count;
}}

cpufreq_freq_attr_rw({attr});
"""


def extend(src, header, attr, fragment, field_type="bool"):
    """Keep the surrounding C file's diagnostic line numbers unchanged."""
    source_port.ident(attr)
    marker = "static struct attribute *default_attrs[] = {"
    require(src.count(marker) == 1 and attr not in src and attr not in header, "unexpected donor attribute")
    index = src.index(marker)
    require(src[index-2:index] == "\n\n", "missing insertion boundary")
    start = src.index("\n", index)
    stop = src.index("\n};", start)
    require(src[start:stop].endswith("\n\tNULL"), "expected a terminated attribute array")
    src = (src[:index-1]+'#include "policy-attribute.inc"\n'+src[index:stop-4]
           +f"&{attr}.attr, NULL"+src[stop:])
    policy = "struct cpufreq_policy {"
    require(header.count(policy) == 1, "ambiguous policy structure")
    end = header.index("\n};", header.index(policy))
    require(header[:end].rstrip().endswith("*driver_data;"), "unsupported policy tail")
    require(field_type in ("bool", "u8"), "unsupported policy field type")
    header = header[:end]+f"\n\t{field_type}\t\t\t{attr};"+header[end:]
    return {"candidate.c": src, "linux/cpufreq.h": header, "policy-attribute.inc": fragment}


def allocation(code, call):
    require(call >= 4 and call % 4 == 0 and call+4 <= len(code), "invalid allocation site")
    op, = struct.unpack_from("<I", code, call-4)
    require(op >> 12 == 0xe3a02, "expected immediate allocation size in r2")
    return module_context.immediate(op)


def verify_layout(before, after, attr, guard, flag):
    require(before["fields"].get("governor") == guard and before["size"] == flag
            and after["fields"] == dict(before["fields"], **{attr: flag})
            and before["alignment"] == after["alignment"] == 4 and after["size"] == flag+4,
            "policy layout does not explain both accesses")


def versions(text):
    result = {}
    for line in text.splitlines():
        m = re.fullmatch(r"__crc_([A-Za-z_]\w*) = (0x[0-9a-fA-F]{1,8}) ;", line)
        require(m and m[1] not in result, "unrecognized or repeated genksyms output")
        result[m[1]] = int(m[2], 16)
    require(result, "empty export list")
    return result


def export_check(data, table, control, byte, candidate):
    """Compare the complete independently generated export set with stock."""
    require(control.keys() == byte.keys() == candidate.keys(), "changed policy export list")
    expected = {}
    for name in sorted(control):
        start, end = source_infer.unique(table, "__kcrctab_"+name, "rR")
        require(0 <= start < end <= len(data) and end-start == 4 and not start % 4,
                "invalid stock version record")
        expected[name], = struct.unpack_from("<I", data, start)
    require(candidate == expected and byte != expected and control != expected,
            "stock export versions do not establish the boolean field")
    return dict(stock=expected, matched={label: sum(rows[n] == expected[n] for n in rows)
                                       for label, rows in (("control", control), ("u8", byte), ("bool", candidate))})


def symbols(data):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    origin, table = builtins.symbol_table(data)
    spans = builtins.text_spans(data, None, table)
    addresses, labels = defaultdict(set), defaultdict(list)
    for pos, _, label in table:
        addresses[label].add(origin+pos)
        labels[origin+pos].append(label)
    unique = {addr: names[0] for addr, names in labels.items() if len(names) == 1}
    cs = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    cs.detail = True

    def decode(symbol):
        source_infer.unique(table, symbol, "Tt")
        require("offset" in spans.get(symbol, {}), "unbounded policy callback")
        return arm_callbacks.decode(cs, data, origin, unique, spans[symbol])
    return origin, table, spans, addresses, decode


def identify(attr, data, origin, table, spans, decode):
    source_port.ident(attr)
    show, store = "show_"+attr, "store_"+attr
    require(spans.get(show, {}).get("size") == 20 and spans.get(store, {}).get("size") == 136,
            "unsupported callback extents")
    reader, _ = decode(show)
    writer, constants = decode(store)
    fmt = constants.get(60, 0)-origin
    require(0 <= fmt <= len(data)-3, "missing input format")
    guard, flag = recognize(reader, writer, data[fmt:fmt+3])
    array, length = descriptor(data, origin, table, attr, spans[show]["offset"], spans[store]["offset"])
    return guard, flag, array, length


def scan(dev, check=False):
    """Search stock only. A hit is a build lead, never an implementation verdict."""
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, table, spans, _, decode = symbols(data)
    hits, pending = {}, {}
    for name in sorted(spans):
        if not name.startswith("show_") or "store_"+name[5:] not in spans:
            continue
        attr = name[5:]
        try:
            guard, flag, array, length = identify(attr, data, origin, table, spans, decode)
        except ConfigError as error:
            pending[attr] = str(error)
        else:
            hits[attr] = dict(guard=guard, flag=flag, array=array, length=length)
    result = dict(stock_sha256=build.digest(dev.stock_kernel), candidates=hits, pending=pending)
    save(dev.reports/"policy-traces", {"scan.json": json.dumps(result, sort_keys=True, indent=2)+"\n"}, check)
    return result


def run(dev, name, check=False):
    name = identifier(name)
    cfg = dev.raw["policy_trial"][name]
    attr = cfg["attribute"]
    source_port.ident(attr)
    run_name = identifier(cfg["run"])
    _, manifest, out, _ = linked.artifacts(dev, run_name)
    root = linked.location(dev, run_name)
    src = root/"tree"/native.relative(cfg["source"])
    header = root/"tree/include/linux/cpufreq.h"
    obj = src.relative_to(root/"tree").with_suffix(".o")
    original = out/obj
    checked_file(src, cfg["source_sha256"])
    checked_file(header, cfg["header_sha256"])
    checked_file(original, cfg["object_sha256"])
    command = original.with_name("."+obj.name+".cmd")
    args = corpus_diagnostics.arguments(command.read_bytes(), cfg["command_sha256"], src, obj)
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, table, spans, addresses, decode = symbols(data)
    show, store = "show_"+attr, "store_"+attr
    guard, flag, array, length = identify(attr, data, origin, table, spans, decode)
    fragment = source(attr, guard, flag)
    files = extend(src.read_text(), header.read_text(), attr, fragment)
    caller = cfg["allocator"]
    ops, _ = decode(caller)
    malloc = "kmem_cache_alloc_trace"
    require(ops.count("bl "+malloc) == 1, "ambiguous policy allocation")
    call = 4*ops.index("bl "+malloc)
    allocated = allocation(data[spans[caller]["offset"]:][:spans[caller]["size"]], call)
    folder = dev.reports/"recovery"
    folder.mkdir(exist_ok=True, parents=True)
    with scratch(dev.work/"tmp", name, "policy") as work:
        for rel, text in files.items():
            dest = work/rel
            dest.parent.mkdir(exist_ok=True)
            dest.write_text(text)
        def compile_one(patched, diagnostics, stem=None):
            flags = (["-I"+str(work)] if patched else [])+args
            if diagnostics:
                flags += ["-Xclang", "-fdump-record-layouts"]
            output = work/((stem or ("candidate" if patched else "control"))+".o")
            unit = work/"candidate.c" if patched else src
            def execute(cmd, stdin=None):
                proc = subprocess.run(cmd, cwd=out, input=stdin, capture_output=True,
                                      env=dict(KR_TRIAL_CC=manifest["compiler"], TMPDIR=str(work),
                                               PATH="/usr/bin:/bin", LC_ALL="C"))
                require(proc.returncode == 0, f"policy compilation failed: {proc.stderr[-600:]!r}")
                return proc.stdout
            cc = root/"bin/kr-trial-cc"
            raw = work/"raw.o"
            dump = execute([cc, *flags, "-c", "-o", raw, unit])
            layout = source_port.parse_layout(dump.decode(), "cpufreq_policy") if diagnostics else None
            # Replay scripts/Makefile.build's CONFIG_MODVERSIONS step on each source.
            pp = execute([cc, "-E", "-D__GENKSYMS__", *flags, unit])
            version = output.with_suffix(".ver")
            version.write_bytes(execute(["scripts/genksyms/genksyms", "-r", "/dev/null"], pp))
            execute(["arm-linux-gnueabihf-ld", "-EL", "-r", "-o", output, raw, "-T", version])
            return output, layout
        control, before = compile_one(False, True)
        checked_file(control, cfg["object_sha256"])
        key = "linux/cpufreq.h"
        alternative = extend(src.read_text(), header.read_text(), attr, fragment, "u8")
        (work/key).write_text(alternative[key])
        compile_one(True, False, "byte")
        (work/key).write_text(files[key])
        candidate, after = compile_one(True, True)
        first = build.digest(candidate)
        version_digest = build.digest(work/"candidate.ver")
        candidate.unlink()
        compile_one(True, False)
        checked_file(candidate, first)
        checked_file(work/"candidate.ver", version_digest)
        exports = export_check(data, table, *(versions((work/(stem+".ver")).read_text())
                                              for stem in ("control", "byte", "candidate")))
        verify_layout(before, after, attr, guard, flag)
        require(allocated == after["size"], "stock allocation disagrees with layout")
        def compare(path, size):
            module = Module(path, named_arm_calls=True)
            bodies = module.bodies()
            raw, refs = bodies[".text", caller]
            require(refs.get((call, 28)) == (("external", malloc, -8),) and allocation(raw, call) == size,
                    "allocation at different call site")
            verdicts = {n: driver.compare_body(data, origin, spans[n], body, addresses)
                        for (section, n), body in bodies.items() if section == ".text" and body
                        and "offset" in spans.get(n, {}) and len(addresses[n]) == 1}
            return module, {n: v for n, v in verdicts.items() if v["status"] == "agree"}
        _, prior = compare(control, before["size"])
        module, current = compare(candidate, allocated)
        require(not prior.keys()-current.keys() and {show, store} <= current.keys()-prior.keys(),
                "new callbacks or earlier direct matches failed")
        sizes = {attr: 16, "default_attrs": length}
        tables = kernel_trial.compare_tables(module, kernel_trial.layout(candidate), dict(tables=sizes), data,
                                             origin, dict(addresses, default_attrs={origin+array}))
        require(all(t["status"] == "agree" for t in tables.values()), "attribute table did not reproduce")
        trial = archive_files(dev, name, work, [*files, "control.o", "candidate.o",
                                               "control.ver", "byte.ver", "candidate.ver"], check)
    functions = {n: dict(stock=spans[n], status="agree", rule="policy-byte") for n in (show, store)}
    trial.update(functions={n: current[n] for n in functions}, tables=tables,
                 bindings=dict(family="policy-byte", attribute=attr, array=array, guard=guard, flag=flag,
                               field_type="bool", exports=exports,
                               before=before, after=after, allocator=caller, call=call, allocated=allocated))
    result = dict(stock_sha256=manifest["stock_sha256"], selection=cfg, comparison=dict(run=run_name),
                  functions=functions, kernel_trial=trial, preserved_direct=sorted(prior),
                  compiler_sha256=manifest["compiler_sha256"], source=cfg["source"])
    if not check:
        recover.prevent_regression(folder/(name+".json"), result)
    save(folder, {name+".kernel.c": files["candidate.c"], name+".h": files["linux/cpufreq.h"],
                  name+".inc": fragment, name+".json": json.dumps(result, sort_keys=True, indent=2)+"\n"}, check)
    return result

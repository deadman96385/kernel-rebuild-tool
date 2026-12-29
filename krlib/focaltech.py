"""Source ports for FocalTech in-cell diagnostics and externally supplied firmware."""
from fractions import Fraction
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from . import build, builtins, driver, kernel_trial, state_link, stock
from .elfmod import Module
from .source_infer import branch, pairs, replace_macro, require, unique, words


TEST = "focaltech_test/focaltech_test.c"
INI = "focaltech_test/focaltech_test_ini.c"
FLASH = "focaltech_flash.c"


def change(data, old, new, count=1):
    require(data.count(old) == count, f"unexpected donor occurrence count for {old[:55]!r}")
    return data.replace(old, new)


def short_read_source(raw, name):
    """Only bypass cleanup when the short request is backed by the stack array."""
    require(re.fullmatch(r"[a-zA-Z_]\w*", name), "invalid short read function")
    start = b"static ssize_t "+name.encode()+b"("
    require(raw.count(start) == 1, "missing or ambiguous proc reader")
    body, end, _ = raw[raw.index(start):].partition(b"\n}\n")
    require(end, "unterminated proc reader")
    sizes = re.findall(rb"^#define[ \t]+PROC_BUF_SIZE[ \t]+(\d+)[ \t]*$", raw, re.M)
    require(len(sizes) == 1, "ambiguous proc buffer capacity")
    alloc = (b"    if (buflen > PROC_BUF_SIZE) {\n"
             b"        readbuf = (u8 *)kzalloc(buflen * sizeof(u8), GFP_KERNEL);")
    guard = re.search(rb"    case PROC_GET_DRIVER_INFO:\n        if \(buflen >= (\d+)\) \{\n"
                      rb"((?:            [^\n]+\n)+)        \}\n        break;", body)
    require(guard and body.count(b"case PROC_GET_DRIVER_INFO:") == 1
            and body.count(b"int buflen = count;") == 1
            and body.count(b"u8 tmpbuf[PROC_BUF_SIZE]") == 1
            and body.count(alloc) == 1 and body.index(alloc) < guard.start()
            and b"    } else {\n        readbuf = tmpbuf;\n    }" in body[:guard.start()]
            and b"if ((buflen > PROC_BUF_SIZE) && readbuf) {\n        kfree(readbuf);" in body[guard.end():],
            "unrecognized short read source")
    minimum, capacity = int(guard[1]), int(sizes[0])
    require(0 < minimum <= min(255, capacity), "short read may require cleanup")
    replacement = (b"    case PROC_GET_DRIVER_INFO:\n        if (buflen < "+guard[1]+b")\n"
                   b"            return 0;\n"+b"".join(line[4:] for line in guard[2].splitlines(True))
                   +b"        break;")
    return change(raw, body, change(body, guard[0], replacement)), minimum, capacity


def short_read_edge(stock_code, candidate, pos, minimum, capacity):
    """Check the earlier exit is the single signed short-length edge skipping cleanup."""
    from .notifier import branch as destination
    require(len(stock_code) == len(candidate) and 4 <= pos <= len(candidate)-4 and pos % 4 == 0,
            "bad short read branch position")
    cmp, jump = struct.unpack_from("<II", stock_code, pos-4)
    old, = struct.unpack_from("<I", candidate, pos)
    require(cmp & 0xfff0ffff == 0xe3500000 | minimum and jump >> 24 == old >> 24 == 0xba,
            "unexpected short read comparison")
    cleanup, end = destination(old, pos), destination(jump, pos)
    require(pos < cleanup < end < len(candidate), "unexpected cleanup range")
    bound, = struct.unpack_from("<I", stock_code, cleanup)
    rotate = ((bound >> 8) & 15)*2
    value = bound & 255
    decoded = ((value >> rotate) | (value << (32-rotate))) & 0xffffffff
    require(bound & 0xfffff000 == cmp & 0xfffff000 and decoded == capacity,
            "cleanup checks a different buffer or capacity")
    return cleanup, end


def short_read(dev, name, files, compile_one):
    src = "focaltech_ex_fun.c"
    new, minimum, capacity = short_read_source(files[src], name)
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, table = builtins.symbol_table(data)
    begin, end = unique(table, name, "tT")
    addresses = {}
    for off, _, symbol in table:
        addresses.setdefault(symbol, set()).add(origin+off)
    require(len(addresses.get("kfree", ())) == 1, "ambiguous release target")
    subset = {n: text for n, text in files.items() if n.endswith(".h") or n == src}
    with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as folder:
        obj = compile_one(Path(folder), subset)[src]
        code = Module(obj, named_arm_calls=True).bodies().get((".text", name))
        require(code, "missing short read control")
        result = driver.compare_body(data, origin, dict(offset=begin, size=end-begin), code, addresses)
        require(result.get("status") == "code-diff" and result.get("different_words") == 1,
                "expected a single short read branch difference")
        pos, = result["word_offsets"]
        cleanup, exit_pos = short_read_edge(data[begin:end], code[0], pos, minimum, capacity)
        require(sum(cleanup <= at < exit_pos and kind == 28 and targets == (("external", "kfree", -8),)
                    for (at, kind), targets in code[1].items()) == 1, "missing release call in cleanup")
        files[src] = new
        return dict(caller=name, minimum=minimum, capacity=capacity, branch=pos, cleanup=cleanup,
                    stock_target=exit_pos, control=result, object_sha256=build.digest(obj))


def best_literals(expected, candidates):
    """Unique highest Jaccard score. Never use this score to credit a body."""
    scores = {name: Fraction(len(values & expected), len(values | expected))
              for name, values in candidates.items() if values & expected}
    require(scores, "no candidate has matching literals")
    winners = [name for name, score in scores.items() if score == max(scores.values())]
    require(len(winners) == 1, "ambiguous test source")
    return winners[0]


def select_tests(dev, spec, read, files, compile_one):
    """Rank complete pinned test implementations against stock before integrating one."""
    import capstone
    cfg = spec["tests"]
    model = spec["model"]
    unit = "focaltech_test/chip_test.c"
    name = "start_test_"+model
    image = stock.kernel_bytes(dev.stock_kernel)
    origin, table = builtins.symbol_table(image)
    first, end = unique(table, name, "tT")
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    cs.detail = True
    refs, _ = driver.disassemble(cs, image, origin, {}, dict(offset=first, size=end-first))
    expected = {json.loads(s).encode("ascii") for s in refs["references"]}
    generated = files[unit]
    pending = between(generated, b"/* Pending implementation.", b"struct test_funcs test_func_")
    suffix = change(generated[generated.index(b"static int param_init_"):], pending, b"")
    headers = {n: s for n, s in files.items() if n.endswith(".h")}
    sources, literals, metrics = {}, {}, {}
    with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as tmp:
        for donor in cfg["models"]:
            require(re.fullmatch(r"ft[0-9]+[a-z]*", donor) and donor not in sources, "invalid test donor")
            path = cfg["prefix"]+"/focaltech_test_"+donor+".c"
            raw = read(cfg["donor"], path)
            marker = b"struct test_funcs test_func_"+donor.encode()+b" = {"
            require(raw.count(marker) == 1 and raw.rstrip().endswith(b"};"), "missing test descriptor")
            text = change(raw.split(marker)[0], b'"../focaltech_test.h"', b'"focaltech_test.h"')
            sources[donor] = text.replace(donor.encode(), model.encode())+suffix
            path = compile_one(Path(tmp)/donor, dict(headers, **{unit: sources[donor]}))[unit]
            module = Module(path, named_arm_calls=True)
            body, targets = module.bodies()[".text", name]
            items = {v[0][1] for v in targets.values() if len(v) == 1 and v[0][0] == "string"}
            metrics[donor] = dict(size=len(body), shared=len(expected & items), total=len(items),
                                  object_sha256=build.digest(path))
            literals[donor] = items
    winner = best_literals(expected, literals)
    text = sources[winner]
    corrected = []
    for field in (b"cb_min/max", b"rawdata_min/max"):
        old = field+b" test_result is null"
        new = field+b" is null"
        if new+b"\n" in expected and old+b"\n" in literals[winner]:
            text = change(text, old, new)
            corrected.append(new.decode())
    files[unit] = text
    return dict(selected=winner, stock_size=end-first, stock_literals=len(expected),
                candidates=metrics, diagnostic_changes=corrected)


def between(data, first, stop):
    require(data.count(first) == data.count(stop) == 1 and data.index(first) < data.index(stop),
            "ambiguous donor source boundaries")
    return data[data.index(first):data.index(stop)]


def diagnostics(files, read, cfg, data, origin, table):
    """Bring over the complete show/store pair, keeping the receiving API."""
    def donor(path):
        return read(cfg["donor"], cfg["prefix"]+"/"+path)

    header = TEST[:-1]+"h"
    bounds = b"static ssize_t fts_test_show(", b"static struct attribute *fts_test_attributes"
    block = between(donor(TEST), *bounds)
    block = change(block, b"= fts_data;", b"= dev_get_drvdata(dev);", 2)
    block = change(block, b"fts_esdcheck_switch(", b"fts_esdcheck_switch(ts_data, ", 2)
    files[TEST] = change(files[TEST], between(files[TEST], *bounds), block)
    other = donor(header)
    paths = re.findall(rb'^#define FTS_INI_FILE_PATH\s+("[/\w.-]+")$', other, re.M)
    require(len(paths) == 1 and re.search(rb"^#define TEST_SAVE_FAIL_RESULT[ \t]+0$", other, re.M),
            "unexpected factory profile")
    for name in ("fts_test_show", "fts_test_save_test_data"):
        code = words(data, *unique(table, name, "tT"))
        require(any(addr >= origin and data.startswith(paths[0][1:-1]+b"\0", addr-origin)
                    for r in range(4) for _, _, addr in pairs(code, r)), f"missing path evidence for {name}")
    text = files[header]
    for macro, value in [(b"FTS_INI_FILE_PATH", paths[0]), (b"FTS_OUT_FILE_PATH", b"FTS_INI_FILE_PATH"),
                         (b"TEST_SAVE_FAIL_RESULT", b"0")]:
        text = replace_macro(text, macro, rb'"[/\w.-]+"|1', b"#define "+macro+b" "+value)
    files[header] = text
    proof = dict(path=paths[0][1:-1].decode(), callbacks=["fts_test_show", "fts_test_store"])
    if integration := cfg.get("integration"):
        source = read(integration["donor"], integration["prefix"]+"/focaltech_core.c")
        declarations = read(integration["donor"], integration["prefix"]+"/focaltech_core.h")
        core, header = "focaltech_core.c", "focaltech_core.h"
        calls = {}
        for name, caller, before in (("fts_test_init", integration["probe"], b"    ret = fts_esdcheck_init(ts_data);"),
                                     ("fts_test_exit", integration["remove"], b"    fts_esdcheck_exit(ts_data);")):
            target, _ = unique(table, name, "T")
            pos, limit = unique(table, caller, "tT")
            code = words(data, pos, limit)
            hits = [i*4 for i, op in enumerate(code) if op >> 24 == 0xeb and branch(code, pos, i) == target]
            require(len(hits) == 1, f"expected one factory call in {caller}")
            calls[name] = dict(caller=caller, offset=hits[0])
            blocks = re.findall(rb"^#if FTS_TEST_EN\n([^#]+?)^#endif$", source, re.M)
            selected = [s for s in blocks if name.encode()+b"(ts_data);" in s]
            prototype = b"int "+name.encode()+b"(struct fts_ts_data *ts_data);"
            require(len(selected) == 1 and declarations.count(prototype) == 1, "unexpected factory hook")
            files[core] = change(files[core], before, selected[0]+b"\n"+before)
            anchor = b"int fts_fwupg_init(struct fts_ts_data *ts_data);"
            files[header] = change(files[header], anchor, prototype+b"\n"+anchor)
        files["focaltech_config.h"] = replace_macro(files["focaltech_config.h"], b"FTS_PINCTRL_EN",
                                                    b"1", b"#define FTS_PINCTRL_EN 0")
        proof["hooks"] = calls
    return proof


def modules(data, origin, table, names):
    """Generate typed references only. Neither read nor emit firmware contents."""
    first, last = unique(table, "module_list", "D")
    require(len(names) >= 2 and last-first == 28*len(names) and len(names) == len(set(names)),
            "unexpected module table extent")
    decls, rows, external = [], [], {}
    for i, name in enumerate(names):
        require(re.fullmatch(r"fw_file\d*", name), "invalid firmware array name")
        start, end = unique(table, name, "D")
        ident, vendor, addr, length = struct.unpack_from("<I16sII", data, first+28*i)
        require(vendor == bytes(16) and addr == origin+start and end-start == length and ident == i,
                "unexpected module record or firmware extent")
        decls.append(f"extern u8 {name}[{length}];")
        rows.append(f'    {{{ident}, "", {name}, sizeof({name})}},')
        external[name] = length
    source = "\n".join(decls+["", "struct upgrade_module module_list[] = {", *rows, "};", "", ""])
    return source.encode(), external


def firmware(files, read, cfg, selector, data, origin, table):
    """Select the donor's built-in firmware branch, without defining firmware arrays."""
    for src in (FLASH, "focaltech_flash.h"):
        require(src not in files, "duplicate flash source")
        files[src] = read(cfg["donor"], cfg["prefix"]+"/"+src)
    text = files[FLASH]
    block, external = modules(data, origin, table, cfg["arrays"])
    text = change(text, between(text, b"u8 fw_file[]", b"struct upgrade_setting_nf upgrade_setting_list"), block)
    # Retain only the prefix of real donor settings. Require full linked bytes below.
    first, last = unique(table, "upgrade_setting_list", "D")
    count, tail = divmod(last-first, 20)
    settings = between(text, b"struct upgrade_setting_nf upgrade_setting_list[] = {", b"struct fts_upgrade *fwupgrade;")
    rows = settings.splitlines(keepends=True)
    require(not tail and 0 < count <= len(rows)-3 and rows[-2:] == [b"};\n", b"\n"]
            and all(re.fullmatch(rb"    \{0x[0-9A-F]+, [^{}]+\},\n", row) for row in rows[1:-2]),
            "unexpected upgrade settings")
    text = change(text, settings, b"".join(rows[:1+count]+rows[-2:]))
    text = replace_macro(text, b"FTS_FW_REQUEST_SUPPORT", b"1", b"#define FTS_FW_REQUEST_SUPPORT 0")
    # This donor optionally skips the boot state checks. The target always runs them.
    text = change(text, b"  if (!upg->ts_data->force_reflash) {\n", b"")
    text = change(text, b"  } //!force_reflash\n", b"")
    text = change(text, between(text, b"int fts_fw_update_vendor_name(", b"static int fts_get_fw_file_via_request_firmware("), b"")
    # The target builds ESD support with a disabled initial runtime setting.
    text, edits = re.subn(rb"#if FTS_ESDCHECK_EN\n(    fts_esdcheck_switch[^\n]+\n)#endif\n", rb"\1", text)
    require(edits == 3, "unexpected ESD integration")
    init = between(text, b"int fts_fwupg_init(", b"int fts_fwupg_exit(")
    adapted = change(init, b"    FTS_FUNC_ENTER();\n", b"")
    adapted = change(adapted, b"    FTS_FUNC_EXIT();\n", b"")
    point = b"    if (1 == setting_count)"
    adapted = change(adapted, point, f"    fwupgrade->module_id = {selector}();\n".encode()+point)
    files[FLASH] = change(text, init, f"extern int {selector}(void);\n\n".encode()+adapted)
    header = "focaltech_config.h"
    text = replace_macro(files[header], b"FTS_AUTO_UPGRADE_EN", b"0", b"#define FTS_AUTO_UPGRADE_EN 1")
    files[header] = replace_macro(text, b"FTS_GET_MODULE_NUM", b"0",
                                  b"#define FTS_GET_MODULE_NUM %d" % len(external))
    return dict(external_arrays=external, settings=count)


def pointer_slot(table, origin, alias):
    """Require exactly the declared pair of labels between two independent boundaries."""
    slot = "fwupgrade"
    previous, at = unique(table, "fts_ftest", "B")
    labels = [(kind, n) for off, kind, n in table if off == at]
    end = next((off for off, _, _ in table if off > at), None)
    require(at-previous == 4 and (at+origin) % 4 == 0 and end == at+4
            and alias != slot and sorted(labels) == sorted([("B", slot), ("B", alias)])
            and all(sum(n == key for _, _, n in table) == 1 for key in (slot, alias))
            and sum(off == end for off, _, _ in table) == 1, "ambiguous pointer boundaries")
    return at+origin


def lifecycle(data, origin, table, slot, bodies, target, selector):
    """Cross-check allocation, use as a pointer, free and clearing in both images."""
    evidence = {}
    for name, reg in (("fts_fwupg_init", 8), ("fts_fwupg_exit", 4)):
        first, last = unique(table, name, "Tt")
        original = words(data, first, last)
        code, refs = bodies[".text", name]
        compiled = words(code, 0, len(code))
        matches = [(i, j) for i, j, addr in pairs(original, reg) if addr == slot]
        require(len(matches) == 1, "expected one materialized pointer address")
        i, j = matches[0]
        require((i, j, 0) in pairs(compiled, reg)
                and refs.get((4*i, 43)) == refs.get((4*j, 44)) == (target,), "wrong pointer relocation")
        if name.endswith("_init"):
            # Allocation size, null check, store, selector call, reload and field assignment.
            fixed = {i-2: 0xe3a02028, i+1: 0xe3500000, j+1: 0xe5880000,
                     j+4: 0xe5981000, j+12: 0xe5810010}
            calls = {i-1: "kmem_cache_alloc_trace", j+3: selector}
            require(j == i+2, "unexpected allocation sequence")
        else:
            fixed = {j+1: 0xe5940000, j+2: 0xe3500000, j+9: 0xe5940000,
                     j+13: 0xe3a00000, j+14: 0xe5840000}
            calls = {j+12: "kfree"}
            require(j == i+1, "unexpected cleanup sequence")
        require(all(0 <= p < min(len(original), len(compiled)) and original[p] == compiled[p] == op
                    for p, op in fixed.items()), "pointer access or field mismatch")
        for p, label in calls.items():
            require(branch(original, first, p) == unique(table, label, "tT")[0]
                    and refs.get((4*p, 28)) == (("external", label, -8),), "pointer call mismatch")
        evidence[name] = dict(address_pair=[4*i, 4*j], accesses=sorted(4*p for p in fixed), calls=list(calls.values()))
    return evidence


def compare_slot(path, offset, slot, data, origin, table, addresses, selector, unit):
    """Bind only the measured pointer. Never resolve the other alias or change its table verdict."""
    entries = kernel_trial.layout(path)
    target = (".bss", 0, offset)
    require(entries.get(target) == ("fwupgrade", 4), "wrong compiled pointer extent")
    bodies = Module(path, named_arm_calls=True).bodies()
    proof = lifecycle(data, origin, table, slot, bodies, target, selector)
    rows, pending = {}, {}
    for name, raw in unit["functions"].items():
        if raw["status"] != "unresolved":
            continue
        first, end = unique(table, name, "tT")
        code, refs = bodies[".text", name]
        bound = {k: (("external", "fwupgrade", 0),) if v == (target,) and k[1] in (43, 44) else v
                 for k, v in refs.items()}
        if bound == refs:
            continue
        row = driver.compare_body(data, origin, dict(offset=first, size=end-first), (code, bound), addresses)
        if row["status"] != "agree":
            pending[name] = row
            continue
        # Intra-object calls can be fully assembled without any relocation.
        # Check their named destinations as well as their exact branch words.
        start, = [pos for (sec, _, pos), (n, size) in entries.items() if sec == ".text" and n == name]
        instructions = words(code, 0, len(code))
        local = []
        for i, op in enumerate(instructions):
            if op >> 24 != 0xeb or (4*i, 28) in refs:
                continue
            destination = branch(instructions, start, i)
            label, _ = entries.get((".text", 0, destination), (None, None))
            require(label and (".text", label) in bodies and
                    addresses.get(label) == {origin+first+destination-start}, "unverified local branch")
            local.append(label)
        rows[name] = dict(**row, local_calls=local)
    return dict(lifecycle=proof, functions=rows, pending=pending)


def verify(cfg, options, objects, units, data, origin, table, addresses):
    spec = options["focaltech"]["flash"]
    linker = Path(cfg["linker"])
    require(linker.is_absolute() and build.digest(linker) == cfg["sha256"], "unverified linker")
    unit = units[FLASH]
    require(all(unit["tables"][n]["status"] == "agree" for n in ("module_list", "upgrade_setting_list")),
            "different firmware descriptors or upgrade settings")
    slot = pointer_slot(table, origin, spec["alias"])
    require(addresses["fwupgrade"] == {slot} and state_link.section(objects[FLASH]) == (4, 4, [(0, "fwupgrade", 4)]),
            "wrong firmware pointer")
    args = slot, data, origin, table, addresses, options["selector"], unit
    original = compare_slot(objects[FLASH], 0, *args)
    with tempfile.TemporaryDirectory(dir=objects[FLASH].parent) as tmp:
        output = Path(tmp)/"state.o"
        subprocess.run([linker, "-r", "-o", output, objects[TEST], objects[INI], objects[FLASH]], check=True)
        require(state_link.section(output) == (4, 8, [(0, "fts_ftest", 4), (4, "fwupgrade", 4)]),
                "unexpected linked firmware state layout")
        linked = compare_slot(output, 4, *args)
        require(linked == original, "different firmware pointer comparisons after link")
        for name, row in linked["functions"].items():
            unit["functions"][name] = dict(**row, original=unit["functions"][name], linked_bss=["fwupgrade"])
        return dict(address=slot, unresolved_alias=spec["alias"], separate=original, linked=linked,
                    sha256=build.digest(output))

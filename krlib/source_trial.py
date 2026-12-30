"""Replayable partial driver candidates built from pinned C sources, never installed."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

from . import adapters, build, builtins, calibration, callback_stores, kernel_trial, link_audit, native, source_adapt, source_port
from . import notifier, rodata_link, source_infer, state_anchor, state_link, stock
from .config import ConfigError, git
from .elfmod import Module
from .workspace import identifier


def source_path(value):
    path = native.relative(value)
    if not re.fullmatch(r"[A-Za-z0-9_][\w.+/-]*\.[ch]", path) or path != value:
        raise ConfigError(f"expected a relative C source or header path: {value}")
    return path


def splice(left, right, anchor):
    """Take a whole integration tail, preserving the line positions of the original prefix."""
    if not re.fullmatch(r"[\w *]+[ \*][a-zA-Z_]\w*\(", anchor, re.ASCII):
        raise ConfigError("expected a C function definition prefix")
    marker = re.compile(rb"^"+re.escape(anchor.encode()), re.M)
    a, b = [list(marker.finditer(data)) for data in (left, right)]
    if len(a) != 1 or len(b) != 1:
        raise ConfigError(f"non-unique or absent integration anchor: {anchor}")
    return left[:a[0].start()]+right[b[0].start():]


def define_name(value):
    if not re.fullmatch("[_a-zA-Z][_a-zA-Z0-9]*", value):
        raise ConfigError(f"invalid preprocessor name {value!r}")
    return value


def switches(data, settings):
    for name, value in settings.items():
        key = define_name(name).encode()
        pattern = rb"^([ \t]*#[ \t]*define[ \t]+"+key+rb"[ \t]+)[01]([ \t]*)$"
        if type(value) is not int or value not in (0, 1) or len(re.findall(
                rb"^[ \t]*#[ \t]*define[ \t]+"+key+rb"\b", data, re.M)) != 1:
            raise ConfigError(f"expected one boolean setting for {name}")
        data, count = re.subn(pattern, lambda m: m[1]+str(value).encode()+m[2], data, flags=re.M)
        if count != 1:
            raise ConfigError(f"cannot toggle {name}")
    return data


def materialize(dev, cfg, *, baseline=False, evidence=None):
    files, inputs, donors = {}, {}, {}

    def read(key, path):
        if key not in donors:
            donors[key] = dev.donor(key)
            donors[key].check()
        donor = donors[key]
        path = source_path(path)
        info = git(donor.path, "ls-tree", donor.rev, "--", path)
        match = re.fullmatch(r"100(?:644|755) blob ([0-9a-f]+)\t"+re.escape(path), info)
        if not match:
            raise ConfigError(f"expected a tracked regular file: {key}/{path}")
        raw = subprocess.check_output(["git", "-C", donor.path, "cat-file", "blob", match[1]])
        inputs[key+"/"+path] = dict(revision=donor.rev, url=donor.url, blob=match[1], sha256=sha256(raw).hexdigest())
        return raw.replace(b"\r\n", b"\n")

    for tree in cfg["tree"]:
        for name in tree["files"]:
            name = source_path(name)
            if name in files:
                raise ConfigError(f"duplicate candidate file {name}")
            files[name] = read(tree["donor"], str(Path(tree.get("prefix", ""))/name))
    for item in cfg.get("splice", []):
        name = source_path(item["file"])
        if name not in files or not name.endswith(".c"):
            raise ConfigError(f"missing integration source {name}")
        files[name] = splice(files[name], read(item["donor"], item["path"]), item["anchor"])
    for name, settings in cfg.get("switches", {}).items():
        if name not in files or not name.endswith(".h"):
            raise ConfigError(f"missing settings header {name}")
        files[name] = switches(files[name], settings)
    if not any(n.endswith(".c") for n in files):
        raise ConfigError("no C translation units")
    if baseline:
        return files, inputs
    if adaptation := cfg.get("adapt"):
        calls = source_adapt.adapt(dev, adaptation, files, read)
        if evidence is not None:
            evidence["converted_calls"] = calls
    for item in cfg.get("port", []):
        name = source_path(item["file"])
        if name not in files:
            raise ConfigError(f"missing port input {name}")
        if "defaults" in item and name.endswith(".h"):
            files[name] = switches(files[name], item["defaults"])
            continue
        donor = read(item["donor"], item["path"])
        if name.endswith(".c") and "assignment" in item:
            files[name] = source_port.assignment_tail(files[name], donor, item["assignment"])
        elif name.endswith(".c"):
            files[name] = source_port.port_cases(files[name], donor, item["first"], item["stops"])
        else:
            files[name] = source_port.prototype(files[name], donor, item["prototype"], item["before"])
    if layout := cfg.get("layout"):
        header = source_path(layout["header"])
        if header not in files or not header.endswith(".h") or layout["unit"] not in files:
            raise ConfigError("missing layout header or translation unit")
        for record, names in layout["omit"].items():
            if record not in [layout["container"], *layout["alternatives"]]:
                raise ConfigError(f"unmeasured record {record}")
            files[header] = source_port.trim_fields(files[header], record, names)
    if options := cfg.get("infer"):
        inferred = source_infer.infer(dev, options, files, read)
        spec = options.get("focaltech", {})
        if spec.get("tests") or spec.get("short_read"):
            ft = adapters.load("focaltech")
            tc = toolchain(dev, cfg)
            (dev.work/"tmp").mkdir(parents=True, exist_ok=True)
        if spec.get("tests"):
            inferred["tests"] = ft.select_tests(
                dev, spec, read, files, lambda path, src: compile_sources(path, src, tc)[0])
        if name := spec.get("short_read"):
            inferred["short_read"] = ft.short_read(
                dev, name, files, lambda path, src: compile_sources(path, src, tc)[0])
        if evidence is not None:
            evidence["inferred"] = inferred
    if specs := cfg.get("function_trials"):
        from . import donor_functions
        control = donor_functions.prepare(files, specs, read)
        if evidence is not None:
            evidence["donor_inputs"] = control
    return files, inputs


def toolchain(dev, cfg):
    recovery = dev.raw.get("recovery", {})
    variants = recovery.get("alternates", [])
    index = cfg.get("alternate")
    if (dev.arch != "arm" or not dev.stock_kernel or not dev.base_rev or type(index) is not int
            or not 0 <= index < len(variants)):
        raise ConfigError("expected ARM stock kernel, pinned base and recovery alternate index")
    config = stock.config_bytes(dev).splitlines()
    if b"CONFIG_ARM=y" not in config or b"CONFIG_THUMB2_KERNEL=y" in config:
        raise ConfigError("source-trial needs A32 code")
    if git(dev.base, "rev-parse", "HEAD") != dev.base_rev or git(dev.base, "status", "--porcelain", "-uno"):
        raise ConfigError("source-trial requires an unmodified pinned kernel")
    profile, calibration_cfg = variants[index], recovery["calibration"]
    cc, assembler = Path(profile["compiler"]), Path(calibration_cfg["assembler"])
    if (not cc.is_absolute() or not cc.is_file() or build.digest(cc) != profile["sha256"]
            or profile.get("cpu", "generic") != "generic" or not assembler.is_absolute()
            or assembler.name != "as" or not assembler.is_file()
            or build.digest(assembler) != calibration_cfg["assembler_sha256"]):
        raise ConfigError("invalid compiler or assembler profile")
    flags = kernel_trial.kernel_flags(dev, cc)+kernel_trial.register_flags(profile)
    if cfg.get("kernel_c_semantics"):
        flags += calibration.KERNEL_C_FLAGS
    flags += ["-no-integrated-as", "-B"+str(assembler.parent), "-I."]
    flags += ["-I"+native.relative(s) for s in cfg.get("includes", [])]
    flags += ["-D"+define_name(s) for s in cfg.get("defines", [])]
    for key, _, options in calibration.stages(cfg):
        if index != calibration_cfg.get("candidate"):
            raise ConfigError("compiler experiments require the calibrated kernel profile")
        path, _ = calibration.profile_compiler(calibration_cfg, key)
        cc = Path(path)
        flags.extend(options)
    return dict(compiler=str(cc), compiler_sha256=build.digest(cc), assembler=str(assembler),
                assembler_sha256=build.digest(assembler), flags=flags, base_revision=dev.base_rev,
                config_sha256=build.digest(dev.out/".config"), autoconf_sha256=build.digest(dev.out/"include/generated/autoconf.h"))


def compile_sources(folder, files, tc, *, full_errors=False, local_users=None):
    for name, data in files.items():
        build.put(folder/name, data)

    def compile_one(src):
        obj = Path(src).with_suffix(".o")
        dep = obj.with_suffix(".d")
        flags = tc.get("unit_flags", {}).get(src, [])
        command = [tc["compiler"], *tc["flags"], *flags, "-MD", "-MF", str(dep), "-c", src, "-o", str(obj)]
        if "isolated_driver" in tc:
            from . import driver_benchmark
            command = driver_benchmark.sandbox(tc["isolated_driver"], folder) + command
        proc = subprocess.run(command, cwd=folder, capture_output=True, env=dict(os.environ, TMPDIR=str(folder)))
        if proc.returncode:
            errors = proc.stderr.decode(errors="replace")
            raise ConfigError(src+" failed to compile\n"+(errors if full_errors else errors[-3000:]))
        deps = (folder/dep).read_text().replace("\\\n", " ").split(":", 1)[1].split()
        (folder/dep).unlink()
        warnings = proc.stderr.decode(errors="replace").replace(str(folder), ".")
        # GNU as prints Clang's random temporary filename. Preserve every warning and line.
        warnings = re.sub(r"^\./"+re.escape(obj.stem)+r"-[a-f0-9]{6}\.s:", obj.stem+".s:", warnings, flags=re.M)
        return src, folder/obj, deps, warnings

    objects, headers, diagnostics = {}, {}, {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        for src, obj, deps, warnings in pool.map(compile_one, sorted(s for s in files if s.endswith(".c"))):
            objects[src] = obj
            if warnings:
                diagnostics[src] = warnings
            for path in deps:
                p = (folder/path).resolve()
                if local_users is not None and p.is_relative_to(folder):
                    rel = p.relative_to(folder).as_posix()
                    if rel in local_users:
                        local_users[rel].add(src)
                if not p.is_relative_to(folder) and str(p) not in headers:
                    headers[str(p)] = build.digest(p)
    return objects, headers, diagnostics


def line_hint(row, stock_bytes, code, source, macros):
    """A changed line number is still different code. Record a testable lead only."""
    if (row["status"] != "code-diff" or row["different_words"] != 1
            or "printk" not in row["checked_targets"] or not any("%d" in s for s in row["checked_targets"])):
        return
    pos, = row["word_offsets"]
    a, b = [struct.unpack_from("<I", data, pos)[0] for data in (stock_bytes, code)]
    if a & 0xfff00000 != 0xe3000000 or (a ^ b) & 0xfff0f000:
        return
    before, after = [((v >> 4) & 0xf000) | (v & 0xfff) for v in (a, b)]
    lines = source.split(b"\n")
    if 0 < after <= len(lines):
        call = re.match(rb"\s*(\w+)\s*\(", lines[after-1])
        if call and call[1] in macros:
            row["source_line_lead"] = dict(stock=before, trial=after, delta=before-after, macro=call[1].decode())


def open_mode(code, at, pc, target):
    """Accept only adjacent, unconditional flag and permission loads into r1 and r2."""
    if at < 4 or at % 4 or at+8 > len(code):
        return
    flags, mode, call = struct.unpack_from("<3I", code, at-4)
    delta = ((call & 0xffffff) ^ 0x800000)-0x800000
    if (call >> 24 != 0xeb or pc+at+12+delta*4 != target
            or flags & 0xfff0f000 != 0xe3001000):
        return
    if mode & 0xffffff00 == 0xe3a02000:
        value = mode & 255
    elif mode & 0xfffffe00 == 0xe3002000:
        value = mode & 511
    else:
        return
    return ((flags >> 4) & 0xf000) | (flags & 0xfff), value


def recover_open_modes(files, control, objects, data, origin, table):
    """Isolate a numeric file mode discrepancy before recovering diagnostic lines."""
    targets = {origin+p for p, kind, n in table if n == "filp_open" and kind in "Tt"}
    if len(targets) != 1:
        raise ConfigError("need one filp_open target for file mode recovery")
    target, = targets
    edits = {}
    for name, info in control["functions"].items():
        if info["status"] != "code-diff" or len(info["sources"]) != 1:
            continue
        src, = info["sources"]
        row = control["units"][src]["functions"][name]
        if (row["different_words"] != 2 or row["checked_targets"].count("filp_open") != 1
                or "printk" not in row["checked_targets"]):
            continue
        at, log = row["word_offsets"]
        span = info["stock"]
        start = span["offset"]
        body = Module(objects[src], named_arm_calls=True).bodies().get((".text", name))
        if not body or body[1].get((at+4, 28)) != (("external", "filp_open", -8),):
            continue
        actual = open_mode(data[start:start+span["size"]], at, origin+start, target)
        if not actual:
            continue
        flags, mode = actual
        # The relocation has been cleared. Read only the two argument loads.
        code = body[0]
        if code[at-4:at] != data[start+at-4:start+at]:
            continue
        old, = struct.unpack_from("<I", code, at)
        if old & 0xfffffe00 != 0xe3002000 or old & 511 == mode:
            continue
        donor = old & 511
        calls = list(re.finditer(rb"\bfilp_open\(\s*\w+\s*,\s*O_TRUNC\s*\|\s*O_CREAT\s*\|\s*O_RDWR\s*,"
                                 rb"\s*(0[0-7]{3})\s*\)", files[src]))
        if len(calls) != 1 or int(calls[0][1], 8) != donor:
            continue
        begin, end = calls[0].span(1)
        replacement = b"0" if mode == 0 else f"0{mode:03o}".encode()
        files[src] = files[src][:begin]+replacement+files[src][end:]
        edits[name] = dict(source=src, flags=flags, offset=at, stock=mode, donor=donor,
                           log_offset=log, control=row)
    if not edits:
        raise ConfigError("no supported filp_open permission change")
    return edits


def log_call(data, origin, span, offset, printk):
    """Recognize an unconditional A32 printk(format, function, line) call."""
    if offset < 12 or offset % 4 or offset+8 > span["size"]:
        return
    pos = span["offset"]+offset
    words = struct.unpack_from("<6I", data, pos-16) if offset >= 16 else ()
    signature = [0xe3000000, 0xe3001000, 0xe3400000, 0xe3401000, 0xe3002000]
    call_pos = pos+4
    if [w & 0xfff0f000 for w in words[:5]] != signature:
        # Restoring the ARM address limit can be interleaved with the
        # arguments. Restrict this form to BFI into r0, a plain word store
        # through r0 and two barriers. Neither r1 nor r2 may be overwritten.
        if offset+28 > span["size"]:
            return
        seq = struct.unpack_from("<10I", data, pos-12)
        words = [seq[i] for i in (5, 0, 7, 2, 3, 9)]
        if ([w & 0xfff0f000 for w in words[:5]] != signature
                or seq[1] & 0xffe0f070 != 0xe7c00010 or seq[4] & 0xffff0fff != 0xe5800000
                or seq[6] & 0xfffffff0 != 0xf57ff040 or seq[8] != 0xf57ff06f):
            return
        call_pos = pos+24
    branch = words[5]
    delta = ((branch & 0xffffff) ^ 0x800000)-0x800000
    if branch >> 24 != 0xeb or origin+call_pos+8+delta*4 != printk:
        return
    imm = [((w >> 4) & 0xf000) | (w & 0xfff) for w in words[:5]]
    args = []
    for low, high in zip(imm[:2], imm[2:4]):
        start = (low | high << 16)-origin
        if not 0 <= start < len(data):
            return
        end = data.find(b"\0", start, start+256)
        if end < 0:
            return
        args.append(data[start:end])
    fmt, func = args
    if (re.fullmatch(rb'[^%"\\\r\n]*%s[^%"\\\r\n]*%d[^%"\\\r\n]*\n', fmt)
            and all(32 <= c < 127 for c in fmt[:-1]) and re.fullmatch(rb"\w+", func) and imm[4]):
        return fmt, func, imm[4]


def recover_log_lines(files, control, data, origin, table):
    """Restore only a proven diagnostic argument. Keep source coordinates intact."""
    targets = {origin+p for p, kind, n in table if n == "printk" and kind in "Tt"}
    if len(targets) != 1:
        raise ConfigError("need one printk target for diagnostic recovery")
    printk, = targets
    edits = {}
    for name, info in control["functions"].items():
        if info["status"] != "code-diff" or len(info["sources"]) != 1:
            continue
        src, = info["sources"]
        row = control["units"][src]["functions"][name]
        hint = row.get("source_line_lead")
        if not hint:
            continue
        at, = row["word_offsets"]
        call = log_call(data, origin, info["stock"], at, printk)
        if not call or call[2] != hint["stock"]:
            continue
        fmt, func, line = call
        literal = fmt[:-1]+b"\\n"
        macro = hint["macro"].encode()
        definition = (rb"^#define\s+"+macro+rb"\(\)\s+do\s*\{\s*printk\(\""+re.escape(literal)
                      +rb'\",\s*__func__,\s*__LINE__\);\s*\}\s*while\s*\(0\)[ \t]*$')
        definitions = sum(len(re.findall(definition, raw.replace(b"\\\n", b" "), re.M))
                          for raw in files.values())
        lines = files[src].split(b"\n")
        index = hint["trial"]-1
        if definitions != 1 or lines[index].strip() != macro+b"();":
            continue
        log = b'printk("'+literal+b'", __func__, '+str(line).encode()+b'); /* Stock log line */'
        lines[index] = lines[index].replace(macro+b"();", log)
        files[src] = b"\n".join(lines)
        edits[name] = dict(source=src, function=func.decode(), format=fmt.decode(), control=row)
    if not edits:
        raise ConfigError("no supported stock log line calls")
    return edits


def coverage(selected, units):
    owners = defaultdict(list)
    for src, unit in units.items():
        for name in unit["functions"]:
            owners[name].append(src)
    result = {}
    for name, span in sorted(selected.items()):
        sources = owners[name]
        if "reason" in span:
            status = span["reason"]
        elif len(sources) != 1:
            status = "ambiguous-source" if sources else "missing-source"
        else:
            status = units[sources[0]]["functions"][name]["status"]
        result[name] = dict(stock=span, sources=sources, status=status)
    return result


def inline_sites(remarks, rows):
    """Clang describes candidate call sites. Only the enclosing body is compared."""
    pattern = re.compile(r"^(.+?):(\d+):(\d+): remark: ([\w.]+) inlined into ([\w.]+) .*"
                         r"\[-Rpass=inline\]$", re.M)
    sites = []
    for src, text in sorted(remarks.items()):
        for path, line, column, callee, caller in pattern.findall(text):
            row = rows.get(caller, {})
            status = row["status"] if row.get("sources") == [src] else "unattributed"
            sites.append(dict(unit=src, file=path, line=int(line), column=int(column), callee=callee,
                              caller=caller, enclosing_status=status))
    return sites


def line_clusters(units):
    groups = defaultdict(list)
    for src, unit in units.items():
        for name, row in sorted(unit["functions"].items()):
            if hint := row.get("source_line_lead"):
                groups[src, hint["macro"], hint["delta"]].append(name)
    return [dict(source=src, macro=macro, delta=delta, functions=names)
            for (src, macro, delta), names in sorted(groups.items()) if len(names) > 1]


def extended_selection(data, table, patterns, ranges):
    """Collect non-prefixed neighbors without resolving duplicate global names by proximity."""
    selected = builtins.text_spans(data, patterns, table)
    if not selected or not patterns:
        raise ConfigError("no stock functions selected")
    if ranges:
        spans = builtins.text_spans(data, None, table)
        for first, last in ranges:
            begin, end = [spans.get(n, {}).get("offset") for n in (first, last)]
            if begin is None or end is None or begin >= end:
                raise ConfigError(f"invalid stock text boundaries {first} .. {last}")
            for offset, kind, name in table:
                if begin <= offset <= end and kind in "TtWw":
                    selected[name] = spans[name]
    return selected


def summarize(rows, units):
    counts = Counter(r["status"] for r in rows.values())
    tables = Counter(t["status"] for unit in units.values() for t in unit["tables"].values())
    return dict(counts=dict(counts), table_counts=dict(tables), open=len(rows)-counts["agree"],
                offset_clusters=source_port.offset_clusters(units), open_tables=sum(tables.values())-tables["agree"],
                short_agreements=[n for n, r in rows.items() if r["status"] == "agree" and r["stock"]["size"] <= 8])


def compare(dev, cfg, files, objects):
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, table = builtins.symbol_table(data)
    addresses = defaultdict(set)
    for pos, _, name in table:
        addresses[name].add(pos+origin)
    patterns = dev.raw.get("drivers", {}).get(cfg["group"], {}).get("symbols")
    selected = extended_selection(data, table, patterns, cfg.get("ranges", []))
    units = link_audit.imported_functions(data, origin, addresses, table, objects, check_bss=True)
    macros = {m for raw in files.values() for m in re.findall(
        rb"^#define\s+(\w+)\([^\n]*\b__LINE__\b", raw.replace(b"\\\n", b" "), re.M)}
    imports, defined = set(), set()
    for src, obj in objects.items():
        module = Module(obj, named_arm_calls=True)
        imports.update(module.imports)
        with obj.open("rb") as stream:
            for sym in ELFFile(stream).get_section_by_name(".symtab").iter_symbols():
                if isinstance(sym["st_shndx"], int) and sym["st_info"]["bind"] == "STB_GLOBAL":
                    defined.add(sym.name)
        for (_, name), body in module.bodies().items():
            span = selected.get(name, {})
            if "offset" in span and body:
                off = span["offset"]
                row = units[src]["functions"][name]
                original = data[off:off+span["size"]]
                line_hint(row, original, body[0], files[src], macros)
                if changes := source_port.offset_changes(row, original, *body):
                    row["offset_changes"] = changes
    registration = None
    if cfg.get("notifier"):
        registration = notifier.resolve(cfg, objects, units, selected, data, origin, table, addresses)
    state = None
    if link := cfg.get("state_link"):
        args = link, objects, units, selected, data, origin, table, addresses
        state = (state_anchor.verify(dev.out, *args) if "neighbor" in link else state_link.verify(*args))
    if spec := cfg.get("infer", {}).get("focaltech"):
        if state is None:
            raise ConfigError("chip proof requires the pinned state linker")
        state["chip"] = source_infer.verify_chip(link, spec, objects, units, data, origin, table, addresses)
        if spec.get("flash"):
            ft = adapters.load("focaltech")
            state["firmware"] = ft.verify(link, cfg["infer"], objects, units, data, origin, table, addresses)
    rows = coverage(selected, units)
    return dict(stock_sha256=build.digest(dev.stock_kernel), patterns=patterns, units=units,
                functions=rows, notifier=registration, state_link=state, imports=sorted(imports-defined),
                missing_imports=sorted(n for n in imports-defined if n in selected or len(addresses.get(n, ())) != 1),
                **summarize(rows, units))


def preserve(old, new):
    if old.get("loop_control"):
        for name in old["loop_control"]["additional"]:
            if (new.get("functions", {}).get(name, {}).get("status") != "agree"
                    and name not in new.get("loop_control", {}).get("additional", [])):
                raise ConfigError(f"refusing to lose alternate compiler agreement for {name}")
    version = old.get("inferred", {}).get("version")
    if version and new.get("inferred", {}).get("version") != version:
        raise ConfigError("refusing to lose a verified version literal")
    defaults = old.get("inferred", {}).get("defaults")
    if defaults and new.get("inferred", {}).get("defaults") != defaults:
        raise ConfigError("refusing to change verified conditional defaults")
    if prior := old.get("rodata_link"):
        current = new.get("rodata_link")
        if (not current or prior["tail"] != current["tail"] or prior["tables"] != current["tables"]
                or prior["functions"].keys() - current["functions"].keys()):
            raise ConfigError("refusing to lose cross-driver read-only evidence")
    if prior := old.get("notifier"):
        current = new.get("notifier")
        if (not current or current["stock"] != prior["stock"] or
                any(current[k] != prior[k] for k in ("api", "caller", "callback", "binding"))):
            raise ConfigError("refusing to change a verified notifier registration")
    for name, actions in (old.get("state_link") or {}).get("byte_flags", {}).items():
        current = (new.get("state_link") or {}).get("byte_flags", {}).get(name)
        if not current or any(current[k]["stock"] != v["stock"] or current[k]["function"] != v["function"]
                              for k, v in actions.items()):
            raise ConfigError(f"refusing to lose byte evidence for {name}")
    for key in ("chip", "firmware"):
        prior = (old.get("state_link") or {}).get(key)
        current = (new.get("state_link") or {}).get(key)
        if prior and not current:
            raise ConfigError(f"refusing to lose {key} link evidence")
        if prior and key == "firmware":
            if (current["address"] != prior["address"] or
                    prior["linked"]["functions"].keys() - current["linked"]["functions"].keys()):
                raise ConfigError("refusing to lose firmware pointer evidence")
        if prior and key == "chip" and prior["offsets"] != current["offsets"]:
            raise ConfigError("refusing to lose chip record evidence")
    for name, proof in (old.get("state_link") or {}).get("opaque", {}).items():
        current = (new.get("state_link") or {}).get("opaque", {}).get(name)
        if not current or any(current[key] != proof[key] for key in ("caller", "callee", "argument")):
            raise ConfigError(f"refusing to lose address evidence {name}")
    for record, proof in old.get("bindings", {}).items():
        updated = new.get("bindings", {}).get(record, {}).get("slots", {})
        for field, entry in proof["slots"].items():
            if any(updated.get(field, {}).get(k) != entry[k] for k in ("offset", "target")):
                raise ConfigError(f"refusing to lose callback assignment {record}.{field}")
    for record, proof in old.get("records", {}).items():
        updated = new.get("records", {}).get(record, {}).get("witnesses", {})
        for field, entry in proof["witnesses"].items():
            if updated.get(field, {}).get("displacement") != entry["displacement"]:
                raise ConfigError(f"refusing to lose field evidence {record}.{field}")
    if old["functions"].keys() - new["functions"].keys():
        raise ConfigError("refusing to drop stock functions from coverage")
    if old["stock_sha256"] != new["stock_sha256"] or old["patterns"] != new["patterns"]:
        raise ConfigError("use a separate source trial name for a different stock image or selection")
    for src, unit in old["units"].items():
        for kind in ("functions", "tables"):
            latest = new["units"].get(src, {}).get(kind, {})
            for name, row in unit[kind].items():
                if row["status"] == "agree" and latest.get(name, {}).get("status") != "agree":
                    raise ConfigError(f"refusing to lose {src} {name} agreement")
    for name, row in old["functions"].items():
        if row["status"] == "agree" and new["functions"].get(name, {}).get("status") != "agree":
            raise ConfigError(f"refusing to lose stock agreement for {name}")


def inventory(folder):
    return {p.relative_to(folder).as_posix(): build.digest(p) for p in folder.rglob("*") if p.is_file()}


def measure_port(dev, cfg, tc, scratch, first, report):
    """Rebuild the unmodified mixture or a separately pinned control for this selection."""
    folder = scratch/"control"
    adaptation = cfg.get("adapt")
    control = cfg
    if adaptation:
        control = dev.raw["source_trial"].get(adaptation["control"])
        if not control or control.get("adapt") or control["alternate"] != cfg["alternate"]:
            raise ConfigError("select an independent donor control with the same compiler")
        tc = toolchain(dev, control)
    files, inputs = materialize(dev, control, baseline=not adaptation)
    objects, _, _ = compile_sources(folder, files, tc)
    original = compare(dev, dict(control, state_link=None, infer={},
                                 notifier=control.get("notifier") if adaptation else None), files, objects)
    if not adaptation:
        preserve(original, report)
    gained = source_adapt.improvements(original, report)
    report["control"] = dict(artifacts=inventory(folder), counts=original["counts"], gained=gained,
                             line_clusters=line_clusters(original["units"]),
                             offset_clusters=original["offset_clusters"])
    if adaptation:
        report["control"].update(recipe=control, inputs=inputs, toolchain=tc)
    if layout := cfg.get("layout"):
        before = source_port.layouts(tc, folder, layout)
        after = source_port.layouts(tc, first, layout)
        report["layout"] = source_port.verify_layout(layout, before, after, stock.kernel_bytes(dev.stock_kernel),
                                                     report["functions"])


def partial_link(cfg, first, second, report):
    """Link every unit from both builds and audit retained functions and strong imports."""
    linker = Path(cfg["linker"])
    if not linker.is_absolute() or not linker.is_file() or build.digest(linker) != cfg["sha256"]:
        raise ConfigError("pin the partial linker and its digest")
    order = cfg["units"]
    if len(order) < 2 or len(set(order)) != len(order) or set(order) != set(first) or first.keys() != second.keys():
        raise ConfigError("partial link requires every source unit exactly once")
    with tempfile.TemporaryDirectory(dir=first[order[0]].parent) as folder:
        one, two = Path(folder)/"first.o", Path(folder)/"second.o"
        for out, units in ((one, first), (two, second)):
            subprocess.run([linker, "-r", "-o", out, *(units[s] for s in order)], check=True)
        if one.read_bytes() != two.read_bytes():
            raise ConfigError("driver partial link did not reproduce")
        linked = Module(one, named_arm_calls=True)
        if sorted(linked.imports) != report["imports"]:
            raise ConfigError("driver partial link changed strong imports")

        def functions(module):
            return Counter((key, size) for key, spans in module.functions.items() for _, size in spans)

        expected = Counter()
        for src in order:
            expected.update(functions(Module(first[src], named_arm_calls=True)))
        if not expected or functions(linked) != expected:
            raise ConfigError("driver partial link changed function inventory or sizes")
        entries = list(kernel_trial.layout(one).values())
        sizes = {}
        for record, bindings in report.get("bindings", {}).items():
            symbol = bindings["symbol"]
            size = report["records"][record]["layout"]["size"]
            if [length for label, length in entries if label == symbol] != [size]:
                raise ConfigError(f"unexpected linked size or duplicate definition for {symbol}")
            sizes[symbol] = size
        return dict(sha256=build.digest(one), functions=sum(expected.values()), tables=sizes,
                    strong_imports=sorted(linked.imports))


def verify_neighbor(dev, cfg, scratch, first, second, report):
    spec = cfg["rodata_link"]
    neighbor = dev.raw["source_trial"].get(identifier(spec["neighbor_trial"]))
    if not neighbor or neighbor.get("rodata_link"):
        raise ConfigError("expected an independent neighboring source trial")
    files, inputs = materialize(dev, neighbor)
    names = spec["units"] + spec["neighbor_units"]
    if (len(set(names)) != len(names) or len(spec["anchors"]) != 3 or not spec["neighbor_units"]
            or not set(spec["units"]) <= first.keys() or not set(spec["neighbor_units"]) <= files.keys()):
        raise ConfigError("invalid read-only link inputs")
    subset = {n: v for n, v in files.items() if not n.endswith(".c") or n in spec["neighbor_units"]}
    tc = toolchain(dev, neighbor)
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, table = builtins.symbol_table(data)
    addresses = defaultdict(set)
    for pos, _, label in table:
        addresses[label].add(origin+pos)
    name = spec["consumer"]
    selected = {name: report["functions"][name]["stock"]}
    proofs = []
    for i, local in enumerate((first, second)):
        directory = scratch/f"neighbor{i}"
        other, headers, warnings = compile_sources(directory, subset, tc)
        objects = {n: local[n] for n in spec["units"]}
        objects.update({n: other[n] for n in spec["neighbor_units"]})
        proof = rodata_link.verify(cfg["state_link"], spec, objects, scratch/f"combined{i}.o",
                                   selected, data, origin, table, addresses)
        proof.update(artifacts=inventory(directory), headers=headers, warnings=warnings)
        proofs.append(proof)
    if proofs[0] != proofs[1]:
        raise ConfigError("neighboring driver link did not reproduce")
    owner, middle = proof["owner"], spec["anchors"][1]
    if owner not in spec["units"] or report["functions"][name]["sources"] != [owner]:
        raise ConfigError("unexpected read-only consumer owner")
    unit = report["units"][owner]
    proof.update(prior_counts=report["counts"], neighbor_inputs=inputs, neighbor_toolchain=tc)
    report["rodata_link"] = proof
    for kind, label, allowed in (("tables", middle, "extent-diff"), ("functions", name, "unresolved")):
        old = unit[kind][label]
        if old["status"] not in ("agree", allowed):
            raise ConfigError(f"conflicting read-only evidence for {label}")
        unit[kind][label] = dict(proof[kind][label], original=old, linked_rodata=True)
    rows = report["functions"]
    rows[name]["status"] = "agree"
    report.update(summarize(rows, report["units"]))


def loop_control(dev, cfg, scratch, tc, files, objects, headers, report):
    """Two independent builds. Use the same standalone comparator on both sides."""
    if not cfg.get("phi_pressure") or not dev.raw["recovery"]["calibration"].get("loop_control"):
        raise ConfigError("loop control requires paired compiler calibration")
    alternate = dict(tc, flags=tc["flags"]+list(calibration.LOOP_FLAGS))
    first, second = scratch/"loop", scratch/"loop-repeat"
    trial, deps, warnings = compile_sources(first, files, alternate)
    _, again, repeated = compile_sources(second, files, alternate)
    artifacts = inventory(first)
    if deps != headers or again != headers or repeated != warnings or inventory(second) != artifacts:
        raise ConfigError("loop experiment changed dependencies or failed to reproduce")
    # No state, table-boundary or callback evidence transfers between compiler builds.
    raw = dict(cfg, notifier=None, state_link=None, infer={}, rodata_link=None)
    before, after = (compare(dev, raw, files, group) for group in (objects, trial))
    if (before["stock_sha256"] != report["stock_sha256"] or after["stock_sha256"] != report["stock_sha256"]
            or before["functions"].keys() != report["functions"].keys()
            or any(row["stock"] != after["functions"].get(n, {}).get("stock")
                   for n, row in before["functions"].items())):
        raise ConfigError("loop experiment changed stock spans")
    changes = calibration.loop_changes(before["functions"], after["functions"])
    additional = {}
    for n in changes["gained"]:
        if report["functions"][n]["status"] == "agree":
            continue
        src, = after["functions"][n]["sources"]
        if (report["functions"][n]["stock"] != after["functions"][n]["stock"]
                or report["functions"][n]["sources"] != [src]):
            raise ConfigError(f"loop experiment changed body identity for {n}")
        additional[n] = dict(source=src, comparison=after["units"][src]["functions"][n])
    return dict(**changes, additional=additional, artifacts=artifacts, toolchain=alternate, warnings=warnings,
                repeated_builds=2, before=before["functions"], after=after["functions"],
                units=after["units"], scope="standalone objects only")


def compiler_controls(dev, cfg, scratch, files, tc, headers, report):
    """Walk back one profile at a time so gains are attributable to one compiler change."""
    current, current_tc, settings = report, tc, dict(cfg)
    for option, label, _ in reversed(calibration.stages(cfg)):
        settings[option] = False
        prior_tc = toolchain(dev, settings)
        base, off = scratch/(label+"-control"), scratch/(label+"-off")
        objects, deps, _ = compile_sources(base, files, prior_tc)
        _, off_deps, _ = compile_sources(off, files, dict(current_tc, flags=prior_tc["flags"]))
        artifacts = inventory(base)
        if headers != deps or deps != off_deps or artifacts != inventory(off):
            raise ConfigError(f"{option} changed dependencies or disabled objects")
        prior = compare(dev, cfg, files, objects)
        preserve(prior, current)
        report[label+"_control"] = dict(artifacts=artifacts, counts=prior["counts"], toolchain=prior_tc,
                                        gained=source_adapt.improvements(prior, current))
        current, current_tc = prior, prior_tc


def compatibility(dev, spec, scratch, files, tc):
    """Require a reproducible API mismatch before applying a pinned backport."""
    if set(spec) != {"errors", "patch", "sha256"}:
        raise ConfigError("expected errors, patch and sha256 for backport")
    expected = spec["errors"]
    if not isinstance(expected, list) or not expected or not all(isinstance(v, str) and v for v in expected):
        raise ConfigError("expected explicit compiler errors for backport")
    try:
        compile_sources(scratch, files, tc, full_errors=True)
    except ConfigError as exc:
        diagnostics = str(exc).replace(str(scratch), ".")
        errors = re.findall(r"(?m)^.*?:\d+:\d+: error: (.+)$", diagnostics)
        if errors != expected:
            raise ConfigError(f"unrecognized backport failure: {diagnostics}") from exc
    else:
        raise ConfigError("unmodified donor compiles, use a donor control")
    source_adapt.adapt(dev, spec, files, None)
    return dict(errors=errors, patch_sha256=spec["sha256"])


def run(dev, name, check=False):
    cfg = dev.raw.get("source_trial", {}).get(identifier(name))
    if not cfg:
        raise ConfigError(f"unknown source trial {name}")
    tc = toolchain(dev, cfg)
    evidence = {}
    files, inputs = materialize(dev, cfg, evidence=evidence)
    tmp = dev.work/"tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    dest = dev.reports/"source-trials"/(name+".json")
    with tempfile.TemporaryDirectory(dir=tmp) as scratch:
        first, second = [Path(scratch)/d for d in ("first", "second")]
        if "backport" in cfg:
            if any(k in cfg for k in ("adapt", "layout", "port", "function_trials", "infer")):
                raise ConfigError("backport needs a separate trial from source transformations")
            backport = compatibility(dev, cfg["backport"], Path(scratch)/"original", files, tc)
        if cfg.get("recover_open_modes"):
            if not cfg.get("recover_log_lines"):
                raise ConfigError("recover_open_modes requires the diagnostic line control")
            base = Path(scratch)/"mode-control"
            raw, mode_headers, _ = compile_sources(base, files, tc)
            mode_control = compare(dev, cfg, files, raw)
            data = stock.kernel_bytes(dev.stock_kernel)
            modes = recover_open_modes(files, mode_control, raw, data, *builtins.symbol_table(data))
        if cfg.get("recover_log_lines"):
            folder = Path(scratch)/"log-control"
            before, log_headers, _ = compile_sources(folder, files, tc)
            control = compare(dev, cfg, files, before)
            data = stock.kernel_bytes(dev.stock_kernel)
            edits = recover_log_lines(files, control, data, *builtins.symbol_table(data))
            if cfg.get("recover_open_modes"):
                preserve(mode_control, control)
                if mode_headers != log_headers or any(
                        edits.get(n, {}).get("control", {}).get("word_offsets") != [entry["log_offset"]]
                        for n, entry in modes.items()):
                    raise ConfigError("file mode correction must leave only the verified diagnostic")
        objs, headers, warnings = compile_sources(first, files, tc)
        second_objs, repeated, diagnostics = compile_sources(second, files, tc)
        artifacts = inventory(first)
        if artifacts != inventory(second) or repeated != headers or warnings != diagnostics:
            raise ConfigError("source trial did not reproduce")
        report = compare(dev, cfg, files, objs)
        if "backport" in cfg:
            report["backport"] = backport
        if donor_control := evidence.pop("donor_inputs", None):
            from . import donor_functions
            report["function_control"] = donor_functions.screen(dev, cfg, tc, Path(scratch), donor_control, report)
        if cfg.get("recover_log_lines"):
            preserve(control, report)
            if headers != log_headers or set(edits) != set(source_adapt.improvements(control, report)):
                raise ConfigError("log changes must reproduce exactly the affected functions")
            report["log_control"] = dict(counts=control["counts"], artifacts=inventory(folder), edits=edits)
            if cfg.get("recover_open_modes"):
                report["mode_control"] = dict(counts=mode_control["counts"], artifacts=inventory(base), edits=modes)
        if guard := evidence.get("inferred", {}).get("short_read"):
            if report["functions"].get(guard["caller"], {}).get("status") != "agree":
                raise ConfigError("short read source did not reproduce the whole reader")
        compiler_controls(dev, cfg, Path(scratch), files, tc, headers, report)
        if cfg.get("infer"):
            report.update(evidence)
            prior_cfg = dict(cfg, infer={}, notifier=None if "focaltech" in cfg["infer"] else cfg.get("notifier"))
            prior_files, _ = materialize(dev, prior_cfg)
            folder = Path(scratch)/"inference-control"
            prior_objs, _, _ = compile_sources(folder, prior_files, tc)
            prior = compare(dev, prior_cfg, prior_files, prior_objs)
            preserve(prior, report)
            report["inference_control"] = dict(artifacts=inventory(folder), counts=prior["counts"],
                                                gained=source_adapt.improvements(prior, report))
            if defaults := evidence["inferred"].get("defaults"):
                if defaults["caller"] not in report["inference_control"]["gained"]:
                    raise ConfigError("conditional defaults must reproduce the complete initializer")
            if cfg.get("state_link") or cfg.get("notifier"):
                repeat = compare(dev, cfg, files, second_objs)
                if repeat["state_link"] != report["state_link"] or repeat["notifier"] != report["notifier"]:
                    raise ConfigError("inferred partial links did not reproduce")
        elif cfg.get("notifier"):
            repeat = compare(dev, cfg, files, second_objs)
            if repeat["notifier"] != report["notifier"] or repeat["state_link"] != report["state_link"]:
                raise ConfigError("notifier or state evidence did not reproduce")
        if cfg.get("adapt"):
            report.update(evidence)
            data = stock.kernel_bytes(dev.stock_kernel)
            report["records"] = source_adapt.records(tc, first, cfg["adapt"], report["functions"], data)
            if bindings := cfg["adapt"].get("bindings"):
                origin, table = builtins.symbol_table(data)
                report["bindings"] = {}
                for record, spec in bindings.items():
                    row = report["functions"].get(spec["caller"], {})
                    if record not in report["records"] or len(row.get("sources", [])) != 1:
                        raise ConfigError(f"unknown layout or ambiguous initializer for {record}")
                    obj = objs[row["sources"][0]]
                    report["bindings"][record] = callback_stores.verify(
                        spec, obj, report["functions"], data, origin, table, report["records"][record]["layout"])
        if cfg.get("kernel_c_semantics"):
            # Hold the final source and link inputs fixed. Only the C semantics change.
            fallback = dict(tc, flags=[f for f in tc["flags"] if f not in calibration.KERNEL_C_FLAGS])
            control = Path(scratch)/"compiler-control"
            unflagged, deps, _ = compile_sources(control, files, fallback)
            if deps != headers:
                raise ConfigError("kernel C flags changed the header set")
            prior = compare(dev, cfg, files, unflagged)
            preserve(prior, report)
            report["semantics_control"] = dict(
                artifacts=inventory(control), counts=prior["counts"], toolchain=fallback,
                gained=source_adapt.improvements(prior, report))
        if cfg.get("partial_link"):
            report["partial_link"] = partial_link(cfg["partial_link"], objs, second_objs, report)
        if cfg.get("port") or cfg.get("layout") or cfg.get("adapt"):
            measure_port(dev, cfg, tc, Path(scratch), first, report)
        if cfg.get("rodata_link"):
            verify_neighbor(dev, cfg, Path(scratch), objs, second_objs, report)
        if cfg.get("loop_control"):
            report["loop_control"] = loop_control(dev, cfg, Path(scratch), tc, files, objs, headers, report)
        # Never infer stock inline boundaries or credit a separate function from a remark.
        traced = Path(scratch)/"inline"
        if cfg.get("trace_inline"):
            _, deps, logs = compile_sources(traced, files, dict(tc, flags=tc["flags"]+["-Rpass=inline"]))
            if inventory(traced) != artifacts or deps != headers:
                raise ConfigError("inline diagnostics changed the build")
            sites = inline_sites(logs, report["functions"])
            report.update(inline_sites=sites, inline_flag="-Rpass=inline",
                          inline_counts=dict(Counter(s["enclosing_status"] for s in sites)))
        report["line_clusters"] = line_clusters(report["units"])
        report.update(recipe=cfg, inputs=inputs, toolchain=tc, repeated_builds=2, artifacts=artifacts,
                      headers=headers, warnings=warnings, scope="relocatable object comparisons only",
                      implementation_sha256={p: build.digest(Path(__file__).with_name(p)) for p in
                                             ("source_trial.py", "source_port.py", "source_adapt.py", "callback_stores.py",
                                              "source_infer.py", "focaltech.py", "state_link.py", "state_anchor.py",
                                              "calibration.py", "notifier.py", "byte_state.py", "rodata_link.py",
                                              "kernel_trial.py", "driver.py", "elfmod.py",
                                              "builtins.py", "link_audit.py", "stock.py")})
        if "function_control" in report:
            report["implementation_sha256"]["donor_functions.py"] = build.digest(Path(__file__).with_name("donor_functions.py"))
        folder = dev.work/"source-trials"/name/sha256(json.dumps(report, sort_keys=True).encode()).hexdigest()
        report["archive"] = str(folder)
        if experiment := report.get("loop_control"):
            extra = dev.work/"loop-controls"/name/folder.name
            experiment["archive"] = str(extra)
        lines = ["symbol\tstock_bytes\tstatus\tsources"]
        for symbol, r in report["functions"].items():
            lines.append(f"{symbol}\t{r['stock'].get('size', '')}\t{r['status']}\t{','.join(r['sources'])}")
        outputs = {dest: json.dumps(report, sort_keys=True, indent=2)+"\n", dest.with_suffix(".tsv"): "\n".join(lines)+"\n"}
        if check:
            for path, content in outputs.items():
                if not path.is_file() or path.read_text() != content:
                    raise ConfigError(f"source replay differs from {path}")
        elif dest.exists():
            preserve(json.loads(dest.read_text()), report)
        if not check and not folder.exists():
            folder.parent.mkdir(parents=True, exist_ok=True)
            first.rename(folder)
        if inventory(folder) != artifacts:
            raise ConfigError(f"missing or changed trial archive {folder}")
        if experiment:
            if not check and not extra.exists():
                extra.parent.mkdir(parents=True, exist_ok=True)
                (Path(scratch)/"loop").rename(extra)
            if inventory(extra) != experiment["artifacts"]:
                raise ConfigError(f"missing or changed loop archive {extra}")
        if not check:
            for path, content in outputs.items():
                build.put(path, content)
    print(dest, report["counts"], "open tables", report["open_tables"], "unresolved imports", len(report["missing_imports"]))
    if experiment:
        print("loop control gained", len(experiment["gained"]), "lost", len(experiment["lost"]),
              "additional standalone agreements", len(experiment["additional"]))
    return report

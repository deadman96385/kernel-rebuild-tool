"""Bounded source inference and independent checks for ARM built-in callbacks."""
from collections import Counter, defaultdict
from fnmatch import fnmatchcase
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

from . import arm_callbacks, arm_power, arm_supply, build, builtins, driver, kernel_trial, stock, store_replay
from . import arm_i2c, arm_proc, arm_supply_driver
from .config import ConfigError
from .elfmod import Module
from .workspace import identifier


def attributes(data, origin, table):
    """Find classic ARM device_attribute records via data, names, modes and text pointers."""
    text = defaultdict(list)
    for off, kind, name in table:
        if kind in "Tt":
            text[origin+off].append(name)
    result = defaultdict(list)
    named = {off: name[9:] for off, kind, name in table if kind in "RrDd" and name.startswith("dev_attr_")
             and 0 <= off <= len(data)-16}
    if named:
        records = named.keys()
    else:
        # CONFIG_KALLSYMS_ALL=n. Require known text pointers, coherent modes,
        # an in-image attribute string and at least one readable callback.
        records = (i*4-4 for i, (mode,) in enumerate(struct.iter_unpack("<I", memoryview(data)[:len(data)//4*4]))
                   if 0 < i and i*4+12 <= len(data) and 0 < mode <= 0o777 and mode & 0o444)
    for off in records:
        ptr, mode, show, store = struct.unpack_from("<4I", data, off)
        if not named and (show not in text or (store and store not in text) or bool(mode & 0o222) != bool(store)):
            continue
        attr = driver.literal(data, ptr-origin)
        if not attr or not re.fullmatch(r"[\w.-]+", attr) or named.get(off, attr) != attr or not 0 < mode <= 0o777:
            continue
        for role, addr, mask in (("show", show, 0o444), ("store", store, 0o222)):
            if mode & mask and len(text.get(addr, ())) == 1:
                result[text[addr][0]].append(dict(attribute=attr, mode=oct(mode), role=role,
                                                 evidence="data-symbol" if named else "record-layout"))
    return result


def c_string(text):
    # Octal escapes cannot consume the next hex digit. No input becomes C syntax.
    escapes = {"\n": r"\n", "\t": r"\t", "\r": r"\r", '"': r'\"', "\\": r"\\"}
    return '"'+''.join(ch if ' ' <= ch <= '~' and ch not in '"\\?' else escapes.get(ch, f"\\{ord(ch):03o}")
                       for ch in text)+'"'


def cname(value):
    return bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value))


LOADS = {"ldr": ("unsigned int", 4), "ldrh": ("unsigned short", 2), "ldrb": ("unsigned char", 1),
         "ldrsh": ("short", 2), "ldrsb": ("signed char", 1)}


def reader(name, target, data, origin, regs):
    from capstone import arm
    bounded = target in ("snprintf", "scnprintf")
    fmt_ptr = regs.get(arm.ARM_REG_R2 if bounded else arm.ARM_REG_R1)
    value = regs.get(arm.ARM_REG_R3 if bounded else arm.ARM_REG_R2)
    if not fmt_ptr or fmt_ptr[0] != "imm" or not value:
        return None
    if value[0] == "global":
        value = ("field", ("symbol", value[1]), 0, "ldr", None)
    if value[0] != "field":
        return None
    fmt = driver.literal(data, fmt_ptr[1]-origin)
    conversion = re.fullmatch(r"[^%]*%[# +0-]*[0-9]{0,3}(l?)([duixXs])[^%]*", fmt or "")
    if not conversion:
        return None
    limit = ""
    if bounded:
        count = regs.get(arm.ARM_REG_R1)
        if not count or count[0] != "imm" or not 0 < count[1] <= 65536:
            return None
        limit = f"{count[1]}, "
    _, base, offset, load, bits = value
    decl, body = "", ""
    root = base
    chain = []
    while root[0] == "field" and root[3:] == ("ldr", None):
        chain.append(root[2])
        root = root[1]
    if root[0] == "global":
        decl = f"extern unsigned char *{root[1]};\n"
        address = root[1]
    elif root[0] == "symbol":
        decl = f"extern unsigned char {root[1]}[];\n"
        address = root[1]
    elif root == ("arg", 0):
        address = "(const unsigned char *)dev"
    else:
        return None
    for i, displacement in enumerate(reversed(chain)):
        body += (f"    const unsigned char *object{i} = *(const unsigned char * const *)"
                 f"({address} + ({displacement:#x}));\n")
        address = f"object{i}"
    argtype = ("" if conversion[2] in "di" else "unsigned ")+("long" if conversion[1] else "int")
    ctype = LOADS[load][0]
    if load == "ldr" and not bits:
        ctype = argtype
    sign = "+" if offset >= 0 else "-"
    string = conversion[2] == "s"
    if string:
        if load != "ldr" or bits or conversion[1]:
            return None
        body += f"    const char *value = *(const char * const *)({address} {sign} {abs(offset):#x});\n"
    else:
        body += f"    {ctype} value = *(const {ctype} *)({address} {sign} {abs(offset):#x});\n"
    if bits:
        body += f"    value = (value >> {bits[0]}) & {(1 << bits[1])-1:#x}u;\n"
    cast = "" if string or argtype == ctype else f"({argtype})"
    code = (decl+f"long {name}(struct device *dev, struct device_attribute *attr, char *buf)\n"
            f"{{\n{body}    return {target}(buf, {limit}{c_string(fmt)}, {cast}value);\n}}\n")
    return dict(rule="sysfs-string-read" if string else "sysfs-integer-read",
                base=base, field_offset=offset, load=load, bits=bits,
                format=fmt, target=target, source=code)


def infer(cs, data, origin, labels, name, span, attrs):
    """Track a small straight-line A32 subset. Reject uncertain control or data flow."""
    from capstone import arm
    if not cname(name) or "reason" in span:
        return None
    if attrs and span["size"] in (64, 76):
        switch = arm_callbacks.switch_callback(cs, data, origin, labels, name, span, {a["role"] for a in attrs}, c_string)
        if switch:
            return switch
    if 128 < span["size"] <= 256 and any(a["role"] == "store" for a in attrs):
        return arm_callbacks.infer(cs, data, origin, labels, name, span, c_string)
    if span["size"] > 128:
        return None
    pos, size = span["offset"], span["size"]
    regs = {arm.ARM_REG_R0+i: ("arg", i) for i in range(4)}
    log = None
    traced = False
    for ins in cs.disasm(data[pos:pos+size], origin+pos):
        ops = ins.operands
        if ins.cc != arm.ARM_CC_AL or ins.update_flags:
            return None
        if ins.mnemonic in ("push", "pop") and ins.op_str in ("{r7, lr}", "{r11, lr}", "{fp, lr}"):
            continue
        if (ins.mnemonic, ins.op_str) in (("push", "{r4, r5, fp, lr}"), ("add", "fp, sp, #8"),
                                         ("stmdb", "sp!, {lr}")):
            continue
        if ins.mnemonic in ("mov", "movw", "movt") and len(ops) == 2:
            dest, src = ops
            if src.type == arm.ARM_OP_REG and not src.shift.type:
                regs[dest.reg] = regs.get(src.reg)
            elif src.type == arm.ARM_OP_IMM:
                value = src.imm & 0xffffffff
                if ins.mnemonic == "movt":
                    prev = regs.get(dest.reg)
                    if not prev or prev[0] != "imm":
                        return None
                    value = (value << 16) | (prev[1] & 0xffff)
                regs[dest.reg] = ("imm", value)
            else:
                return None
        elif ins.mnemonic in LOADS and len(ops) == 2 and ops[1].type == arm.ARM_OP_MEM and not ins.writeback:
            mem = ops[1].mem
            base = regs.get(mem.base)
            disp = mem.disp
            if mem.index:
                index = regs.get(mem.index)
                if not index or index[0] != "imm" or ops[1].shift.type or ops[1].subtracted:
                    return None
                disp += (index[1] ^ 0x80000000)-0x80000000
            if not base or disp % LOADS[ins.mnemonic][1] or abs(disp) >= 65536:
                return None
            if base[0] == "imm":
                symbol = labels.get(base[1])
                if not symbol or not cname(symbol):
                    return None
                if disp == 0 and ins.mnemonic == "ldr":
                    regs[ops[0].reg] = ("global", symbol)
                    continue
                base = ("symbol", symbol)
            if base[0] in ("global", "arg", "field", "symbol"):
                regs[ops[0].reg] = ("field", base, disp, ins.mnemonic, None)
            else:
                return None
        elif ins.mnemonic == "ubfx":
            base = regs.get(ops[1].reg)
            if (not base or base[0] != "field" or base[3] not in ("ldr", "ldrh", "ldrb")
                    or base[4] or ops[2].imm+ops[3].imm > LOADS[base[3]][1]*8):
                return None
            regs[ops[0].reg] = (*base[:4], (ops[2].imm, ops[3].imm))
        elif ins.mnemonic in ("bl", "b") and ops[0].type == arm.ARM_OP_IMM:
            target = labels.get(ops[0].imm & 0xffffffff)
            if ins.mnemonic == "bl" and target == "__gnu_mcount_nc":
                traced = True
                continue
            r0, r1 = regs.get(arm.ARM_REG_R0), regs.get(arm.ARM_REG_R1)
            if not r0:
                return None
            if ins.mnemonic == "bl" and target == "printk" and r0[0] == "imm" and log is None:
                log = driver.literal(data, r0[1]-origin)
                if not log or "%" in log:
                    return None
                regs.clear()
                continue
            tail = ins.mnemonic == "b" and ins.address+4 == origin+pos+size
            if not tail and not (traced and ins.mnemonic == "bl" and ins.address+8 == origin+pos+size):
                return None
            if target in ("__platform_driver_register", "platform_driver_unregister") and r0[0] == "imm":
                variable = labels.get(r0[1])
                init = target == "__platform_driver_register"
                if not variable or not cname(variable) or (init and r1 != ("imm", 0)):
                    return None
                call = f"return {target}(&{variable}, 0);" if init else f"{target}(&{variable});"
                prefix = f"    printk({c_string(log)});\n" if log else ""
                code = (f"extern struct platform_driver {variable};\n"
                        f"{'int' if init else 'void'} {name}(void)\n{{\n{prefix}    {call}\n}}\n")
                return dict(rule="platform-registration", global_name=variable, target=target, log=log, source=code)
            if (target in ("sprintf", "sysfs_emit", "snprintf", "scnprintf") and not log and r0 == ("arg", 2)
                    and any(a["role"] == "show" for a in attrs)):
                result = reader(name, target, data, origin, regs)
                if result:
                    result["traced"] = traced
                return result
            return None
        else:
            return None


HEADER = """/* Generated source trials. Validate field types and ownership before integration. */
struct device;
struct device_attribute;
struct platform_driver;
struct platform_device;
struct timespec64 { long long tv_sec; long tv_nsec; };
typedef struct { int event; } pm_message_t;
extern struct timespec64 current_kernel_time64(void);
extern void device_remove_file(struct device *, const struct device_attribute *);
struct module;
struct gpio_desc;
extern int gpiod_get_value(const struct gpio_desc *);
extern int sprintf(char *, const char *, ...);
extern int snprintf(char *, unsigned int, const char *, ...);
extern int scnprintf(char *, unsigned int, const char *, ...);
extern int sysfs_emit(char *, const char *, ...);
extern int printk(const char *, ...);
extern int kstrtoint(const char *, unsigned int, int *);
extern int __platform_driver_register(struct platform_driver *, struct module *);
extern void platform_driver_unregister(struct platform_driver *);
"""

FLAGS = ["--target=armv7a-linux-gnueabi", "-marm", "-O2", "-ffreestanding", "-fno-pic", "-Werror"]


def compile_twice(root, compiler, source, flags, *, original=None):
    """Fresh output and scratch directories, fixed filenames, no shared build cache."""
    objects = []
    for run in ("first", "second"):
        work = root/run
        work.mkdir()
        if original is None:
            (work/"candidate.c").write_text(source)
        env = dict(PATH=os.defpath, LC_ALL="C", TZ="UTC", SOURCE_DATE_EPOCH="0", TMPDIR=str(work))
        p = subprocess.run([str(compiler), *flags, "-c", original or "candidate.c", "-o", "candidate.o"],
                           cwd=work, env=env, capture_output=True, text=True)
        if p.returncode:
            raise ConfigError("candidate compilation failed: "+p.stderr[:800])
        objects.append(work/"candidate.o")
    if objects[0].read_bytes() != objects[1].read_bytes():
        raise ConfigError("independent object builds differ")
    return objects[0]


def prevent_regression(dest, report):
    """Keep the last reviewed source and report intact if an agreement disappears."""
    if not dest.exists():
        return
    previous = json.loads(dest.read_text())
    if any(previous[k] != report[k] for k in ("stock_sha256", "selection", "comparison")):
        return
    lost = [name for name, row in previous["functions"].items()
            if row["status"] == "agree" and report["functions"].get(name, {}).get("status") != "agree"]
    if lost:
        raise ConfigError(f"refusing to lose {len(lost)} prior agreements in {dest}: "+", ".join(lost[:10]))
    for category in ("functions", "tables"):
        original = previous.get("kernel_trial", {}).get(category, {})
        current = report.get("kernel_trial", {}).get(category, {})
        for name, row in original.items():
            if row["status"] == "agree" and current.get(name, {}).get("status") != "agree":
                raise ConfigError(f"refusing to lose prior kernel trial agreement for {name}")
    old_samples = previous.get("kernel_trial", {}).get("replay", {}).get("functions", {})
    new_samples = report.get("kernel_trial", {}).get("replay", {}).get("functions", {})
    for name, before in old_samples.items():
        after = new_samples.get(name, {})
        if before["status"] == "sampled-equal" and (
                after.get("status") != "sampled-equal" or after["passed"] < before["passed"]):
            raise ConfigError(f"refusing to lose prior kernel replay coverage for {name}")


def archive(folder, source, obj, check):
    hashes = dict(source_sha256=sha256(source.encode()).hexdigest(), object_sha256=build.digest(obj))
    target = folder/sha256((hashes["source_sha256"]+hashes["object_sha256"]).encode()).hexdigest()
    for filename, content in (("candidate.o", obj.read_bytes()), ("candidate.c", source.encode())):
        path = target/filename
        if path.exists() or check:
            if not path.is_file() or path.read_bytes() != content:
                raise ConfigError(f"missing or changed recovery artifact {path}")
        else:
            build.put(path, content)
    return dict(**hashes, repeated_builds=2, directory=str(target))


def recover(dev, group, discover=False, missing_from=None, check=False):
    try:
        import capstone
    except ImportError:
        raise ConfigError("recover requires the capstone Python package")
    if not dev.stock_kernel or dev.arch != "arm":
        raise ConfigError("recover requires stock.kernel and base.arch = arm")
    config = stock.config_bytes(dev)
    if b"CONFIG_ARM=y" not in config.splitlines() or b"CONFIG_THUMB2_KERNEL=y" in config.splitlines():
        raise ConfigError("recover supports ARM-state 32-bit kernels")
    cfg = dev.raw.get("recovery", {})
    path = shutil.which(cfg.get("compiler", "clang"), path=dev.environment()["PATH"])
    if not path:
        raise ConfigError("missing recovery compiler")
    compiler = Path(path).resolve()
    digest = build.digest(compiler)
    if cfg.get("sha256", digest) != digest:
        raise ConfigError("recovery compiler digest differs from recovery.sha256")
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, table = builtins.symbol_table(data)
    attrs = attributes(data, origin, table)
    comparison = {}
    if missing_from:
        group = "missing-builtins"
        donor = builtins.spans(missing_from, None)
        if not donor:
            raise ConfigError("no donor text symbols")
        selected = {k: v for k, v in builtins.text_spans(data, None, table).items() if k not in donor}
        comparison = dict(donor_kernel_sha256=build.digest(missing_from), donor_text_names=len(donor))
    elif discover:
        group = "sysfs-discovery"
        selected = {k: v for k, v in builtins.text_spans(data, None, table).items() if k in attrs}
    else:
        patterns = dev.raw.get("drivers", {}).get(identifier(group), {}).get("symbols")
        if not patterns:
            raise ConfigError(f"set drivers.{group}.symbols first")
        selected = builtins.text_spans(data, patterns, table)
    if not selected and not missing_from:
        raise ConfigError("no selected stock functions")
    addresses, names = defaultdict(set), defaultdict(set)
    for pos, _, name in table:
        addresses[name].add(origin+pos)
        names[origin+pos].add(name)
    labels = {addr: next(iter(items)) for addr, items in names.items() if len(items) == 1}
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    cs.detail = True
    hints = driver.callbacks(data, origin, table, selected) if not discover else {}
    rows, sources = {}, {}
    for name, span in sorted(selected.items()):
        row = rows[name] = dict(status=span.get("reason", "unsupported"), stock=span, attributes=attrs.get(name, []))
        result = infer(cs, data, origin, labels, name, span, row["attributes"])
        if not result and span.get("size") in (44, 84) and cname(name) and name in hints:
            owners = [h for h in hints[name] if h["symbol"].endswith("_driver")]
            if len(owners) == 1 and len(addresses[owners[0]["symbol"]]) == 1:
                result = arm_callbacks.platform_callback(cs, data, origin, labels, name, span,
                                                     {owners[0]["offset"]}, c_string)
                if result:
                    row["owner"] = owners[0]
        if result:
            sources[name] = result.pop("source")
            row.update(result)
    structures = arm_power.expand(cs, data, origin, labels, config, rows, hints, sources, c_string)
    supply_meta, proc_meta = None, None
    image = arm_supply.Image(data, origin, table) if hints else None
    proc = arm_proc.candidates(cs, image, rows) if image and "proc_create_data" in addresses else []
    i2c = arm_i2c.candidates(cs, image, rows, config) if image and "i2c_register_driver" in addresses else []
    i2c_meta = i2c[0] if len(i2c) == 1 and set(i2c[0]["functions"].values()) == rows.keys() else None
    if len(proc) == 1 and set(proc[0]["functions"].values()) == rows.keys():
        proc_meta = proc[0]
    if image and "power_supply_get_drvdata" in addresses:
        supply_header = arm_supply.getters(cs, image, rows, hints, sources)
        if supply_header:
            work_header, probes = arm_supply.workers(cs, image, rows, hints, sources, c_string)
            structures += supply_header+work_header
            supply_meta = arm_supply_driver.bindings(cs, image, rows, hints, probes)
    flags = list(FLAGS)
    if any(r.get("rule") in ("sysfs-integer-write", "platform-pm-time") for r in rows.values()):
        flags.extend(["-fstack-protector-strong", "-fno-strict-aliasing"])
    if any(row.get("traced") for row in rows.values()):
        flags.extend(["-pg", "-meabi", "gnu", "-fno-omit-frame-pointer", "-fno-optimize-sibling-calls"])
    implementation = {p: build.digest(Path(__file__).with_name(p)) for p in
                      ("recover.py", "arm_callbacks.py", "arm_power.py", "store_replay.py", "driver.py", "builtins.py",
                       "elfmod.py", "kernel_trial.py", "stock.py", "image.py", "arm_supply.py",
                       "arm_supply_driver.py", "supply_replay.py", "arm_proc.py", "arm_i2c.py", "i2c_replay.py")}
    report = dict(stock_sha256=build.digest(dev.stock_kernel), config_sha256=sha256(config).hexdigest(),
                  selection=group, comparison=comparison, implementation_sha256=implementation,
                  compiler_sha256=digest, compiler=str(compiler), flags=flags, capstone=capstone.__version__,
                  functions=rows, hardware=dev.raw.get("boot_test", {}).get("result", "never booted"))
    if proc:
        report["proc_candidates"] = proc
    if i2c:
        report["i2c_candidates"] = i2c
    if i2c_meta and cfg.get("inspect_i2c_trees"):
        from . import board
        implementation["board.py"] = build.digest(Path(__file__).with_name("board.py"))
        report["device_tree"] = board.i2c(dev, i2c_meta)
    folder = dev.work/"recovery"/group
    folder.mkdir(parents=True, exist_ok=True)
    dest = dev.reports/"recovery"/(group+".json")
    if dev.raw.get("drivers", {}).get(group, {}).get("kernel_trial"):
        meta = i2c_meta or proc_meta or supply_meta or arm_power.bindings(data, origin, table, rows)
        if not meta:
            raise ConfigError("cannot establish complete driver bindings for kernel trial")
        renderer = arm_i2c if i2c_meta else arm_proc if proc_meta else arm_supply_driver if supply_meta else arm_power
        kernel_source = renderer.kernel_source(meta, rows, c_string)
        kernel_compiler = compiler
        profile = {}
        index = dev.raw["drivers"][group].get("kernel_alternate")
        if index is not None:
            if not isinstance(index, int) or not 0 <= index < len(cfg.get("alternates", [])):
                raise ConfigError("invalid kernel_alternate index")
            profile = cfg["alternates"][index]
            kernel_compiler = Path(profile["compiler"]).resolve()
            if not kernel_compiler.is_file() or build.digest(kernel_compiler) != profile.get("sha256"):
                raise ConfigError("kernel trial compiler digest mismatch")
        replay = (supply_meta and cfg.get("replay_stores")) or (i2c_meta and cfg.get("replay_i2c"))
        report["kernel_trial"] = dict(bindings=meta, **kernel_trial.run(
            dev, kernel_compiler, kernel_source, folder, check, meta, data, origin, addresses, selected,
            compile_twice, archive, rows if replay else None, profile))
        typed = {n: "supply-initialization" for n in supply_meta["initializers"]} if supply_meta else {}
        if proc_meta:
            typed.update({n: "proc-single-"+k for k, n in proc_meta["functions"].items()})
        if i2c_meta:
            typed.update({n: "i2c-gpio-"+k for k, n in i2c_meta["functions"].items()})
        for name, rule in typed.items():
            verdict = report["kernel_trial"]["functions"][name]
            rows[name].update(rule=rule, status=verdict["status"], kernel_source_line=verdict["source_line"],
                              comparison=verdict)
        kernel_view = dest.with_suffix(".kernel.c")
        if check and (not kernel_view.is_file() or kernel_view.read_bytes() != kernel_source.encode()):
            raise ConfigError(f"replay source differs from {kernel_view}")
    if sources:
        declarations = {s.splitlines()[0] for s in sources.values() if s.startswith("extern ")}
        for row in rows.values():
            if row.get("rule") == "sysfs-binary-command":
                declarations.update(f"extern void {row[k]}(void *);" for k in ("low", "high"))
            if row.get("rule") == "platform-shutdown":
                declarations.add(f"extern void {row['release']}(void *);")
        source = HEADER+structures+"\n".join(sorted(declarations))+"\n\n"
        for symbol, snippet in sources.items():
            rows[symbol]["source_line"] = source.count("\n")+1
            if snippet.startswith("extern "):
                snippet = snippet.partition("\n")[2]
            source += snippet+"\n"
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            obj = compile_twice(Path(tmp), compiler, source, flags)
            module = Module(obj, named_arm_calls=True)
            bodies = module.bodies()
            for name in sources:
                body = bodies.get((".text", name))
                comparison = (driver.compare_body(data, origin, selected[name], body, addresses)
                              if body else dict(status="unresolved"))
                rows[name].update(status=comparison["status"], comparison=comparison)
            if cfg.get("replay_stores") and any(r.get("rule") in ("sysfs-integer-write", "power-supply-switch")
                                                for r in rows.values()):
                report["store_replay"] = store_replay.replay(data, origin, addresses, rows, obj, module.imports)
            report.update(archive(folder, source, obj, check))
        for alt in cfg.get("alternates", []):
            pending = [name for name in sources if rows[name]["status"] != "agree"]
            if not pending:
                break
            tool = Path(alt.get("compiler", "")).resolve()
            cpu = alt.get("cpu", "generic")
            if not tool.is_file() or build.digest(tool) != alt.get("sha256") or not re.fullmatch("[a-z0-9-]+", cpu):
                raise ConfigError("invalid alternate recovery compiler, digest or cpu")
            options = [*flags, *kernel_trial.register_flags(alt)]
            if alt.get("soft_float"):
                options.append("-msoft-float")
            if cpu != "generic":
                options.append("-mcpu="+cpu)
            if "-fno-omit-frame-pointer" not in flags:
                options.append("-fomit-frame-pointer")
            with tempfile.TemporaryDirectory(dir=folder) as tmp:
                other = compile_twice(Path(tmp), tool, source, options)
                attempt = dict(compiler=str(tool), compiler_sha256=alt["sha256"], flags=options,
                               **archive(folder, source, other, check))
                bodies = Module(other, named_arm_calls=True).bodies()
                report.setdefault("alternates", []).append(attempt)
                for name in pending:
                    body = bodies.get((".text", name))
                    verdict = (driver.compare_body(data, origin, selected[name], body, addresses)
                               if body else dict(status="unresolved"))
                    rows[name].setdefault("alternate_comparisons", []).append(verdict)
                    if verdict["status"] == "agree":
                        rows[name].update(status="agree", matched_alternate=len(report["alternates"])-1)
        if not check:
            prevent_regression(dest, report)
            if "kernel_trial" in report:
                build.put(kernel_view, kernel_source)
        view = dest.with_suffix(".c")
        if check:
            if not view.is_file() or view.read_bytes() != source.encode():
                raise ConfigError(f"replay source differs from {view}")
        else:
            build.put(view, source)
        print(view)
    elif not check:
        prevent_regression(dest, report)
        if "kernel_trial" in report:
            build.put(kernel_view, kernel_source)
            print(kernel_view)
        dest.with_suffix(".c").unlink(missing_ok=True)
    report["counts"] = Counter(r["status"] for r in rows.values())
    report["open"] = len(rows)-report["counts"]["agree"]
    trial = report.get("kernel_trial", {})
    samples = trial.get("replay", {}).get("functions", {})
    report["replay_open"] = sum(r["status"] != "sampled-equal" for r in samples.values())
    report["replay_open"] += sum("replay" in r and r["replay"]["status"] != "sampled-equal" for r in rows.values())
    if "kernel_trial" in report:
        trial["open"] = sum(r["status"] != "agree" for k in ("functions", "tables") for r in trial[k].values())
        print("kernel trial", trial["open"], "open function or table comparisons")
        if samples:
            print("kernel replay", dict(Counter(r["status"] for r in samples.values())),
                  sum(r.get("passed", 0) for r in samples.values()), "passed cases")
    serialized = json.dumps(report, sort_keys=True, indent=2)+"\n"
    if check:
        if not dest.is_file() or dest.read_text() != serialized:
            raise ConfigError(f"replay differs from {dest}, saved results unchanged")
    else:
        build.put(dest, serialized)
        summary = [dict(symbol=symbol, status=row["status"], rule=row.get("rule", ""),
                        line=row.get("source_line", ""), stock_size=row["stock"].get("size", ""),
                        attributes=" ".join(sorted({a["attribute"] for a in row["attributes"]})),
                        replay=row.get("replay", {}).get("status", ""),
                        kernel_status=trial.get("functions", {}).get(symbol, {}).get("status", ""),
                        kernel_line=trial.get("functions", {}).get(symbol, {}).get("source_line", ""),
                        kernel_replay=samples.get(symbol, {}).get("status", ""),
                        kernel_cases=samples.get(symbol, {}).get("passed", ""))
                   for symbol, row in rows.items()]
        stock.write(dest.with_suffix(".tsv"), summary,
                    "symbol status rule line stock_size attributes replay kernel_status kernel_line kernel_replay kernel_cases".split())
    print(dest, dict(report["counts"]))
    return report

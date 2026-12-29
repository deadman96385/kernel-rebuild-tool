"""Recover a shared boolean from its exported reader and paired device callbacks."""
from collections import defaultdict
import json
from pathlib import Path
import re
import struct
import tempfile

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from . import arm_callbacks, arm_supply, build, builtins, kernel_trial, recover, stock
from .corpus_profile import checked_file, require, save
from .workspace import identifier


def bindings(image, decoded):
    # The exact A32 data flow is required before interpreting either format.
    shapes = {
        "get": ["movw r0", "movt r0", "ldrb r0, [r0]", "bx lr"],
        "show": ["movw r1", "mov r0, r2", "movt r1", "movw r2", "ldrb r3, [r1]",
                 "movt r2", "mov r1, #0x1000", "b snprintf"],
        "store": ["push {r4, r5, r6, lr}", "movw r5", "mov r0, r2", "movt r5", "mov r4, r3",
                  "mov r1, r5", "bl kstrtobool", "ldrb r2, [r5]", "movw r1", "mov r6, r0",
                  "movw r0", "movt r0", "movt r1", "bl printk", "cmp r6, #0", "moveq r6, r4",
                  "mov r0, r6", "pop {r4, r5, r6, pc}"]}
    roles = {role: n for role, shape in shapes.items() for n, (seq, _) in decoded.items() if seq == shape}
    require(len(decoded) == len(roles) == 3 and all(arm_supply.identifier(n) and image.addr(n) is not None
                                                  for n in decoded), "unsupported boolean callback group")
    get, show, store = (roles[k] for k in ("get", "show", "store"))
    g, r, w = (decoded[n][1] for n in (get, show, store))
    require(set(g) == {4} and set(r) == {8, 20} and set(w) == {12, 44, 48} and g[4] == r[8] == w[12],
            "expected three accesses to the same byte")
    state = image.symbol(g[4])
    require(state and image.symbols[state][2] == "B" and image.symbols[state][1] > image.symbols[state][0],
            "expected unique global BSS storage")
    fmt, log = image.string(r[20]), image.string(w[44])
    require(fmt in ("%d\n", "%u\n") and image.string(w[48]) == store and log and
            re.fullmatch(r"\x013%s[^%\n]*%d\n", log), "unsupported boolean format")
    records = []
    for symbol in image.symbols:
        if not symbol.startswith("dev_attr_") or image.addr(symbol) is None:
            continue
        blob = image.blob(symbol)
        if len(blob) != 16:
            continue
        ptr, mode, read, write = struct.unpack("<4I", blob)
        if read == image.addr(show) and write == image.addr(store):
            attr = image.string(ptr)
            require(arm_supply.identifier(attr) and symbol == "dev_attr_"+attr and mode == 0o644,
                    "unsupported attribute binding")
            records.append(attr)
    require(len(records) == 1, "expected unique device attribute")
    export, string = "__ksymtab_"+get, "__kstrtab_"+get
    # Linker boundaries naturally alias the first entry of the next range.
    # Require unique boundary names and a unique, aligned interior record.
    bounds = [image.symbols.get(n) for n in ("__start___ksymtab", "__stop___ksymtab")]
    require(all(v and v[2] == "R" for v in bounds), "missing export boundaries")
    first, end = (v[0]+image.origin for v in bounds)
    at = image.addr(export)
    require(at is not None and first <= at <= end-8 and (at-first) % 8 == (end-first) % 8 == 0 and
            image.addr(string) is not None and image.string(image.addr(string)) == get and
            image.blob(export) == struct.pack("<II", image.addr(get), image.addr(string)),
            "unverified getter export")
    return dict(family="sysfs-boolean", roles=roles, attribute=records[0], state=state, format=fmt,
                log=log[2:], tables={"dev_attr_"+records[0]: 16, export: 8})


def export_name(obj, image, name):
    """The normal module reader skips the export string section. Verify it in full here."""
    label = "__kstrtab_"+name
    raw = name.encode("ascii")+b"\0"
    require(image.blob(label) == raw, "unexpected stock export string extent")
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        sections = list(elf.iter_sections())
        indices = [i for i, sec in enumerate(sections) if sec.name == "__ksymtab_strings"]
        require(len(indices) == 1 and sections[indices[0]].data() == raw and
                kernel_trial.layout(obj).get(("__ksymtab_strings", 0, 0)) == (label, len(raw)) and
                not any(isinstance(sec, RelocationSection) and sec["sh_info"] == indices[0]
                        for sec in sections), "different or relocated export name")
    return label, dict(status="agree", size=len(raw), checked_targets=[])


def render(meta):
    get, show, store = (meta["roles"][k] for k in ("get", "show", "store"))
    state, attr = meta["state"], meta["attribute"]
    return f'''#include <linux/device.h>
#include <linux/kernel.h>

extern bool {state};

bool {get}(void)
{{
    return {state};
}}
EXPORT_SYMBOL({get});

static ssize_t {show}(struct device *dev, struct device_attribute *attr, char *buf)
{{
    return snprintf(buf, PAGE_SIZE, {recover.c_string(meta["format"])}, {state});
}}

static ssize_t {store}(struct device *dev, struct device_attribute *attr,
                          const char *buf, size_t count)
{{
    int ret = kstrtobool(buf, &{state});

    pr_err({recover.c_string(meta["log"])}, __func__, {state});
    if (ret)
        return ret;
    return count;
}}

static __used DEVICE_ATTR({attr}, 0644, {show}, {store});
'''


def run(dev, name, check=False):
    import capstone
    group = identifier(name)
    cfg = dev.raw["drivers"][group]
    idx = cfg.get("kernel_alternate")
    profiles = dev.raw["recovery"].get("alternates", [])
    require(type(idx) is int and 0 <= idx < len(profiles), "pin a kernel_alternate")
    profile = profiles[idx]
    cc = Path(profile["compiler"]).resolve()
    checked_file(cc, profile["sha256"])
    config = stock.config_bytes(dev).splitlines()
    require(dev.arch == "arm" and b"CONFIG_ARM=y" in config and b"CONFIG_THUMB2_KERNEL=y" not in config,
            "expected A32 kernel")
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, table = builtins.symbol_table(data)
    spans = builtins.text_spans(data, cfg["symbols"], table)
    require(len(spans) == 3 and all("reason" not in s for s in spans.values()), "need three bounded functions")
    addresses = defaultdict(set)
    for pos, _, symbol in table:
        addresses[symbol].add(origin+pos)
    image = arm_supply.Image(data, origin, table)
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    cs.detail = True
    labels = {addr: n for addr, n in image.names.items() if n}
    decoded = {n: arm_callbacks.decode(cs, data, origin, labels, span) for n, span in spans.items()}
    meta = bindings(image, decoded)
    source = render(meta)
    work = dev.work/"recovery"/group
    work.mkdir(parents=True, exist_ok=True)
    trial = kernel_trial.run(dev, cc, source, work, check, meta, data, origin, addresses, spans,
                             recover.compile_twice, recover.archive, profile=profile)
    key, verdict = export_name(Path(trial["directory"])/"candidate.o", image, meta["roles"]["get"])
    trial["tables"][key] = verdict
    require(all(row["status"] == "agree" for k in ("functions", "tables") for row in trial[k].values()),
            "boolean function or table differs from stock")
    # Provide the definition separately. Do not infer the size of a BSS
    # object from the distance to the next symbol or from zero bytes.
    state = meta["state"]
    definition = f"#include <linux/types.h>\n\nbool {state};\n"
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        obj = recover.compile_twice(Path(tmp), cc, definition, trial["flags"])
        with obj.open("rb") as stream:
            elf = ELFFile(stream)
            sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(state)
            require(sym["st_info"]["bind"] == "STB_GLOBAL" and sym["st_info"]["type"] == "STT_OBJECT"
                    and sym["st_size"] == 1 and elf.get_section(sym["st_shndx"])["sh_type"] == "SHT_NOBITS",
                    "expected one global boolean")
        storage = recover.archive(work, definition, obj, check)
    trial.update(bindings=meta, storage=storage, storage_extent="unverified", open=1)
    report = dict(selection=group, comparison=dict(family=meta["family"]), stock_sha256=build.digest(dev.stock_kernel),
                  implementation_sha256=build.digest(Path(__file__)), kernel_trial=trial,
                  functions={n: dict(stock=span, status="agree") for n, span in spans.items()}, open=0, replay_open=0)
    root = dev.reports/"recovery"
    path = root/(group+".json")
    if path.exists():
        old = json.loads(path.read_bytes())
        require(old.get("comparison") == report["comparison"] and old["stock_sha256"] == report["stock_sha256"],
                "conflicting recovery result")
        recover.prevent_regression(path, report)
    save(root, {group+".kernel.c": source, group+".state.c": definition,
                path.name: json.dumps(report, indent=2, sort_keys=True)+"\n"}, check)
    print(path, "three bodies, attribute and export verified. Stock storage extent remains open.")
    return report

"""Generate an ADC thermistor extension only for fully witnessed table siblings.

A generated patch is a candidate. Require independent object/linked verification.
"""

import difflib
import json
from pathlib import Path
import re
import struct
from collections import defaultdict

from . import build, builtins, native, paired_recovery, recover, unit_recovery
from .corpus_profile import require, save
from .workspace import identifier


class NamedData:
    def __init__(self, data, origin, symbols):
        self.data, self.origin, self.symbols = data, origin, symbols
        self.by_name = defaultdict(list)
        self.by_offset = defaultdict(list)
        for i, (off, kind, name) in enumerate(symbols):
            self.by_name[name].append(i)
            self.by_offset[off].append(i)

    def offset(self, name, kinds):
        idx = self.by_name.get(name, [])
        require(len(idx) == 1, f"{name}: missing or ambiguous")
        o, kind, _ = self.symbols[idx[0]]
        aliases = [self.symbols[j][2] for j in self.by_offset[o]]
        require(
            kind in kinds
            and (
                len(aliases) == 1
                or (
                    name == "__aeabi_idiv"
                    and sorted(aliases) == ["__aeabi_idiv", "__divsi3"]
                    and len(self.by_name["__divsi3"]) == 1
                )
            ),
            f"{name}: wrong type or aliased",
        )
        require(0 <= o < len(self.data), f"{name}: invalid offset")
        return o

    def span(self, name, kinds, n, align=4):
        o = self.offset(name, kinds)
        (i,) = self.by_name[name]
        require(
            n > 0
            and i + 1 < len(self.symbols)
            and self.symbols[i + 1][0] == o + n <= len(self.data)
            and (self.origin + o) % align == 0,
            f"{name}: bad extent",
        )
        return self.data[o : o + n]

    def addr(self, name, kinds):
        return self.origin + self.offset(name, kinds)


def table(stock, name, start, step, count, vmax):
    require(2 <= count <= 256 and step > 0 and vmax <= 65535, "table bounds")
    raw = stock.span(name, "rR", count * 8)
    rows = list(struct.iter_unpack("<ii", raw))
    for i, (x, y) in enumerate(rows):
        require(
            0 < x <= vmax and (not i or x < rows[i - 1][0]) and y == start + step * i,
            f"{name}: invalid point {i}",
        )
    return rows


def registration(stock, h, v, slot, name):
    blocks = re.findall(r"enum qpnp_adc_scale_fn_type\s*\{([^}]*)\};", h)
    require(len(blocks) == 1 and 0 < slot < 256, "ambiguous scale enum")
    enum, index = {}, 0
    for field in blocks[0].strip().rstrip(",").split(","):
        m = re.fullmatch(r"\s*(SCALE_[A-Z0-9_]+)(?:\s*=\s*(\d+))?\s*", field)
        require(m and m[1] not in enum, "invalid scale enum")
        if m[2]:
            index = int(m[2])
        require(index not in enum.values() and index <= slot, "invalid enum index")
        enum[m[1]] = index
        index += 1
    require(enum.get("SCALE_NONE") == slot, "enum tail not available")
    blocks = re.findall(r"static struct qpnp_vadc_scale_fn vadc_scale_fn\[\] = \{(.*?)\n\};", v, re.S)
    require(len(blocks) == 1, "ambiguous registration")
    addresses = [0] * (slot + 1)
    for line in blocks[0].strip().splitlines():
        m = re.fullmatch(r"\s*\[(SCALE_[A-Z0-9_]+)\]\s*=\s*\{(\w+)\},?", line)
        require(m and m[1] in enum and enum[m[1]] < slot, "invalid designated initializer")
        i = enum[m[1]]
        require(not addresses[i], "duplicate scale registration")
        addresses[i] = stock.addr(m[2], "Tt")
    addresses[slot] = stock.addr(name, "T")
    require(
        stock.span("vadc_scale_fn", "rR", len(addresses) * 4)
        == struct.pack("<%dI" % len(addresses), *addresses),
        "registration mismatch",
    )
    export = stock.span("__ksymtab_" + name, "rR", 8)
    entry = "__kstrtab_" + name
    require(
        export == struct.pack("<II", addresses[slot], stock.addr(entry, "rR"))
        and stock.span(entry, "rR", len(name) + 1, 1) == name.encode() + b"\0",
        "missing export",
    )
    return blocks[0].splitlines()[-1]


def check_siblings(stock, cfg, old, new):
    """Check all direct calls, both table addresses, both endpoint loads and every other word."""
    size = cfg["body_bytes"]
    require(0 < size <= 4096 and not size % 4, "function bounds")
    symbols = [cfg["from_fn"], cfg["to_fn"]]
    bodies = [stock.span(n, "T", size) for n in symbols]
    calls = {int(k): v for k, v in cfg["call_sites"].items()}
    anchors = {}
    for j, (threshold, low, high) in enumerate(cfg["references"]):
        for off, typ in ((threshold, "value"), (low, "low"), (high, "high")):
            require(off not in calls and off not in anchors, "duplicate site")
            anchors[off] = (j, typ)
    require(
        len(anchors) == 6 and len(calls) == 4 and all(p in range(0, size, 4) for p in [*anchors, *calls]),
        "missing ADC sites",
    )
    for off in range(0, size, 4):
        words = [struct.unpack_from("<I", b, off)[0] for b in bodies]
        if off in calls:
            for fn, w in zip(symbols, words):
                d = ((w & 0xFFFFFF) ^ 0x800000) - 0x800000
                require(
                    w >> 24 == 0xEB and stock.addr(fn, "T") + off + 8 + 4 * d == stock.addr(calls[off], "Tt"),
                    "wrong call",
                )
        elif off in anchors:
            j, typ = anchors[off]
            for names, rows, w in zip((cfg["from_maps"], cfg["to_maps"]), (old, new), words):
                v = rows[j][0][0] if typ == "value" else stock.addr(names[j], "rR")
                v = v >> 16 if typ == "high" else v & 65535
                base = 0xE3401000 if typ == "high" else 0xE3001000
                require(w == base | ((v & 0xF000) << 4) | (v & 4095), f"wrong {typ} reference {off}")
        else:
            require(words[0] == words[1], f"non-sibling opcode {off}")


def generate(stock, sources, cfg):
    header, common, voltage = cfg["header"], cfg["implementation"]["source"], cfg["registration"]["source"]
    h, c, v = [sources[n] for n in (header, common, voltage)]
    src, dest, scale = cfg["from_fn"], cfg["to_fn"], cfg["scale"]
    old, new = cfg["from_maps"], cfg["to_maps"]
    require(len(old) == len(new) == len(cfg["limits"]) == 2, "two table paths required")
    require(
        all(re.fullmatch("[a-zA-Z_][a-zA-Z_0-9]*", n) for n in [src, dest, scale, *old, *new]), "C identifier"
    )
    require(
        len(set([*old, *new])) == 4 and all(n not in h + c + v for n in [dest, scale, *new]),
        "duplicate source",
    )
    rows = [
        [table(stock, n, *cfg["axis"], vmax) for n, vmax in zip(names, cfg["limits"])] for names in (old, new)
    ]
    check_siblings(stock, cfg, *rows)
    last = registration(stock, h, v, cfg["slot"], dest)
    require(v.count(last) == 1 and not last.endswith(","), "unexpected initializer tail")
    v = v.replace(last, last + ",\n\t[" + scale + "] = {" + dest + "}")
    require(h.count("\n\tSCALE_NONE,") == 1, "scale marker")
    h = h.replace("\n\tSCALE_NONE,", "\n\t" + scale + ",\n\tSCALE_NONE,")
    proto = re.findall(r"^int32_t " + src + r"\([^;{}]*\);", h, re.M)
    require(len(proto) == 1, "prototype")
    h = h.replace(proto[0], proto[0] + "\n\n" + proto[0].replace(src, dest))
    blocks = re.findall(r"^int32_t " + src + r"\(.*?\n\}\nEXPORT_SYMBOL\(" + src + r"\);", c, re.M | re.S)
    require(len(blocks) == 1 and blocks[0].count(src) == 2, "function template")
    clone = blocks[0].replace(src, dest)
    tables = []
    for a, b, values in zip(old, new, rows[1]):
        require(
            len(re.findall(r"\b" + a + r"\b", clone)) == 2
            and "ARRAY_SIZE(" + a + ")" in clone
            and "qpnp_adc_map_voltage_temp(" + a + "," in clone,
            "array uses",
        )
        clone = re.sub(r"\b" + a + r"\b", b, clone)
        tables.append(
            "static const struct qpnp_vadc_map_pt "
            + b
            + "[] = {\n"
            + "".join(f"\t{{ {x}, {y} }},\n" for x, y in values)
            + "};"
        )
    c = c.replace(blocks[0], "\n\n".join([blocks[0], *tables, clone]))
    updates = {header: h, common: c, voltage: v}
    diff = "".join(
        "".join(
            difflib.unified_diff(
                sources[path].splitlines(keepends=True),
                text.splitlines(keepends=True),
                fromfile="a/" + path,
                tofile="b/" + path,
                n=0,
            )
        )
        for path, text in updates.items()
    )
    return updates, diff


def run(dev, name, check=False):
    name = identifier(name)
    cfg = dev.raw["adc_trial"][name]
    context = paired_recovery.inputs(dev, cfg)
    root, _, manifest, compiler, flags, data, origin, symbols, _ = context
    spans = builtins.text_spans(data, None, symbols)
    files = (cfg["header"], cfg["implementation"]["source"], cfg["registration"]["source"])
    originals = {f: (root / "tree" / native.relative(f)).read_text() for f in files}
    sources, patch = generate(NamedData(data, origin, symbols), originals, cfg)
    with unit_recovery.scratch(dev.work / "tmp", name, "adc") as work:
        header = work / cfg["header"]
        header.parent.mkdir(parents=True)
        header.write_text(sources[cfg["header"]])
        (work / "changes.patch").write_text(patch)
        results = {}
        for key, stem in (("implementation", "candidate"), ("registration", "registration")):
            pins = cfg[key]
            results[key] = paired_recovery.compare(pins, context, work, sources[pins["source"]], stem)
            require(not results[key]["exports"]["differences"], f"stock export mismatch in {key}")
        impl, reg = results["implementation"], results["registration"]
        target, sibling = cfg["to_fn"], cfg["from_fn"]
        require(
            {target, sibling} <= unit_recovery.agreements(impl["functions"])
            and target in impl["exports"]["candidate"]
            and set(cfg["to_maps"]) <= unit_recovery.agreements(impl["tables"])
            and set(cfg["to_maps"]) <= set(impl["functions"][target]["checked_targets"]),
            "missing compiled callback or table proof",
        )
        dispatch = reg["tables"]["vadc_scale_fn"]
        require(
            dispatch["status"] == "agree"
            and dispatch["size"] == 4 * (cfg["slot"] + 1)
            and dispatch["checked_targets"][-1] == target,
            "unverified ADC scale table",
        )
        paths = [cfg["header"], "changes.patch", "candidate.c", "registration.c"]
        paths.extend(
            stem + ext
            for stem in ("candidate", "registration", "base-candidate", "base-registration")
            for ext in (".o", ".ver")
        )
        trial = unit_recovery.archive_files(dev, name, work, paths, check)
        trial.update(
            impl,
            registration=reg,
            bindings=dict(
                family="adc-thermistor",
                gained=impl["gained"],
                callback=target,
                table="vadc_scale_fn",
                offset=4 * cfg["slot"],
            ),
        )
    # Only the implementation unit supplies body credit. The second is a registration control.
    functions = {
        n: dict(stock=spans[n], status=r["status"], rule="adc-thermistor")
        for n, r in impl["functions"].items()
        if "offset" in spans.get(n, {})
    }
    result = dict(
        stock_sha256=manifest["stock_sha256"],
        selection=cfg,
        comparison=dict(run=cfg["run"], flags=flags),
        functions=functions,
        kernel_trial=trial,
        compiler_sha256=build.digest(compiler),
        source=cfg["implementation"]["source"],
    )
    folder = dev.reports / "recovery"
    if not check:
        recover.prevent_regression(folder / (name + ".json"), result)
    save(
        folder,
        {
            name + ".kernel.c": sources[files[1]],
            name + ".h": sources[files[0]],
            name + ".registration.c": sources[files[2]],
            name + ".patch": patch,
            name + ".json": json.dumps(result, indent=2, sort_keys=True) + "\n",
        },
        check,
    )
    return result

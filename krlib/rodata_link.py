"""Prove the complete stock interval between adjacent drivers' read-only tables."""
from hashlib import sha256
from pathlib import Path
import subprocess

from . import build, builtins, kernel_trial
from .elfmod import Module
from .source_infer import readonly, require, unique


def check_tail(data, start, end, linked, low, high, refs):
    require(0 <= start < end <= len(data) and 0 <= low < high <= len(linked)
            and end-start == high-low, "invalid read-only interval")
    require(not any(low-4 < pos < high for pos, _ in refs), "unexpected relocation in constant interval")
    tail = linked[low:high]
    require(data[start:end] == tail, "read-only constants or alignment differ")
    return dict(offset=start, size=len(tail), sha256=sha256(tail).hexdigest())


def inspect(path, labels, data, origin, addresses):
    mod = Module(path, named_arm_calls=True)
    entries = kernel_trial.layout(path)
    sizes = {name: size for _, name, size in labels}
    tables = kernel_trial.compare_tables(mod, entries, dict(tables=sizes, external_callbacks=mod.imports),
                                         data, origin, addresses)
    require(all(row["status"] == "agree" for row in tables.values()), "read-only table mismatch")
    return mod, entries, tables


def verify(link, spec, objects, output, selected, data, origin, table, addresses):
    linker = Path(link["linker"])
    require(linker.is_absolute() and build.digest(linker) == link["sha256"], "unexpected partial linker")
    proc = subprocess.run([linker, "-r", "-o", output, *objects.values()], capture_output=True)
    require(not proc.returncode and not proc.stderr, "read-only partial link failed")
    left, middle, right = spec["anchors"]
    spans = {n: unique(table, n, "rR") for n in spec["anchors"]}
    require(len(spans) == 3 and spans[left][1] == spans[middle][0] and spans[middle][1] == spans[right][0],
            "expected three consecutive read-only symbols")
    alignment, layout = readonly(output)
    labels = [row for row in layout if row[1] in spans]
    require([name for _, name, _ in labels] == [left, middle, right], "unexpected anchor order")
    base = spans[left][0]-labels[0][0]
    require(base >= 0 and (base+origin) % alignment == 0, "unaligned section base")
    for pos, name, size in labels:
        start, end = spans[name]
        require(start == pos+base and (start+size < end if name == middle else start+size == end),
                "stock distances disagree with link")
    linked, entries, tables = inspect(output, labels, data, origin, addresses)
    buf, refs = linked.sections[".rodata"]
    low, high = labels[1][0]+labels[1][2], labels[2][0]
    tail = check_tail(data, base+low, base+high, buf, low, high, refs)

    # Independently predict the entire input layout. No anonymous relocation is accepted in the gap.
    cursor, predicted, inputs, separate = 0, [], {}, {}
    owner = None
    for src, path in objects.items():
        align, local = readonly(path)
        off = builtins.align(cursor, align)
        mod = Module(path, named_arm_calls=True)
        raw, local_refs = mod.sections[".rodata"]
        cursor = off+len(raw)
        require(raw == buf[off:cursor], "link changed input bytes")
        inputs[src] = dict(offset=off, alignment=align, size=len(raw), sha256=build.digest(path))
        predicted.extend((off+pos, name, size) for pos, name, size in local)
        if off < high and cursor > low:
            require(low <= off and cursor <= high and not local_refs, "unbounded constants or relocation")
        anchors = [row for row in local if row[1] in spans]
        if anchors:
            m, e, rows = inspect(path, anchors, data, origin, addresses)
            separate.update(rows)
            if middle in rows:
                require(left in rows and cursor == low and owner is None, "unexpected table owner")
                owner = src
                before = kernel_trial.compare_functions(m, e, rows, {}, data, origin, addresses, selected)
            if right in rows:
                require(off == high, "neighbor does not begin at anchor")
    require(predicted == layout and cursor == len(buf) and tables == separate and owner is not None,
            "separate and linked read-only layouts disagree")
    after = kernel_trial.compare_functions(linked, entries, tables, {}, data, origin, addresses, selected)
    require(before == after and all(row["status"] == "agree" and middle in row["checked_targets"]
                                    for row in after.values()), "read-only consumer disagrees")
    return dict(owner=owner, sha256=build.digest(output), inputs=inputs, base=base, tail=tail,
                tables=tables, functions=after, layout=[list(item) for item in layout])

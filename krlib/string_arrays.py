"""Extend a donor's ordered literal table from an independently bounded stock array."""
import difflib
from hashlib import sha256
from pathlib import Path
import re
import struct
import subprocess

from . import build, builtins, kernel_trial, native, stock
from .config import ConfigError
from .elfmod import Module


def require(ok, message):
    if not ok:
        raise ConfigError(message)


def extract(data, origin, symbols, spec):
    """The name can repeat. Require unique named neighbors, extent and pointer contents."""
    left, label, right = spec["anchors"]
    require(len({left, label, right}) == 3 and all(
        sum(t[2] == n for t in symbols) == 1 for n in (left, right)), "ambiguous table anchors")
    hits = [(symbols[i][0], symbols[i+1][0]) for i in range(1, len(symbols)-1)
            if symbols[i][1:] == ("r", label) and symbols[i-1][2] == left
            and symbols[i+1][2] == right and symbols[i-1][0] < symbols[i][0]]
    require(len(hits) == 1, "unproven stock table")
    (start, end), = hits
    require(0 <= start < end <= len(data) and start % 4 == end % 4 == 0, "invalid pointer table")
    names, addresses = [], []
    for address, in struct.iter_unpack("<I", data[start:end]):
        at = address-origin
        require(0 <= at < len(data), "pointer outside image")
        item = re.match(rb"([a-zA-Z_0-9.-]{1,127})\0", data[at:at+128])
        require(item, "invalid array entry")
        names.append(item[1].decode("ascii"))
        addresses.append(address)
    require(len(names) == len(set(names)), "ambiguous repeated table entry")
    return dict(address=origin+start, size=end-start, names=names, pointers=addresses)


def extend(source, header, spec, names):
    """Allow only tail additions to one literal array with a matching numeric bound."""
    label, limit, field = spec["anchors"][1], spec["limit"], spec["field"]
    require(all(re.fullmatch(r"[A-Za-z_]\w*", n, re.ASCII) for n in (label, limit, field)),
            "invalid source identifier")
    match = list(re.finditer(r'^static const char \* const '+label+r'\[\] = \{\n'
                             r'((?:\t"[a-zA-Z_0-9.-]+",\n)*\t"[a-zA-Z_0-9.-]+")\n\};$', source, re.M))
    require(len(match) == 1, "expected a single conventional literal table")
    original = re.findall(r'"([^"]+)"', match[0][1])
    count = len(original)
    require(count < len(names) and names[:count] == original and
            all(re.fullmatch(r"[a-zA-Z_0-9.-]+", item) for item in names), "not an appended list")
    require(len(re.findall(r'\b'+field+r'\s*\[\s*'+limit+r'\s*\]\s*;', header)) == 1,
            "missing array bound")
    macro = list(re.finditer(r"^#define[ \t]+"+limit+r"[ \t]+(\d+)[ \t]*$", header, re.M))
    require(len(macro) == 1 and int(macro[0][1]) == count, "conflicting array length")
    pos = match[0].end(1)
    source = source[:pos]+''.join(',\n\t"'+item+'"' for item in names[count:])+source[pos:]
    header = header[:macro[0].start(1)]+str(len(names))+header[macro[0].end(1):]
    return source, header


def prepare(dev, tree, spec, *, apply=False):
    paths = [native.relative(spec[k]) for k in ("source", "header")]
    require(paths[0].endswith(".c") and paths[1].endswith(".h"), "expected C source and header")
    inputs = []
    for key, name in zip(("source_sha256", "header_sha256"), paths):
        path = tree/name
        raw = subprocess.check_output(["git", "-C", tree, "show", "HEAD:"+name])
        require(sha256(raw).hexdigest() == spec[key] and path.resolve() == tree.resolve()/name,
                "unpinned source or header")
        if apply:
            require(path.read_bytes() == raw, "conflicting source edit")
        inputs.append(raw.decode())
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, symbols = builtins.symbol_table(data)
    evidence = extract(data, origin, symbols, spec)
    outputs = extend(*inputs, spec, evidence["names"])
    patch = "".join("".join(difflib.unified_diff(a.splitlines(True), b.splitlines(True),
                                                    fromfile="a/"+n, tofile="b/"+n))
                    for n, a, b in zip(paths, inputs, outputs))
    if apply:
        for name, text in zip(paths, outputs):
            build.put(tree/name, text)
    return dict(recipe=spec, stock=evidence, patch=patch,
                generated={n: sha256(text.encode()).hexdigest() for n, text in zip(paths, outputs)})


def verify(dev, record, out, linked_data):
    """Verify every relocated pointer against the object and both complete images."""
    spec, expected = record["recipe"], record["stock"]
    name = spec["anchors"][1]
    obj = (out/spec["source"]).with_suffix(".o")
    module = Module(obj, named_arm_calls=True)
    layout = kernel_trial.layout(obj)
    objects = [(loc, size) for loc, (sym, size) in layout.items() if sym == name]
    require(len(objects) == 1 and objects[0][1] == expected["size"], "wrong compiled table")
    (section, _, pos), size = objects[0]
    _, refs = module.sections[section]
    entries = {(i-pos, kind): value for (i, kind), value in refs.items() if pos <= i < pos+size}
    require(entries == {(4*i, 2): (("string", s.encode()),) for i, s in enumerate(expected["names"])},
            "missing or changed table pointer")
    results = {}
    for key, data in (("stock", stock.kernel_bytes(dev.stock_kernel)), ("linked", linked_data)):
        origin, symbols = builtins.symbol_table(data)
        if key == "stock":
            address = expected["address"]
        else:
            # Locate this compiled local object by its ELF file record and exact extent.
            from . import corpus_extents
            symbols_by_owner = corpus_extents.symbols(out/"vmlinux")
            owner = Path(spec["source"]).name
            locations = symbols_by_owner.owners.get((owner, name), [])
            require(symbols_by_owner.files[owner] == 1 and len(locations) == 1
                    and locations[0][2] == size, "unproven linked table owner")
            address = locations[0][1]
            require(sum(o+origin == address and n == name for o, _, n in symbols) == 1,
                    "linked table symbol missing")
        proof = kernel_trial.compare_tables(module, layout, dict(tables={name: size}),
                                             data, origin, {name: {address}})[name]
        require(proof["status"] == "agree" and len(proof["checked_targets"]) == size//4,
                "table does not match "+key)
        results[key] = dict(address=address, comparison=proof)
    return results

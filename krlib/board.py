"""Read-only device-tree evidence for reconstructed I2C drivers and overlays."""
from collections import defaultdict
from hashlib import sha256
import json
import struct

from .config import ConfigError


def properties(fdt, node, missing):
    offset = fdt.first_property_offset(node, quiet=missing)
    result = {}
    while offset >= 0:
        prop = fdt.get_property_by_offset(offset)
        if prop.name in result:
            raise ConfigError("duplicate device-tree property")
        result[prop.name] = bytes(prop)
        offset = fdt.next_property_offset(offset, quiet=missing)
    return result


def strings(data):
    if data and data.endswith(b"\0"):
        return [item.decode("ascii") for item in data[:-1].split(b"\0")]
    return []


def nodes(blob, compatible, expected):
    try:
        import libfdt
    except ImportError:
        raise ConfigError("inspect_i2c_trees requires python3-libfdt")
    missing = (libfdt.NOTFOUND,)
    try:
        tree = libfdt.Fdt(blob)
        fixups = defaultdict(list)
        pos = tree.path_offset("/__fixups__", quiet=missing)
        if pos >= 0:
            for label, targets in properties(tree, pos, missing).items():
                for target in strings(targets):
                    fixups[target].append(label)
        result = []
        node, depth = -1, -1
        while True:
            node, depth = tree.next_node(node, depth, quiet=missing)
            if node < 0 or depth < 0:
                break
            if not tree.hasprop(node, "compatible"):
                continue
            if compatible not in strings(bytes(tree.getprop(node, "compatible"))):
                continue
            path = tree.get_path(node)
            props = properties(tree, node, missing)
            selected = {}
            for key in sorted(set(expected) & props.keys()):
                raw = props[key]
                if not raw or len(raw) % 4:
                    raise ConfigError(f"non-cell property {path}/{key}")
                selected[key] = dict(cells=[v for v, in struct.iter_unpack(">I", raw)],
                                     fixups=sorted(fixups[f"{path}:{key}:0"]))
            result.append(dict(path=path, status=strings(props.get("status")), properties=selected,
                               missing=sorted(set(expected)-props.keys())))
        return result
    except (libfdt.FdtException, UnicodeError) as exc:
        raise ConfigError(f"invalid device-tree data: {exc}") from exc


def i2c(dev, meta):
    """Do not infer the active board, resolved supplies or a successful probe."""
    root = dev.stock_kernel.parent
    inventory = json.loads((root/"inventory.json").read_text())
    params = meta["strings"]
    keys = ["reg", params["pin0"], params["pin1"], params["regulator"]+"-supply"]
    if "second" in params:
        keys.append(params["second"]+"-supply")
    compatible = meta["compatible"]
    matches, inputs = {}, {}
    for item in inventory["dtbs"]+inventory["overlays"]:
        name = item["file"]
        path = (root/name).resolve()
        if not path.is_relative_to(root.resolve()) or name in inputs:
            raise ConfigError(f"invalid or repeated tree {name}")
        blob = path.read_bytes()
        inputs[name] = sha256(blob).hexdigest()
        if inputs[name] != item["sha256"]:
            raise ConfigError(f"device-tree capture changed: {name}")
        if compatible.encode()+b"\0" in blob:
            hits = nodes(blob, compatible, keys)
            if hits:
                matches[name] = hits
    return dict(compatible=compatible, inputs=inputs, matches=matches,
                scope="Raw nodes and external fixup labels only. Board selection and merged properties remain open.")

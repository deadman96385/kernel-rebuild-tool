"""Join verified module pointer tables to stock locations without assigning body credit."""
from collections import defaultdict
import csv
import io
import json
from hashlib import sha256

from .config import ConfigError
from . import module_aliases


FIELDS = ("trial", "image", "table", "table_section", "table_offset", "slot",
          "target", "target_section", "target_offset", "target_status", "target_source")


def links(trials, inventory):
    """Resolve by image, section and offset. Require the name and trial evidence too."""
    refs, names = defaultdict(set), defaultdict(set)
    out = io.StringIO()
    writer = csv.writer(out, delimiter="\t", lineterminator="\n")
    writer.writerow(FIELDS)
    for trial, info in sorted(trials.items()):
        for image, comparison in sorted(info["comparisons"].items()):
            private = comparison.get("private_symbols", {})
            reachable = set()
            stack = []
            for f in comparison["functions"]:
                slot = image, f["section"], str(f["section_offset"])
                target = inventory.get(slot)
                if not target or target["symbol"] != f["symbol"]:
                    raise ConfigError("module body location differs from inventory")
                if f.get("registration") or target.get("aliases"):
                    if (f.get("sources") != [target["source"]] or
                            not module_aliases.matches_entry(target, target["source"], f.get("registration"))):
                        raise ConfigError("module entry alias differs from inventory")
                if f.get("private"):
                    name = f["private"]
                    binding = private.get(name, {})
                    if (binding.get("kind") != "function" or binding["stock_symbol"] != f["symbol"]
                            or binding["stock"] != f["section_offset"] or binding["section"] != f["section"]
                            or str(binding["stock_size"]) != target["size"]):
                        raise ConfigError("private module binding differs from inventory")
                    names[slot].add(name)
                if f["status"] == "agree":
                    method = f"module-trials/{trial}/{comparison['stem']}"
                    if (not target["status"].endswith("-verified")
                            or method not in target["evidence"].split("|")):
                        raise ConfigError("unverified module table owner")
                    stack.extend(f.get("tables", []))
            tables = comparison["tables"]
            while stack:
                name = stack.pop()
                if name in reachable:
                    continue
                if name not in tables:
                    raise ConfigError("missing child in module table graph")
                reachable.add(name)
                table = tables[name]
                for pointer in table["pointers"]:
                    if "object" in pointer:
                        stack.append(pointer["object"])
                    if "callback" not in pointer:
                        continue
                    label, pos = pointer["callback"], pointer["offset"]
                    key = image, pointer["section"], str(pointer["stock"])
                    target = inventory.get(key)
                    binding = private.get(label)
                    if binding and (binding["kind"] != "function" or binding["stock"] != pointer["stock"]
                                    or binding["trial"] != pointer["trial"]
                                    or binding["section"] != pointer["section"]):
                        raise ConfigError("private callback binding differs from table")
                    symbol = binding["stock_symbol"] if binding else label
                    if (not target or target["symbol"] != symbol or pos < 0 or pos % 4
                            or pos+4 > table["size"]):
                        raise ConfigError("module callback location differs from inventory")
                    refs[key].add(f"{name}+{pos}")
                    writer.writerow((trial, image, name, table["section"], table["stock"], pos,
                                     label, pointer["section"], pointer["stock"], target["status"],
                                     target["source"]))
            if reachable != tables.keys():
                raise ConfigError("orphaned module table")
    return refs, names, out.getvalue().encode()


def augment(folder, summary, columns, rows):
    path = folder/"module-trials.json"
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != summary["reports"].get(path.name):
        raise ConfigError("module comparison digest differs")
    image, section, offset, scope = map(columns.index, ("image", "section", "offset", "scope"))
    inventory = {}
    for r in rows:
        if r[scope] == "module":
            key = r[image], r[section], r[offset]
            if key in inventory:
                raise ConfigError("duplicate module location")
            inventory[key] = dict(zip(columns, r))
    refs, names, data = links(json.loads(raw), inventory)
    columns.extend(("module_tables", "private_symbol"))
    for r in rows:
        key = r[image], r[section], r[offset]
        for mapping in (refs, names):
            r.append("|".join(sorted(mapping.get(key, ()))) if r[scope] == "module" else "")
    return data

"""Resolve external A32 calls with one global definition and local namesakes."""
from collections import ChainMap
from elftools.elf.elffile import ELFFile

from . import driver
from .corpus_profile import require
from .elfmod import Module


def target(table, label):
    matches = [(pos, kind) for pos, kind, name in table if name == label]
    public = [pos for pos, kind in matches if kind == "T"]
    require(len(matches) > 1 and len(public) == 1 and all(k in ("t", "T") for _, k in matches)
            and len(set(p for p, _ in matches)) == len(matches), "ambiguous global text symbol")
    offset, = public
    require(offset % 4 == 0 and sum(pos == offset for pos, _, _ in table) == 1, "aliased global entry")
    return offset


def provider(objects, source, label):
    definitions = []
    for filename, path in objects.items():
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            symbols = elf.get_section_by_name(".symtab").get_symbol_by_name(label) or []
            if filename == source:
                require(len(symbols) == 1 and symbols[0]["st_info"]["bind"] == "STB_GLOBAL"
                        and symbols[0]["st_shndx"] == "SHN_UNDEF"
                        and symbols[0]["st_info"]["type"] in ("STT_NOTYPE", "STT_FUNC"),
                        "caller lacks a unique external import")
            for sym in symbols:
                if sym["st_shndx"] == "SHN_UNDEF" or sym["st_info"]["bind"] == "STB_LOCAL":
                    continue
                require(sym["st_info"]["bind"] == "STB_GLOBAL" and sym["st_info"]["type"] == "STT_FUNC"
                        and isinstance(sym["st_shndx"], int) and sym["st_size"] > 0
                        and elf.get_section(sym["st_shndx"])["sh_flags"] & 4, "invalid global function")
                definitions.append(filename)
    require(len(definitions) == 1 and definitions[0] != source, "missing or duplicate provider")
    return definitions[0]


def calls(body, label):
    positions = []
    for (pos, kind), refs in sorted(body[1].items()):
        if any(r[0] in ("function", "external") and r[1] == label for r in refs):
            require(kind == 28 and refs == (("external", label, -8),) and 0 <= pos <= len(body[0])-4
                    and pos % 4 == 0 and body[0][pos+3] & 15 == 11 and body[0][pos+3] < 0xf0,
                    "expected a direct external BL")
            positions.append(pos)
    require(positions, "missing external call")
    return positions


def verify(image, table, report, objects, split, changed, caller, label):
    row = report["functions"][caller]
    require(row["status"] == "unresolved" and len(row["sources"]) == 1 and
            image.validate(caller, row["stock"]), "expected unresolved caller")
    source, = row["sources"]
    unit = report["units"][source]["functions"]
    require(source in changed and unit[caller].get("target") == label, "unexpected call site")
    owner = provider(objects, source, label)
    require(provider(split, source, label) == owner, "different split provider")
    offset = target(table, label)
    address = image.origin+offset
    require(address in image.addresses[label] and 0 <= offset < len(image.data), "missing global entry")
    positions, results = None, []
    for collection, section in ((objects, ".text"), (split, ".text."+caller)):
        mod = Module(collection[source], named_arm_calls=True)
        key = section, caller
        body = mod.bodies().get(key)
        require(body and len(mod.functions[key]) == 1, "ambiguous caller")
        found = calls(body, label)
        require(positions is None or found == positions, "different split calls")
        positions = found
        result = driver.compare_body(image.data, image.origin, row["stock"], body,
                                     ChainMap({label: {address}}, image.addresses))
        require(result["status"] == "agree" and result["checked_targets"].count(label) == len(positions),
                f"global call comparison failed for {section} {caller}")
        results.append(result)
    require(results[0] == results[1], "different caller targets across layouts")
    proof = dict(target=label, provider=owner, stock_offset=offset, calls=positions, split=results[1])
    unit[caller] = dict(**results[0], original=unit[caller], global_call=proof)
    row["status"] = "agree"

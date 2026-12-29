"""Reconcile uniquely owned A32 switch literals with exact driver data and BSS references."""
from collections import ChainMap
from hashlib import sha256
import re

from . import corpus_branches, corpus_constants, corpus_data, corpus_locals, driver, kernel_trial, source_trial
from .corpus_profile import require
from .elfmod import Module


def literal(image, section, start, size, label, name):
    require(re.fullmatch(r"\.Lswitch\.table\."+re.escape(name)+r"(?:\.\d+)?", label)
            and not image.addresses.get(label), "unexpected private switch label")
    data, refs = section
    end = start+size
    require(0 <= start < end <= len(data) and not any(p < end and p+4 > start for p, _ in refs),
            "invalid literal extent or pointer")
    bounds = tuple(corpus_data.address(image, k) for k in corpus_data.REGIONS[".rodata"][1:3])
    blob = data[start:end]
    proof = corpus_constants.locate(image, bounds, blob, {})
    require(proof and not proof[1], "switch value must be unique")
    return proof[0], sha256(blob).hexdigest()


def jump_slots(body):
    return {p: value for (p, kind), value in body[1].items() if kind == 2}


def verify(image, report, objects, split, spec):
    name, src = spec["caller"], spec["unit"]
    row = report["functions"][name]
    require(row["sources"] == [src] and image.validate(name, row["stock"]), "different driver switch owner")
    units = report["units"][src]
    left, right = (Module(o[src], named_arm_calls=True) for o in (objects, split))
    regular = left.bodies()[".text", name]
    parts = corpus_branches.split_body(name, right, right.bodies(), regular)
    require(parts and len(jump_slots(regular)) == spec["slots"] > 0
            and jump_slots(regular) == jump_slots(parts), "different in-function jump slots")
    evidence = {}
    for mode, obj, path, body in (("regular", left, objects[src], regular), ("split", right, split[src], parts)):
        layout = kernel_trial.layout(path)
        tables = {n: size for (s, _, _), (n, size) in layout.items() if s == ".data"}
        checked = kernel_trial.compare_tables(obj, layout, dict(tables=tables),
                                              image.data, image.origin, image.addresses)
        require(len(checked) == len(tables) == spec["tables"] > 0
                and all(t["status"] == "agree" for t in checked.values()), "changed initialized tables")
        bases, positions, constants = {}, {}, {}
        for (off, kind), refs in body[1].items():
            if kind not in (43, 44) or len(refs) != 1 or refs[0] not in layout:
                continue
            target, = refs
            section, which, start = target
            label, size = layout[target]
            require(not which and size > 0 and sum(n == label for n, _ in layout.values()) == 1,
                    "ambiguous driver target")
            if section == ".rodata":
                require(size == spec["literal_bytes"], "different switch extent")
                address, digest = literal(image, obj.sections[section], start, size, label, name)
                positions[label] = {address}
                constants[label] = dict(address=address, size=size, sha256=digest)
            elif section in (".data", ".bss"):
                kind_expected = "d" if section == ".data" else "b"
                require(image.bases.get(label) == (kind_expected, size) and len(image.addresses[label]) == 1,
                        "wrong data extent")
                require(label in checked if section == ".data" else
                        units["tables"][label]["status"] == "bss-extent", "unverified data reference")
            else:
                require(False, "unsupported local reference")
            bases[target] = label, size
        resolved, used = corpus_locals.rewrite(body, bases)
        verdict = driver.compare_body(image.data, image.origin, row["stock"], resolved,
                                      ChainMap(positions, image.addresses))
        require(len(constants) == 1 and len(bases) == spec["bindings"] and used == bases.keys()
                and verdict["status"] == "agree"
                and {n for n, size in bases.values()} <= set(verdict["checked_targets"]),
                "unverified driver switch body")
        evidence[mode] = dict(result=verdict, constants=constants, tables=checked,
                              bindings=sorted(bases.values()), jump_slots=sorted(jump_slots(body)))
    require(evidence["regular"] == evidence["split"], "driver proofs disagree across section layouts")
    entries = units["functions"]
    entries[name] = dict(**evidence["regular"]["result"], original=entries[name])
    row["status"] = "agree"
    report.update(source_trial.summarize(report["functions"], report["units"]))
    return evidence

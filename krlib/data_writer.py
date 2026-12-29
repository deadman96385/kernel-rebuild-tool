"""Verify the A32 writer of an independently established initialized byte.

A tail proof establishes one initialized address. A neighboring partial link
establishes the BSS inputs. Neither proves a complete writer until all its
references and the original and split local calls have also been checked.
"""
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from . import arm_differences, build, byte_state, corpus_branches, corpus_sections, data_tail
from . import kernel_trial, source_trial, state_anchor, state_link, stock
from .config import ConfigError
from .corpus_profile import checked_file, require
from .elfmod import Module


def accesses(image, name, action, address, expected, module, key, split):
    """Require every recorded byte access in order, including repeated reads."""
    span = image.spans.get(name, {})
    start = span.get("offset")
    section = ".text."+name if split else ".text"
    bodies = module.bodies()
    require(start is not None and image.bases.get(name) == ("t", span["size"])
            and [k for k in bodies if k[1] == name] == [(section, name)]
            and bodies[section, name], "ambiguous state access owner")
    code, refs = bodies[section, name]
    original = image.data[start:start+span["size"]]
    for buf, addr, relocs, target in ((original, address, None, None), (code, 0, refs, key)):
        hits = byte_state.traces(buf, addr, relocs, target)
        hits += byte_state.branch_writes(buf, hits, relocs)
        actual = [h for h in hits if h["action"] == action]
        sites = [h[k] for h in actual for k in ("low", "high", "access")]
        require(actual and actual == expected and sites == sorted(set(sites)),
                "missing, changed or ambiguous state byte access")


def compare(path, linked, split, image, report, imports, states):
    """Use the standard comparator with only the two independently proven inputs."""
    tail, state = report["data_tail"], report["state_link"]
    src, writer, label = tail["source"], tail["writer"], tail["symbol"]
    module = Module(path, named_arm_calls=True)
    entries = kernel_trial.layout(path)
    placement = tail["regular"]["placement"]
    key = (".data", 0, placement["object_offset"])
    section = ".text."+writer if split else ".text"
    bodies = module.bodies()
    require(entries.get(key) == (label, 1) and bodies.get((section, writer))
            and sum(n == writer for _, n in bodies) == 1, "missing or ambiguous writer entry")
    code, refs = bodies[section, writer]
    require(data_tail.witness(code, 0, "write", refs, key) == tail["witnesses"]["writer"],
            "different writer access")
    table = kernel_trial.compare_tables(module, entries, dict(tables={label: 1}),
                                        image.data, image.origin, image.addresses)
    require(table[label]["status"] == "agree", "different initialized byte")

    for name in states:
        record = state["records"][name]
        loc = (".bss", 0, record["offset" if linked else "unit_offset"])
        require(entries.get(loc) == (name, 1), "wrong state byte object")
        for action in ("read", "write"):
            hit = state["byte_flags"][name][action]
            require(hit["stock"] == hit["compiled"], "different state byte witness")
            expected = hit["stock"] if isinstance(hit["stock"], list) else [hit["stock"]]
            accesses(image, hit["function"], action, record["address"], expected, module, loc, split)

    # Bind the tail only in this comparison. Do not change ordinary table verdicts.
    units = report["units"]
    unit = units[src]
    view = {**units, src: dict(unit, tables=unit["tables"] | table)}
    result = state_link.compare_linked(path, state["records"], view, image.spans, image.data,
                                       image.origin, image.addresses, source=None if linked else src,
                                       imports=imports).get(writer)
    require(result and result["states"] == states, "different writer state references")
    verdict = result["comparison"]
    require(verdict["status"] == ("agree" if split else "code-diff")
            and verdict["checked_targets"].count(label) == 1
            and all(name in verdict["checked_targets"] for name in states), "incomplete writer comparison")
    return verdict


def calls(image, writer, normal, split, original):
    """Prove each ordinary local branch against both the split relocation and stock."""
    mono, parts = (Module(path, named_arm_calls=True) for path in (normal, split))
    entries = corpus_sections.entry_map(mono)
    bodies, separated = mono.bodies(), parts.bodies()
    before = bodies.get((".text", writer))
    after = corpus_branches.split_body(writer, parts, separated, before)
    proof = corpus_sections.branches(writer, before, after, entries, image.spans, image.data, original)
    require(proof and len(proof) == len({p["offset"] for p in proof}), "unproven local writer branches")
    mapping = arm_differences.arm_ranges(normal)
    marks = arm_differences.arm_ranges(split, ".text."+writer)
    for p in proof:
        dest, at = p["target"], p["offset"]
        target = bodies.get((".text", dest))
        require(dest != writer and target and image.bases.get(dest) == ("t", entries[dest][1])
                and corpus_branches.mapped(mapping, entries[writer][0]+at)
                and corpus_branches.mapped(mapping, p["object_target"])
                and corpus_branches.mapped(marks, at)
                and corpus_branches.mapped(arm_differences.arm_ranges(split, ".text."+dest), 0)
                and corpus_branches.split_body(dest, parts, separated, target), "unverified ARM destination")
    return proof


def verify(dev, cfg, image, report, builds, root):
    """Run only after data_tail.verify. Publish nothing until all four builds agree."""
    try:
        proof = _proof(dev, cfg, image, report, builds, root)
    except (KeyError, IndexError, TypeError) as exc:
        raise ConfigError("incomplete writer evidence") from exc
    writer, src = proof["writer"], proof["source"]
    unit = report["units"][src]
    original = unit["functions"][writer]
    unit["functions"][writer] = dict(**proof["split"], original=original, data_writer=proof["symbol"])
    report["functions"][writer]["status"] = "agree"
    report["data_writer"] = proof
    report.update(source_trial.summarize(report["functions"], report["units"]))


def _proof(dev, cfg, image, report, builds, root):
    tail, state = report.get("data_tail"), report.get("state_link")
    link = cfg.get("state_link")
    require(tail and state and link and "neighbor" in link and "data_writer" not in report
            and tail.get("comparisons") == 8 and len(builds) == 4, "missing paired tail or state evidence")
    src, writer, label = tail["source"], tail["writer"], tail["symbol"]
    sources, linker = link["units"], Path(link["linker"])
    require(src in sources and len(sources) == len(set(sources)) and linker.is_absolute()
            and all(set(b) == set(cfg["partial_link"]["units"]) for b in builds)
            and len({p.resolve() for b in builds for p in b.values()}) == 4*len(builds[0]),
            "expected distinct driver inputs")
    checked_file(linker, link["sha256"])
    checked_file(dev.stock_kernel, report["stock_sha256"])
    require(stock.kernel_bytes(dev.stock_kernel) == image.data, "changed stock image")
    neighbor = state_anchor.pinned(dev.out, link["neighbor"])
    unit = report["units"][src]
    row, previous = report["functions"][writer], unit["functions"][writer]
    span = row["stock"]
    require(row["status"] == previous["status"] == "unresolved" and row["sources"] == [src]
            and image.spans.get(writer) == span and image.validate(writer, span)
            and image.bases.get(writer) == ("t", span["size"])
            and unit["functions"][tail["reader"]].get("data_tail") == label
            and report["functions"][tail["reader"]]["status"] == "agree", "unexpected writer or reader")
    placement = tail["regular"]["placement"]
    address = image.origin+placement["stock_offset"]
    pos = span["offset"]
    require(placement == tail["split"]["placement"] and placement["size"] == 1
            and placement["alignment_gap"] == 3 and image.bases.get(label) == ("d", 4)
            and placement["initializer"] == image.data[placement["stock_offset"]]
            and image.addresses.get(label) == {address}
            and data_tail.witness(image.data[pos:pos+span["size"]], address, "write")
            == tail["witnesses"]["writer"], "different stock writer or data byte")
    pending = state.get("pending", {}).get(writer, {})
    unbound = dict(status="unresolved", offset=tail["witnesses"]["writer"]["high"])
    require(pending.get("linked") and pending["linked"] == pending.get("separate")
            and pending["linked"]["comparison"] == unbound,
            "expected a single unresolved data tail after binding writer state")
    states = pending["linked"]["states"]
    require(states and states == sorted(set(states)), "missing state witnesses")
    for name in states:
        record = state["records"].get(name)
        flags = state.get("byte_flags", {}).get(name, {})
        require(record and record["source"] == src and record["size"] == 1 and 0 < record["alignment_gap"] < 4
                and record["next_symbol_distance"] == 1+record["alignment_gap"]
                and image.bases.get(name) == ("b", record["next_symbol_distance"])
                and image.addresses.get(name) == {record["address"]} and set(flags) == {"read", "write"}
                and {k: v["function"] for k, v in flags.items()} == link.get("byte_flags", {}).get(name)
                and any(v["function"] == writer for v in flags.values()), "missing writer byte evidence")

    results, hashes = [], []
    with TemporaryDirectory(dir=root) as temp:
        output = Path(temp)/"linked.o"
        for i, objects in enumerate(builds):
            split = i >= 2
            expected = tail["split" if split else "regular"]["objects"]
            require({s: build.digest(p) for s, p in objects.items()} == expected, "changed writer inputs")
            inputs = {s: objects[s] for s in sources}
            subprocess.run([linker, "-r", "-o", output, *inputs.values(), neighbor], check=True)
            hashes.append(build.digest(output))
            if not split:
                require(hashes[-1] == state["sha256"], "changed writer state link")
            imports = state_anchor.imports_of(inputs)
            single = compare(objects[src], False, split, image, report, imports, states)
            joined = compare(output, True, split, image, report, imports, states)
            require(single == joined, "writer changed at partial link")
            results.append(single)
    require(results[0] == results[1] and results[2] == results[3] and hashes[2] == hashes[3],
            "writer builds did not reproduce")
    proofs = [calls(image, writer, builds[i][src], builds[i+2][src], results[i]) for i in range(2)]
    require(proofs[0] == proofs[1], "local call proof did not reproduce")
    return dict(source=src, writer=writer, symbol=label, states=states, comparisons=8,
                regular=results[0], split=results[2], calls=proofs[0],
                regular_sha256=hashes[0], split_sha256=hashes[2])

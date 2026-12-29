"""Require two clean builds with identical kernel artifacts and stock export agreement."""
import csv
from collections import defaultdict
from hashlib import sha256
import json

from . import build, bundle_audit, bundle_profile, corpus_delta, corpus_profile as cp
from .workspace import identifier


def verify_pair(audit, runs):
    cp.require(len(runs) == len(set(runs)) == 2 and set(audit["runs"]) == set(runs),
               "require two independent builds")
    first, second = (audit["runs"][run] for run in runs)
    for item in (first, second):
        k = item["kernel"]
        cp.require(k["abi"]["identical"] and k["exports"]["stock"] == k["exports"]["matching"]
                   == k["exports"]["candidate"] > 0 and k["initramfs"]["equal"],
                   "kernel exports or archive changed")
    keys = (bundle_audit.KERNEL, bundle_audit.PAYLOAD, bundle_audit.ARCHIVE,
            "vmlinux", ".config", "Module.symvers", "certs/signing_key.x509")
    cp.require(not audit["repeat"]["delivery_differences"] and
               all(first["artifacts"][key] == second["artifacts"][key] for key in keys),
               "clean build outputs disagree")


def select(rows, units, current):
    """Restrict credit to unambiguous direct and local proofs, once per stock entry."""
    found = {}
    for row in rows:
        key = tuple(row[k] for k in corpus_delta.IDENTITY[:4])
        old = current[key]
        cp.require(all(row[k] == old[k] for k in corpus_delta.IDENTITY), "different stock identity")
        if (row["status"] != "linked-verified" or old["status"] != "open" or row["aliases"]
                or row["section"] != "kallsyms" or row["evidence"] not in ("kbuild", "kbuild-locals")):
            continue
        name, source = row["symbol"], row["source"]
        if len(units.get(source, [])) != 1:
            continue
        a, b = units[source][0]
        cp.require(name not in found and all(a[k] == b[k] for k in
                   ("source", "source_sha256", "object", "object_sha256", "emitted_sha256"))
                   and a["command_sha256"] != b["command_sha256"], "changed object or reused build path")
        found[name] = dict(stock=dict(offset=int(row["offset"]), size=int(row["size"])), source=source)
    return found


def replay(dev, spec, inputs, current):
    name = identifier(spec["bundle"])
    trials = [identifier(t) for t in spec["trials"]]
    base = dev.reports/"source-bundles"/name
    checkpoint = identifier(spec["checkpoint"])
    selection = dev.raw["source_bundle"][name]
    cp.require(selection["primary"] == spec["primary"] and spec["controls"] == [selection["control"]],
               "unexpected standalone control")
    audit = bundle_audit.audit(dev, name, trials, check=True)
    verify_pair(audit, trials)
    comparison = "comparison-"+"-".join(trials)+".json"
    inputs[comparison] = build.digest(base/comparison)
    cp.require(inputs[comparison] == spec["audit_sha256"], "changed build pair")
    profiles, inventories = [], []
    for trial in trials:
        folder = base/trial/checkpoint
        cp.checked_file(folder/"summary.json", spec["profiles"][trial])
        result = bundle_profile.run(dev, name, trial, checkpoint, check=True)
        cp.require(result["checkpoint_sha256"] == spec["summary_sha256"] and
                   result["artifacts"] == audit["runs"][trial]["artifacts"], "changed build inputs")
        inputs[trial+"/summary.json"] = build.digest(folder/"summary.json")
        profiles.append(result)
        with (folder/"objects.tsv").open() as stream:
            inventories.append(list(csv.DictReader(stream, delimiter="\t")))
    left, right = profiles
    cp.require(left["sources_sha256"] == right["sources_sha256"] == audit["inputs"]["sources.json"] and
               all(left["reports"][f] == right["reports"][f] for f in
                   ("functions.tsv", "locals.tsv", "nested.json", "repeated.json", "changes.tsv")),
               "standalone proofs differ")
    units = defaultdict(list)
    for a, b in zip(*inventories, strict=True):
        cp.require(a["source"] == b["source"] and a["object"] == b["object"], "unit order changed")
        units[a["source"]].append((a, b))
    with (base/trials[0]/checkpoint/"functions.tsv").open() as stream:
        found = select(csv.DictReader(stream, delimiter="\t"), units, current)
    digest = sha256(json.dumps(found, sort_keys=True).encode()).hexdigest()
    cp.require(found and digest == spec["locations_sha256"], "standalone selection changed")
    return found

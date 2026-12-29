"""Join pinned ARM syscall replays. Ordinary ambiguous rows remain ineligible."""
from hashlib import sha256
import json
import shlex

from . import corpus_delta, corpus_profile as cp, native, scout_syscalls


def selection(text):
    words = shlex.split(text)
    cp.require(words and len(words) % 2 == 0, "invalid syscall selection")
    flags = {"--source": [], "--exclude-symbol": []}
    for flag, value in zip(words[::2], words[1::2]):
        cp.require(flag in flags and value and value not in flags[flag], "invalid syscall selection item")
        flags[flag].append(value)
    cp.require(flags["--source"], "missing syscall sources")
    return dict(sources=sorted(flags["--source"]), exclude=sorted(flags["--exclude-symbol"]))


def index(report):
    names = report["registration"]["names"]
    cp.require(len(names) == report["registration"]["count"], "wrong syscall table length")
    items, slots = {}, set()
    for m in report["matches"]:
        name, alias, size = m["symbol"], m["alias"], m["size"]
        checks = m["checks"]
        kind = m["method"]
        final = checks["initial"] if kind == "direct" else checks["resolved"]
        pos = m["stock"]["offset"]
        cp.require(kind in ("direct", "locals", "alias-call")
                   and name.startswith("SyS_") and alias == "sys_"+name[4:]
                   and size == m["stock"]["size"] == m["linked"]["size"] > 0
                   and name not in items and len(m["slots"]) == 1
                   and m["slots"] == [i for i, target in enumerate(names) if target == alias]
                   and m["slots"][0] not in slots and m["source"] in report["sources"]
                   and name not in report["excluded_symbols"] and set(final) == {"stock", "linked"}
                   and all(v["status"] == "agree" and v["size"] == size for v in final.values()),
                   f"invalid syscall proof {name} at {pos}")
        items[name] = m
        slots.update(m["slots"])
    cp.require(len(items) == report["agreements"] == len({m["stock"]["offset"] for m in items.values()}),
               "reused syscall address")
    return items


def paired(reports):
    cp.require(len(reports) == 2, "need two syscall builds")
    a, b = reports
    cp.require(a["control"] != b["control"] and all(a[k] == b[k] for k in
               ("run", "checkpoint", "sources", "excluded_symbols"))
               and all(a["registration"][k] == b["registration"][k] for k in ("stock", "names"))
               and all(a["inputs"][k] == b["inputs"][k] for k in ("summary", "stock", "inventory"))
               and all(a["inputs"][k] != b["inputs"][k] for k in ("manifest", "vmlinux", "image")),
               "incompatible syscall controls")
    left, right = map(index, reports)
    result = {}
    for name in sorted(left.keys() & right.keys()):
        x, y = left[name], right[name]
        if (any(x[k] != y[k] for k in ("alias", "stock", "slots", "source", "arity", "line", "method"))
                or any(x["unit"][k] != y["unit"][k] for k in ("source_sha256", "object"))):
            continue
        result[name] = dict(stock=x["stock"], source=x["source"], alias=x["alias"], slot=x["slots"][0])
    # A local call can only use independently proven targets retained in the intersection.
    for name in list(result):
        if left[name]["method"] != "alias-call":
            continue
        calls = left[name]["checks"]["calls"]
        if (not calls or calls != right[name]["checks"]["calls"] or any(
                c["target"] not in result or left[c["target"]]["method"] == "alias-call"
                or result[c["target"]]["source"] != result[name]["source"] for c in calls)):
            del result[name]
    cp.require(result, "no common syscall proofs")
    return result


def replay(dev, spec, inputs, attachments):
    path = native.relative(spec["selection"])
    cp.checked_file(dev.root/path, spec["selection_sha256"])
    flags = selection((dev.root/path).read_text())
    reports = []
    for trial in spec["controls"]:
        report = scout_syscalls.run(dev, spec["primary"], trial, checkpoint=spec["checkpoint"], **flags)
        filename = f"syscalls-{trial}.json"
        attachments[filename] = json.dumps(report, sort_keys=True, indent=2)+"\n"
        inputs[filename] = sha256(attachments[filename].encode()).hexdigest()
        reports.append(report)
    return paired(reports)


def check_row(row, name, m):
    cp.require(row["status"] == row["object_status"] == "ambiguous"
               and row["symbol"] == name and name.startswith("SyS_")
               and row["aliases"] == m["alias"] == "sys_"+name[4:]
               and (row["scope"], row["image"], row["section"]) == ("builtin", "kernel", "kallsyms")
               and int(row["offset"]) == m["offset"] and int(row["size"]) == m["size"] > 0
               and not row["source"] and not row["evidence"] and m["source"] and m["slot"] >= 0,
               "wrong syscall alias identity")


def queue(base, calls, label):
    rows = []
    for name, m in calls.items():
        row = base["builtin", "kernel", "kallsyms", str(m["offset"])]
        check_row(row, name, m)
        rows.append(dict(**{k: row[k] for k in corpus_delta.IDENTITY}, prior="ambiguous",
                         review="candidate", reports=label))
    return rows


def merge(image, calls, label):
    verified = []
    for name, m in calls.items():
        row = image.validate(name, m)
        check_row(row, name, m)
        cp.require(all(image.addresses.get(n) == {image.origin+m["offset"]}
                       for n in (name, m["alias"])), "nonunique stock syscall")
        verified.append((row, m["source"]))
    for row, source in verified:
        row.update(status="linked-verified", source=source, evidence=label)

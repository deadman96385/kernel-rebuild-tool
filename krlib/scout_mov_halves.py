"""Verify redundant ARM MOVW relocations against complete, independently bound address pairs."""
from collections import ChainMap, Counter, defaultdict
import json
import re
import struct

from . import corpus_locals, corpus_profile as cp, driver
from .scout_callback_users import SIDES, digest, load_control, read_unit, targets


def sensitive(name):
    return re.search(r"crypt|secure|security|mitigat|stack_chk|auth|qsee|trustzone|keyctl|keyring|"
                     r"(?:^|[/_])(?:tz|aes|sha\d*|md5|selinux|ptrace|bpf|cred)(?:$|[/_.])", name, re.I)


def plan(body):
    """Keep every MOVT and the last matching MOVW before it in the ordinary comparator."""
    code, refs = body
    pending, pairs, extra, seen = {}, defaultdict(list), defaultdict(list), set()
    for (pos, kind), values in sorted(refs.items()):
        if pos < 0 or pos % 4 or pos+4 > len(code) or pos in seen or len(values) != 1:
            return
        seen.add(pos)
        if kind not in (43, 44):
            continue
        word, = struct.unpack_from("<I", code, pos)
        reg = word >> 12 & 15
        if (reg == 15 or word >> 28 == 15 or
                word & 0x0fff0fff != (0x03000000 if kind == 43 else 0x03400000)):
            return
        target, = values
        previous = pending.pop(reg, None)
        if kind == 43:
            if previous:
                extra[previous[0], reg].append(previous[1])
            pending[reg] = target, pos
        elif not previous or previous[0] != target:
            return
        else:
            pairs[target, reg].append((previous[1], pos))
    for reg, (target, pos) in pending.items():
        extra[target, reg].append(pos)
    if not extra or not extra.keys() <= pairs.keys():
        return
    result = []
    for key, lows in extra.items():
        target, register = key
        # Do not infer execution paths through predicated instructions.
        if any(code[p+3] >> 4 != 14 for p in [*lows, *(i for pair in pairs[key] for i in pair)]):
            return
        result.append((target, register, lows, pairs[key]))
    return result


def address(im, target, bounds):
    """The caller supplies no address bits. Reject duplicate strings, aliases and addends."""
    if len(target) == 3 and target[0] == "external" and target[2] == 0:
        name = target[1]
        sites = im.addresses.get(name, ())
        if name and not sensitive(name) and name in im.bases and len(sites) == 1:
            return next(iter(sites))
    if len(target) == 2 and target[0] == "string" and bounds:
        text = target[1]
        lo, hi = (v-im.origin for v in bounds)
        if not text or b"\0" in text or not 0 <= lo < hi <= len(im.data):
            return
        literal = text+b"\0"
        first = im.data.find(literal, lo, hi)
        if first >= 0 and im.data.find(literal, first+1, hi) < 0:
            return im.origin+first


def instruction(code, pos, imm):
    """Encode just the immediate of the original, validated instruction."""
    word, = struct.unpack_from("<I", code, pos)
    return word | (imm & 4095) | ((imm >> 12 & 15) << 16)


def negatives(im, span, trial, addresses, checks):
    """Individually alter each extra low word, then both halves of a canonical reference."""
    code, refs = trial
    token = "\0mov-halves-negative"
    if token in addresses:
        return
    count = 0
    for item in checks:
        for pos in item["extra"]:
            changed = bytearray(code)
            changed[pos] ^= 1
            bad = driver.compare_body(im.data, im.origin, span, (bytes(changed), refs), addresses)
            if bad.get("status") != "code-diff" or bad.get("offset") != pos:
                return
            count += 1
        low, high = item["pairs"][0]
        private = dict(refs)
        private[low, 43] = private[high, 44] = (("external", token, 0),)
        for bit in (1, 1 << 16):
            wrong = addresses.new_child({token: {item["address"] ^ bit}})
            bad = driver.compare_body(im.data, im.origin, span, (code, private), wrong)
            if bad.get("status") != "target-diff" or bad.get("target") != token or bad.get("offset") != high:
                return
            count += 1
    return count


def verify(name, body, images, ordinary, regions):
    """Only extra low halves are materialized. All paired references remain mandatory."""
    if sensitive(name) or len(images) != 2:
        return
    bases, private, details = ordinary
    original, used = corpus_locals.rewrite(body, bases)
    groups = plan(original)
    if not groups:
        return
    names = {bases[k][0] for k in used}
    external = {v[0][1] for v in body[1].values() if v[0][0] in ("external", "function")}
    if len(names) != len(used):
        return
    result = {}
    for tag, im in zip(SIDES, images):
        scoped = {k: private[tag][k] for k in names if k in private[tag]}
        if (external.intersection(scoped)
                or any(len(v) != 1 or (k in im.addresses and im.addresses[k] != v) for k, v in scoped.items())):
            return
        addresses = ChainMap(scoped, im.addresses)
        if im.compare(name, original, addresses) != "unresolved":
            return
        span = im.spans[name]
        start = span["offset"]
        if (start % 4 or span["size"] != len(body[0]) or not span["size"] or span["size"] % 4
                or not 0 <= start < start+span["size"] <= len(im.data)):
            return
        code, refs = bytearray(original[0]), dict(original[1])
        checks, required = [], Counter()
        for target, reg, extra, pairs in groups:
            addr = address(im, target, regions.get(".rodata", {}).get(tag))
            if addr is None or not 0 < addr < 1 << 32:
                return
            label = repr(target[1]) if target[0] == "string" else target[1]
            if label in scoped:
                return
            required[label] += len(pairs)
            lows = [*extra, *(lo for lo, _ in pairs)]
            highs = [hi for _, hi in pairs]
            # Check every word independently, including the retained references.
            for sites, value in ((lows, addr), (highs, addr >> 16)):
                for pos in sites:
                    expected = instruction(original[0], pos, value)
                    actual, = struct.unpack_from("<I", im.data, start+pos)
                    if actual != expected:
                        return
            for pos in extra:
                struct.pack_into("<I", code, pos, instruction(original[0], pos, addr))
                del refs[pos, 43]
            checks.append(dict(target=label, kind=target[0], register=reg, address=addr, extra=extra, pairs=pairs))
        trial = bytes(code), refs
        checked = driver.compare_body(im.data, im.origin, span, trial, addresses)
        if (checked["status"] != "agree" or required-Counter(checked["checked_targets"])
                or not names.issubset(checked["checked_targets"])):
            return
        count = negatives(im, span, trial, addresses, checks)
        if not count:
            return
        result[tag] = dict(span, checks=checks, checked_targets=checked["checked_targets"], substitutions=count)
    result["locals"] = [dict(location=k, name=bases[k][0], proof=details.get(k)) for k in sorted(used)]
    return result


def inspect(unit, rows, tree, out, images, regions, layout, literals):
    path, _, entries, _, bodies = read_unit(unit, tree, out)
    jobs, needed = {}, set()
    for row in rows:
        name = row["symbol"]
        choices = bodies[name]
        if (len(choices) != 1 or not choices[0] or name in jobs
                or images[0].spans.get(name, {}).get("offset") != int(row["offset"])
                or any(im.spans.get(name, {}).get("size") != int(row["size"]) for im in images)):
            continue
        jobs[name] = choices[0]
        needed.update(targets(choices[0]))
    ordinary = corpus_locals.resolve(path, entries, needed, *images, [im.bases for im in images],
                                     regions, layout, function_literals=literals)
    for name, body in jobs.items():
        yield name, verify(name, body, images, ordinary, regions)


def fingerprint(matches):
    identities = sorted((m["source"], name, m["stock"]["offset"], m["stock"]["size"],
                         m["stock"]["sha256"], m["stock"]["checks"]) for name, m in matches.items())
    return digest(json.dumps(identities, sort_keys=True).encode())


def run(dev, spec, control):
    primary, checkpoint = spec["primary"], spec["checkpoint"]
    selected = set(spec["symbols"])
    cp.require(selected and len(selected) == len(spec["symbols"])
               and not any(sensitive(n) for n in [*selected, *spec["sources"]]),
               "invalid MOV selection")
    pins, units, jobs, context = load_control(dev, primary, checkpoint, control, spec["sources"])
    cp.require(pins["summary"] == spec["summary_sha256"], "changed MOV checkpoint")
    matches, seen = {}, set()
    for source, rows in sorted(jobs.items()):
        chosen = [r for r in rows if r["symbol"] in selected]
        if not chosen:
            continue
        for name, result in inspect(units[source], chosen, **context):
            cp.require(name not in seen, "duplicate MOV caller")
            seen.add(name)
            if result:
                matches[name] = dict(source=source, **result)
    return dict(primary=primary, checkpoint=checkpoint, control=control, inputs=pins, units=units,
                matches=matches, fingerprint=fingerprint(matches), unresolved=sorted(selected-matches.keys()),
                bytes=sum(m["stock"]["size"] for m in matches.values()),
                extra=sum(len(c["extra"]) for m in matches.values() for c in m["stock"]["checks"]),
                substitutions=sum(m[tag]["substitutions"] for m in matches.values() for tag in SIDES))


def paired(reports, expected):
    cp.require(len(reports) == 2, "need two MOV controls")
    a, b = reports
    cp.require(a["control"] != b["control"]
               and all(a[k] == b[k] for k in ("primary", "checkpoint"))
               and all(a["inputs"][k] == b["inputs"][k] for k in ("stock", "summary", "inventory"))
               and all(a["inputs"][k] != b["inputs"][k] for k in ("manifest", "vmlinux", "image", "objects"))
               and a["matches"] and a["matches"].keys() == b["matches"].keys()
               and all(fingerprint(r["matches"]) == r["fingerprint"] == expected for r in reports),
               "different or incomplete MOV proofs")
    results, seen = {}, set()
    for name, x in sorted(a["matches"].items()):
        y = b["matches"][name]
        source, span = x["source"], x["stock"]
        first, second = (r["units"][source] for r in reports)
        cp.require(y["source"] == source and y["stock"] == span and span["offset"] not in seen
                   and all(first[k] == second[k] for k in ("source", "object", "source_sha256"))
                   and first["source"] == source and span["checks"]
                   and all(first[k] != second[k] for k in ("object_sha256", "command_sha256")),
                   f"independent MOV controls disagree on {name}")
        seen.add(span["offset"])
        results[name] = dict(source=source, stock=span)
    return results


def replay(dev, spec, inputs, attachments):
    reports = []
    for control in spec["controls"]:
        report = run(dev, spec, control)
        filename = f"mov-halves-{control}.json"
        attachments[filename] = json.dumps(report, sort_keys=True, indent=2)+"\n"
        inputs[filename] = digest(attachments[filename].encode())
        reports.append(report)
    return paired(reports, spec["fingerprint"])

"""Screen individual C definitions from pinned donors against the same stock selection."""
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import re

from . import build, builtins, link_audit, source_adapt, stock
from .config import ConfigError
from .elfmod import Module
from .source_port import ident


def mask(data):
    """Keep token positions and line breaks stable around comments and literals."""
    return source_adapt._NONCODE.sub(lambda m: re.sub(rb"[^\n]", b" ", m[0]), data)


def closing(clean, start):
    depth = 0
    for token in re.finditer(rb"[{}]", clean[start:]):
        depth += 1 if token[0] == b"{" else -1
        if not depth:
            return start+token.end()
    raise ConfigError("unterminated C body")


def definition(data, name):
    """Support conventional top-level function definitions with simple prototypes."""
    clean = mask(data)
    pattern = (rb"^[A-Za-z_][\w \t*]*[ \t*]"+ident(name)+
               rb"\s*\([\w\s,*]*\)\s*\{")
    hits = list(re.finditer(pattern, clean, re.M))
    if len(hits) != 1:
        raise ConfigError("missing or ambiguous definition")
    start = hits[0].end()-1
    end = closing(clean, start)
    # Permit complete disabled statements, never conditional declarations or braces.
    active = re.sub(rb"^[ \t]*#if[ \t]+0[ \t]*\n[^#{}]*?^[ \t]*#endif[ \t]*$",
                    b"", clean[start:end], flags=re.M)
    if re.search(rb"^[ \t]*#", active, re.M) or b"\\\n" in data[hits[0].start():end]:
        raise ConfigError("conditional or continued definition")
    return re.findall(rb"\w+|[^\s]", hits[0][0]), start, end


def retry_variant(body):
    """Move the counter update after the one early break, before the next statement."""
    clean = mask(body)
    loops = list(re.finditer(rb"\bwhile\s*\(\s*(\w+)(\+\+)\s*<\s*\d+\s*\)\s*\{", clean))
    if len(loops) != 1:
        return
    loop, = loops
    counter = rb"\b"+loop[1]+rb"\b"
    if not re.search(rb"\b(?:uint8_t|unsigned int|int|u8)\s+"+counter+rb"\s*=\s*0\s*;", clean[:loop.start()]):
        return
    end = closing(clean, loop.end()-1)
    inside = clean[loop.end():end-1]
    first = re.match(rb"[^{}]*?\bif\s*\([^{};]*\)\s*\{[^{}]*?\bbreak\s*;\s*\}", inside)
    if (not first or re.search(counter, first[0]+clean[end:]) or
            re.search(rb"\b(?:for|while|do|continue|goto|switch)\b", inside) or
            len(re.findall(rb"\bbreak\b", inside)) != 1):
        return
    at = loop.end()+first.end()
    indent = re.match(rb"[ \t]*\n([ \t]+)(?=\w)", clean[at:])
    if not indent:
        return
    return (body[:loop.start(2)]+body[loop.end(2):at]+b"\n"+indent[1]+loop[1]+b"++;"+body[at:])


def read_first(body, limits):
    """Test a one-based attempt counter and a separate status check in a final do-loop."""
    clean = mask(body)
    if (re.search(rb"\b(?:pending|attempt|goto|continue|break|return)\b", clean)
            or len(re.findall(rb"\bdo\b", clean)) != 1):
        return
    match = re.search(
        rb"(?m)^([ \t]+)(\w+)\+\+;\s*}\s*while\s*\(\s*"
        rb"\((\w+\[\d+\]\s*!=\s*[\w]+\s*\|\|\s*\w+\[\d+\]\s*!=\s*[\w]+)\)"
        rb"\s*&&\s*\2\s*<\s*(\w+)\s*\);\s*}$", clean)
    if not match:
        return
    indent, counter, status, limit = match.groups()
    if not 1 <= limits.get(limit, 0) <= 255:
        return
    decl = re.search(rb"(?m)^([ \t]+)(uint8_t|u8) "+counter+rb" = 0;", clean)
    if not decl or decl.end() >= match.start():
        return
    loop = re.search(rb"\bdo\s*\{", clean[decl.end():match.start()])
    if not loop or closing(clean, decl.end()+loop.end()-1) != clean.index(b"}", match.start())+1:
        return
    # A diagnostic may print the zero-based retry count as its last argument.
    # Do not rewrite a counter that is referenced elsewhere in the loop.
    prefix = body[decl.end():match.start()]
    seen = list(re.finditer(rb"\b"+counter+rb"\b", clean[decl.end():match.start()]))
    if seen:
        if (len(seen) != 1 or not re.search(rb'\b[A-Z_]+\(\s*"(?:\\.|[^"\\])*"[^;{}]*,\s*'+
                                           counter+rb"\s*\);\s*$", prefix)):
            return
        prefix = prefix[:seen[0].start()]+b"attempt - 1"+prefix[seen[0].end():]
    return (body[:decl.start()]+decl[1]+decl[2]+b" attempt = 1;\n"+decl[1]+b"bool pending;"+prefix+
            indent+b"pending = "+re.sub(rb"\s+", b" ", status)+b";\n"+decl[1]+
            b"} while (attempt++ < "+limit+b" && pending);\n}")


def retry_readback(body, limits):
    """Compare two local byte arrays before advancing a bounded one-based counter."""
    clean = mask(body)
    if (not limits or re.search(rb"\b(?:goto|continue|break|return)\b", clean)
            or len(re.findall(rb"\bdo\b", clean)) != 1):
        return
    decl = re.search(rb"(?m)^([ \t]+)(?:uint8_t|u8)\s+(\w+)\s*=\s*(0);\s*do\s*{", clean)
    if not decl:
        return
    indent, counter, _ = decl.groups()
    tail = re.search(rb"(?m)^[ \t]*"+counter+rb"\+\+;\s*}\s*while\s*\(\s*\(([^;{}]+)\)"
                     rb"\s*&&\s*"+counter+rb"\s*<\s*(\w+)\s*\);\s*}\s*\Z", clean)
    if (not tail or not 1 <= limits.get(tail[2], 0) <= 255 or tail.start() <= decl.end()
            or body[decl.start():decl.end()] != decl[0] or body[tail.start():] != tail[0]
            or closing(clean, decl.end()-1) != clean.index(b"}", tail.start())+1
            or len(re.findall(rb"\b"+counter+rb"\b", clean)) != 3):
        return
    pairs = [re.fullmatch(rb"(\w+)\[(\d+)\]\s*!=\s*(\w+)\[\2\]", term.strip())
             for term in tail[1].split(b"||")]
    if not 2 <= len(pairs) <= 8 or not all(pairs):
        return
    left, right = pairs[0][1], pairs[0][3]
    if (left == right or any((m[1], m[3]) != (left, right) for m in pairs)
            or [m[2] for m in pairs] != [str(i).encode() for i in reversed(range(len(pairs)))]):
        return
    for name in (left, right):
        if not re.search(rb"(?m)^[ \t]*(?:uint8_t|u8)\s+"+name+rb"\[\w+\]\s*;", clean[:decl.start()]):
            return
    # All comparisons preserve the original short-circuit order. The counter
    # is local, never observed in the loop, and never incremented at the limit.
    compare = (b" &&\n"+indent*3).join(m[0].replace(b"!=", b"==") for m in pairs)
    return (body[:decl.start(3)]+b"1;\n\n"+indent+b"for (;; "+counter+b"++) {"+
            body[decl.end():tail.start()]+indent*2+b"if ("+compare+b")\n"+indent*3+b"break;\n"+
            indent*2+b"if ("+counter+b" >= "+tail[2]+b")\n"+indent*3+b"break;\n"+indent+b"}\n}")


def ordered_bytes(signature, body):
    """Try explicit byte stores for a width-dispatched little-endian serializer."""
    sig = b" ".join(signature)
    proto = re.fullmatch(rb"(?:static )?void \w+ \( (?:uint32_t|u32) (\w+) , (?:uint8_t|u8) "
                         rb"\* (\w+) , int (\w+) \) {", sig)
    if not proto:
        return
    value, buf, width = proto.groups()
    clean = mask(body)
    # Bind every store and its order, leaving diagnostics and comments intact.
    pos = re.match(rb"{\s*switch\s*\(\s*"+width+rb"\s*\)\s*{", clean)
    if not pos:
        return
    at, edits = pos.end(), []
    for size in (1, 2, 4):
        case = re.compile(rb"\s*case\s+"+str(size).encode()+rb"\s*:").match(clean, at)
        if not case:
            return
        at = case.end()
        for i in range(size):
            target = buf+b"["+str(i).encode()+b"]"
            store = re.compile(rb"\s*("+re.escape(target)+rb")\s*=\s*([^;]+);").match(clean, at)
            if not store or clean[store.start(1):store.end()] != body[store.start(1):store.end()]:
                return
            expr = re.sub(rb"\s+", b"", store[2])
            shifted = value if not i else b"("+value+b">>"+str(8*i).encode()+b")"
            if expr != shifted+b"%0x100" and not (i == 0 and expr == value or
                                                  i == 3 and expr == value+b"/0x1000000"):
                return
            edits.append((store.start(1), store.end(), b"WRITE_ONCE("+target+b", "+store[2]+b");"))
            at = store.end()
        stop = re.compile(rb"\s*break;").match(clean, at)
        if not stop:
            return
        at = stop.end()
    if not re.fullmatch(rb"\s*default\s*:[^{}]*}\s*}\s*", clean[at:]) or re.search(rb"\b"+buf+rb"\b", clean[at:]):
        return
    for start, end, replacement in reversed(edits):
        body = body[:start]+replacement+body[end:]
    return body


def member_type(header, record, field):
    """Check the spelling of a direct struct pointer field in the two headers."""
    text = mask(header)
    starts = list(re.finditer(rb"^struct\s+"+ident(record)+rb"\s*\{", text, re.M))
    if len(starts) != 1:
        raise ConfigError("missing or ambiguous record declaration")
    pos = starts[0].end()
    block = text[pos:closing(text, pos-1)-1]
    members = list(re.finditer(rb"^[ \t]*struct\s+(\w+)\s*\*\s*"+field+rb"\s*;", block, re.M))
    if (len(members) != 1 or
            block[:members[0].start()].count(b"{") != block[:members[0].start()].count(b"}")):
        raise ConfigError("missing or ambiguous direct pointer member")
    return members[0][1]


def aliases(spec, files, read):
    """Map equal integer literals and named pointer members in pinned headers."""
    mapping = {}
    for row in spec.get("constants", []):
        name, local = ident(row["from"]), ident(row["to"])
        def value(header, macro):
            pattern = rb"^[ \t]*#define[ \t]+"+macro+rb"[ \t]+(-?(?:0x[\da-fA-F]+|\d+))[ \t]*$"
            found = re.findall(pattern, mask(header), re.M)
            if len(found) != 1:
                raise ConfigError("missing or ambiguous integer constant")
            return found[0]
        if (name in mapping or row["header"] not in files or
                value(read(spec["donor"], row["path"]), name) != value(files[row["header"]], local)):
            raise ConfigError("donor integer constant differs")
        mapping[name] = local
    for row in spec.get("members", []):
        name, local = ident(row["from"]), ident(row["to"])
        record = row["record"]
        if (name in mapping or row["header"] not in files or
                member_type(read(spec["donor"], row["path"]), record, name) !=
                member_type(files[row["header"]], record, local)):
            raise ConfigError("donor pointer member type differs")
        mapping[name] = (local, record)
    return mapping


def candidates(left, right, name, mapping, limits=None):
    signature, a, b = definition(left, name)
    local = {}
    if edited := retry_readback(left[a:b], limits):
        local["retry_readback"] = (a, b, edited)
    if right is None:
        if edited := read_first(left[a:b], limits or {}):
            local["read_first"] = (a, b, edited)
        if edited := ordered_bytes(signature, left[a:b]):
            local["ordered_bytes"] = (a, b, edited)
        return local
    other, i, j = definition(right, name)
    if signature != other:
        raise ConfigError("different signature")
    body = right[i:j]
    clean = mask(body)
    for match in reversed(list(re.finditer(rb"\b[A-Za-z_]\w*\b", clean))):
        if match[0] in mapping:
            replacement = mapping[match[0]]
            if isinstance(replacement, tuple):
                if not clean[:match.start()].rstrip().endswith((b"->", b".")):
                    raise ConfigError("member name used outside a field access")
                replacement = replacement[0]
            body = body[:match.start()]+replacement+body[match.end():]
    options = {"direct": body}
    if moved := retry_variant(body):
        options["after_break"] = moved
    local.update({key: (a, b, text) for key, text in options.items() if text != left[a:b]})
    return local


def prepare(files, specs, read):
    """Apply reviewed choices after the ordinary port, retaining the control for replay."""
    original, plans = files.copy(), []
    taken = set()
    for spec in specs:
        src = spec["file"]
        if src not in files or not src.endswith(".c") or src in taken:
            raise ConfigError("expected one donor scan per existing C unit")
        taken.add(src)
        limits = {}
        if spec.get("local"):
            if any(key in spec for key in ("donor", "path", "members", "constants")):
                raise ConfigError("local trials use only the current C unit and headers")
            donor = None
        else:
            donor = read(spec["donor"], spec["path"])
        for limit, header in spec.get("limits", {}).items():
            label = ident(limit)
            values = re.findall(rb"^[ \t]*#define[ \t]+"+label+rb"[ \t]+([1-9]\d*)[ \t]*$",
                                mask(original.get(header, b"")), re.M)
            if len(values) != 1 or not 1 <= int(values[0]) <= 255:
                raise ConfigError(f"unverified retry limit {limit}")
            limits[label] = int(values[0])
        mapping = aliases(spec, original, read)
        edits = []
        for name, choice in spec.get("accept", {}).items():
            options = candidates(original[src], donor, name, mapping, limits)
            if choice not in options:
                raise ConfigError(f"unavailable function variant {src}/{name}/{choice}")
            edits.append(options[choice])
        last = len(original[src])
        for start, end, body in sorted(edits, reverse=True):
            if end > last:
                raise ConfigError("overlapping function replacements")
            files[src] = files[src][:start]+body+files[src][end:]
            last = start
        plans.append((spec, donor, mapping, limits))
    return original, plans


def verify_choices(before, after, choices, trials):
    """A standalone agreement, full rebuild and preservation of earlier results are required."""
    gained = source_adapt.improvements(before, after)
    covered = set(choices)
    for name, (src, variant) in choices.items():
        trial = trials[src][name].get("variants", {}).get(variant, {})
        if (trial.get("comparison", {}).get("status") != "agree" or
                after["functions"][name]["sources"] != [src] or
                trial["comparison"] != after["units"][src]["functions"][name]):
            raise ConfigError(f"function did not reproduce separately and together: {name}")
        for caller, comparison in trial.get("inline_callers", {}).items():
            if (caller in covered or comparison.get("status") != "agree" or
                    after["functions"].get(caller, {}).get("sources") != [src] or
                    after["units"][src]["functions"][caller] != comparison):
                raise ConfigError(f"inlined variant did not reproduce in {caller}")
            covered.add(caller)
    if covered != set(gained):
        raise ConfigError(f"unexpected donor function changes: {gained}")
    return gained


def screen(dev, cfg, tc, scratch, control, final):
    """Try each open definition independently. Only the reviewed set enters the main build."""
    from . import source_trial
    files, plans = control
    base = scratch/"donor-control"
    objects, headers, _ = source_trial.compile_sources(base, files, tc)
    before = source_trial.compare(dev, cfg, files, objects)
    source_trial.preserve(before, final)
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, table = builtins.symbol_table(data)
    addresses = defaultdict(set)
    for off, _, name in table:
        addresses[name].add(origin+off)
    trials, choices, jobs = {}, {}, []
    for spec, donor, mapping, limits in plans:
        src = spec["file"]
        trials[src] = {}
        for name, row in sorted(before["functions"].items()):
            if row["sources"] != [src] or row["status"] == "agree" or "offset" not in row["stock"]:
                continue
            entry = trials[src][name] = dict(previous=before["units"][src]["functions"][name])
            try:
                options = candidates(files[src], donor, name, mapping, limits)
            except ConfigError as exc:
                entry["skipped"] = str(exc)
                continue
            if not options:
                entry["skipped"] = "no supported local variant" if donor is None else "unchanged"
                continue
            entry["variants"] = {}
            for key, edit in options.items():
                jobs.append((len(jobs), src, name, key, edit))
        for name, choice in spec.get("accept", {}).items():
            if name not in trials[src] or name in choices:
                raise ConfigError(f"expected a unique open donor target: {name}")
            choices[name] = src, choice

    def measure(task):
        index, src, name, key, (i, j, body) = task
        subset = {f: text for f, text in files.items() if f.endswith(".h")}
        subset[src] = files[src][:i]+body+files[src][j:]
        result = dict(body_sha256=sha256(body).hexdigest())
        try:
            objs, deps, _ = source_trial.compile_sources(scratch/f"donor-{index}", subset, tc)
        except ConfigError as exc:
            if not str(exc).startswith(src+" failed to compile\n"):
                raise
            result["comparison"] = dict(status="compile-error")
            return result
        if deps.items()-headers.items():
            raise ConfigError(f"donor variant introduces a new dependency: {name}")
        result["object_sha256"] = build.digest(objs[src])
        functions = Module(objs[src], named_arm_calls=True).bodies()
        matches = [v for (_, n), v in functions.items() if n == name]
        expected = before["functions"][name]["stock"]["size"]
        if len(matches) != 1 or not matches[0]:
            row = dict(status="unresolved")
        elif len(matches[0][0]) != expected:
            row = dict(status="size-diff", stock=expected, trial=len(matches[0][0]))
        else:
            unit = link_audit.imported_functions(data, origin, addresses, table, objs, check_bss=True)[src]
            row = unit["functions"][name]
            if row["status"] == "agree" and cfg.get("trace_inline"):
                traced, includes, remarks = source_trial.compile_sources(
                    scratch/f"donor-inline-{index}", subset, dict(tc, flags=tc["flags"]+["-Rpass=inline"]))
                if deps != includes or build.digest(traced[src]) != result["object_sha256"]:
                    raise ConfigError("isolated inline trace changed the object or headers")
                sites = source_trial.inline_sites(remarks, before["functions"])
                callers = {s["caller"] for s in sites if s["unit"] == src and s["callee"] == name
                           and s["enclosing_status"] not in ("agree", "unattributed")}
                result["inline_callers"] = {n: unit["functions"][n] for n in sorted(callers)
                                            if unit["functions"].get(n, {}).get("status") == "agree"}
                if result["inline_callers"] and choices.get(name) == (src, key):
                    combined = (scratch/"first"/src).with_suffix(".o")
                    if build.digest(combined) != result["object_sha256"]:
                        raise ConfigError(f"inline agreement requires the same combined object: {name}")
        result["comparison"] = row
        return result

    with ThreadPoolExecutor(max_workers=4) as pool:
        for (_, src, name, key, _), result in zip(jobs, pool.map(measure, jobs)):
            trials[src][name]["variants"][key] = result
    gained = verify_choices(before, final, choices, trials)
    return dict(counts=before["counts"], artifacts=source_trial.inventory(base),
                trials=trials, gained=gained, attempted=len(jobs))

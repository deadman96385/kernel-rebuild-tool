"""Decode 32-bit power_supply_desc records and bounded A32 property switches."""
from collections import defaultdict
import re
import struct

from . import arm_callbacks, driver


HEADER = """struct power_supply;
union power_supply_propval { int intval; };
extern void *power_supply_get_drvdata(struct power_supply *);
"""


def identifier(text):
    return bool(re.fullmatch(r"[A-Za-z_]\w*", text or "", re.ASCII))


class Image:
    def __init__(self, data, origin, table):
        self.data, self.origin = data, origin
        self.symbols = {}
        self.names = {}
        for (start, kind, name), (end, _, _) in zip(table, table[1:]):
            if name in self.symbols:
                self.symbols[name] = None
            else:
                self.symbols[name] = (start, end, kind)
            addr = start+origin
            self.names[addr] = name if addr not in self.names else None

    def symbol(self, addr):
        name = self.names.get(addr)
        if self.symbols.get(name) and identifier(name):
            return name

    def addr(self, name):
        item = self.symbols.get(name)
        if item is not None and self.symbol(item[0]+self.origin) == name:
            return item[0]+self.origin

    def blob(self, name):
        item = self.symbols.get(name)
        if item and item[2] in "rRdD" and 0 <= item[0] < item[1] <= len(self.data):
            return self.data[item[0]:item[1]]
        return b""

    def string(self, addr):
        return driver.literal(self.data, addr-self.origin)

    def integer_parameter(self, state):
        """Prove a unique built-in ARM kernel_param binding to an observed int."""
        item = self.symbols.get(state)
        start = self.symbols.get("__start___param")
        stop = self.symbols.get("__stop___param")
        if (not item or item[2] not in "bB" or item[1]-item[0] != 4 or not self.addr(state)
                or not start or not stop or not 0 <= start[0] < stop[0] <= len(self.data)
                or start[0] % 4 or (stop[0]-start[0]) % 20):
            return
        matches = []
        for pos in range(start[0], stop[0], 20):
            record = struct.unpack_from("<IIIHbBI", self.data, pos)
            if record[-1] == self.origin+item[0]:
                matches.append((pos, record))
        if len(matches) != 1:
            return
        pos, (ptr, module, ops, mode, level, flags, _) = matches[0]
        key = self.symbol(pos+self.origin)
        full = self.string(ptr)
        prefix, _, name = (full or "").partition(".")
        if (module or level != -1 or flags or mode not in (0o444, 0o644, 0o600, 0o400)
                or not identifier(prefix) or not identifier(name) or key != "__param_"+name
                or self.symbol(ops) != "param_ops_int" or len(self.blob(key)) != 20
                or self.symbol(ptr) != "__param_str_"+name
                or not self.blob("__param_str_"+name).startswith(full.encode("ascii")+b"\0")):
            return
        return dict(module=prefix, name=name, symbol=key, string="__param_str_"+name,
                    state=state, mode=mode, ops="param_ops_int")

    def descriptor(self, owner, callback):
        raw = self.blob(owner)
        if len(raw) != 44:
            return None
        title, kind, props, count, get, *extra = struct.unpack("<11I", raw)
        pname = self.symbol(props)
        values = self.blob(pname)
        if (not self.string(title) or self.addr(callback) != get or any(extra)
                or not 1 <= count <= 256 or len(values) != count*4):
            return None
        ids = list(struct.unpack(f"<{count}I", values))
        attrs = self.blob("power_supply_attrs")
        if len(set(ids)) != count or max(ids) >= len(attrs)//16:
            return None
        properties = []
        for prop in ids:
            key, mode, show, store = struct.unpack_from("<4I", attrs, prop*16)
            attr = self.string(key)
            if (not identifier(attr) or self.symbol(show) != "power_supply_show_property"
                    or self.symbol(store) != "power_supply_store_property"):
                return None
            properties.append(dict(id=prop, name=attr))
        return dict(owner=owner, supply=self.string(title), supply_type=kind, array=pname, properties=properties)


def _value(text, prefix):
    if text.startswith(prefix) and re.fullmatch(r"0x[a-f0-9]+|\d+", text[len(prefix):]):
        return int(text[len(prefix):], 0)


def _load(text, prefix):
    match = re.fullmatch(re.escape(prefix)+r"\[r0(?:, #(0x[0-9a-f]+|\d+))?\]", text)
    if match:
        off = int(match[1] or "0", 0)
        if off % 4 == 0:
            return off


def _case(path, predefined):
    """Lift an entire path, including any shared store/return, to a typed expression."""
    if path == ["mov r0, #0", "pop"]:
        return dict(op="unchanged")
    if path[-3:] == ["str r0, [r4]", "mov r0, #0", "pop"]:
        body = path[:-3]
        if not body and predefined:
            return predefined
        if len(body) == 1:
            for prefix in ("mov r0, #", "movw r0, #"):
                value = _value(body[0], prefix)
                if value is not None:
                    return dict(op="constant", value=value)
            off = _load(body[0], "ldr r0, ")
            if off is not None:
                return dict(op="field", offset=off)
        if len(body) == 3 and body[2] == "mul r0, r0, r1":
            off = _load(body[0], "ldr r0, ")
            scale = _value(body[1], "mov r1, #")
            if off is not None and scale:
                return dict(op="multiply", offset=off, scale=scale)
    if path[-3:] == ["mov r0, #0", "str r1, [r4]", "pop"] and len(path) == 7:
        if path[1:4] == ["mov r1, #0", "cmp r0, #0", "movwgt r1, #1"]:
            off = _load(path[0], "ldr r0, ")
            if off is not None:
                return dict(op="positive", offset=off)
        offset = _load(path[3], "ldrne r1, ")
        test = _load(path[0], "ldr r2, ")
        override = _value(path[1], "mov r1, #")
        threshold = _value(path[2], "cmp r2, #")
        if None not in (offset, test, override, threshold):
            return dict(op="override", offset=offset, test_offset=test, threshold=threshold, value=override)


def decode_switch(cs, image, span, descriptor):
    """Recognize an absolute PC-indexed table. Require every hole and the out-of-range edge."""
    if not 48 <= span.get("size", 0) <= 4096 or span["size"] % 4:
        return None
    pos, size = span["offset"], span["size"]
    raw = image.data[pos:pos+size]
    base = image.origin+pos
    head = []
    for ins in cs.disasm(raw, base, count=16):
        head.append(ins.mnemonic+" "+ins.op_str)
        if ins.mnemonic == "ldr" and ins.op_str.startswith("pc, "):
            break
    if len(head) not in (8, 13) or head[0] not in ("push {r4, r5, r7, lr}", "push {r4, r5, fp, lr}"):
        return None
    helper = image.addr("power_supply_get_drvdata")
    if helper is None or head[1:4] != ["mov r4, r2", "mov r5, r1", f"bl #{helper:#x}"]:
        return None
    stride, common = 1, None
    if len(head) == 8:
        if head[6:] != ["add r1, pc, #0", "ldr pc, [r1, r5, lsl #2]"]:
            return None
        limit = _value(head[4], "cmp r5, #")
        fallback = _value(head[5], "bhi #")
    else:
        # ROR followed by an unsigned upper bound rejects odd property IDs.
        if (head[4] != "ror r1, r5, #1" or head[8] != "add r2, pc, #0xc"
                or head[10:] != ["clz r0, r0", "lsr r0, r0, #5", "ldr pc, [r2, r1, lsl #2]"]):
            return None
        off = _load(head[7], "ldr r0, ")
        expected = _value(head[9], "sub r0, r0, #")
        if off is None or expected is None:
            return None
        common = dict(op="equal", offset=off, value=expected)
        limit = _value(head[5], "cmp r1, #")
        fallback = _value(head[6], "bhi #")
        stride = 2
    if limit is None or limit > 255 or fallback is None:
        return None
    start = 4*len(head)
    tail = start+4*(limit+1)
    if tail >= size:
        return None
    targets = [p-base for p, in struct.iter_unpack("<I", raw[start:tail])]
    instructions = {}
    for ins in cs.disasm(raw[tail:], base+tail):
        text = ins.mnemonic+" "+ins.op_str
        if text == head[0].replace("push", "pop").replace("lr}", "pc}"):
            text = "pop"
        instructions[ins.address-base] = text
    visited = set()
    cases = []
    for index, at in enumerate(targets+[fallback-base]):
        path, seen, writes = [], set(), []
        pc = at
        while True:
            if pc in seen or pc not in instructions or len(seen) > 24:
                return None
            seen.add(pc)
            text = instructions[pc]
            if text in ("str r0, [r4]", "str r1, [r4]"):
                writes.append(pc)
            jump = _value(text, "b #")
            if jump is not None:
                pc = jump-base
                continue
            path.append(text)
            if text == "pop":
                break
            pc += 4
        visited.update(seen)
        action = _case(path, common)
        if not action or (index > limit and action["op"] != "unchanged"):
            return None
        if action["op"] != "unchanged":
            if len(writes) != 1:
                return None
            cases.append(dict(id=index*stride, target=at, output_store=writes[0], **action))
    if visited != set(range(tail, size, 4)):
        return None
    names = {p["id"]: p["name"] for p in descriptor["properties"]}
    if {c["id"] for c in cases} != names.keys():
        return None
    for case in cases:
        case["name"] = names[case["id"]]
    return dict(rule="power-supply-switch", descriptor=descriptor, cases=cases, table_offset=start,
                targets=targets, stride=stride, default_offset=fallback-base, common=common)


def expression(case, field):
    op = case["op"]
    if op == "constant":
        return str(case["value"])
    if op == "equal":
        return "online"
    base = field(case["offset"])
    if op == "field":
        return base
    if op == "positive":
        return base+" > 0"
    if op == "multiply":
        return f"(int)((unsigned int){base} * {case['scale']}u)"
    if op == "override":
        return f"{field(case['test_offset'])} == {case['threshold']} ? {case['value']} : {base}"
    raise ValueError(op)


def emit_getter(name, row, field=None, tag=None):
    kernel = field is not None
    parameter = "enum power_supply_property" if kernel else "unsigned int"
    def access(offset):
        return f"*(const int *)(state + {offset:#x})"
    field = field or access
    ctype = f"struct {tag}" if kernel else "const unsigned char"
    lines = [f"{'static ' if kernel else ''}int {name}(struct power_supply *psy,",
             f"        {parameter} property, union power_supply_propval *out)", "{",
             f"    {ctype} *state = power_supply_get_drvdata(psy);"]
    if row["common"]:
        test = row["common"]
        expr = field(test["offset"])
        lines.append(f"    int online = {expr} == {test['value']};")
    # Preserve the separate store shared by computed predicates if the stock
    # control flow separates it from the common path for all other properties.
    predicates = {"positive", "override"}
    computed = {c["output_store"] for c in row["cases"] if c["op"] in predicates}
    other = {c["output_store"] for c in row["cases"] if c["op"] not in predicates}
    separate = len(computed) == len(other) == 1 and computed != other
    lines += ["", "    switch (property) {"]
    for c in row["cases"]:
        key = "POWER_SUPPLY_PROP_"+c["name"].upper() if kernel else str(c["id"])
        lines.append(f"    case {key}:" + ("" if kernel else " /* "+c["name"]+" */"))
        value = expression(c, field)
        statement = f"out->intval = {value};"
        if separate and c["output_store"] in computed:
            statement = (f"WRITE_ONCE(out->intval, {value});" if kernel else
                         f"*(volatile int *)&out->intval = {value};")
        lines.extend([f"        {statement}", "        break;"])
    lines += ["    default:", "        break;", "    }", "    return 0;", "}", ""]
    return "\n".join(lines)


def getters(cs, image, rows, hints, sources):
    found = 0
    for name, refs in hints.items():
        if name in sources or not identifier(name) or not 48 <= rows[name]["stock"].get("size", 0) <= 4096:
            continue
        owners = [r["symbol"] for r in refs if r["offset"] == 16 and identifier(r["symbol"])]
        if len(owners) != 1:
            continue
        descriptor = image.descriptor(owners[0], name)
        if descriptor:
            plan = decode_switch(cs, image, rows[name]["stock"], descriptor)
            if plan:
                rows[name].update(plan)
                sources[name] = emit_getter(name, plan)
                found += 1
    return HEADER if found else ""


WORK_HEADER = """struct work_struct;
struct workqueue_struct;
struct delayed_work;
extern void power_supply_changed(struct power_supply *);
extern unsigned long __msecs_to_jiffies(unsigned int);
extern _Bool queue_delayed_work_on(int, struct workqueue_struct *, struct delayed_work *, unsigned long);
extern void destroy_workqueue(struct workqueue_struct *);
"""


def worker(code, constants, image):
    """Identify the requeue tail and any conditional field update and debug calls."""
    if len(code) < 13 or code[0] not in ("push {r4, r5, r7, lr}", "push {r4, r5, fp, lr}"):
        return None
    cpu = _value(code[-5], "mov r0, #")
    if (cpu is None or code[-7:-5] != ["bl __msecs_to_jiffies", "mov r3, r0"]
            or code[-2:] != [code[0].replace("push", "pop"), "b queue_delayed_work_on"]):
        return None
    if code[1] == "mov r4, r0" and len(code) == 13:
        if (code[3] != "bl power_supply_changed" or code[5] != "ldr r5, [r4, #-4]"
                or code[-4:-2] != ["mov r1, r5", "mov r2, r4"]):
            return None
        supply = _load(code[2], "ldr r0, ")
        period = _load(code[4].replace("[r4", "[r0"), "ldr r0, ")
        if None not in (supply, period) and "[r4" in code[4]:
            return dict(cpu=cpu, supply_from_work=supply, period_from_work=period, logs=[])
        return None
    if (len(code) < 27 or code[1] != "sub r5, r0, #4" or code[4] != "movw r4" or code[6] != "movt r4"
            or code[-4:-2] != ["mov r1, r4", "mov r2, r5"] or code[-11] != "bl power_supply_changed"
            or code[-9:-7] != ["ldr r4, [r5]", "add r5, r5, #4"]):
        return None
    def state(ins, prefix):
        if "[r5" in ins:
            return _load(ins.replace("[r5", "[r0"), prefix)

    capacity = _load(code[2], "ldr r0, ")
    status = state(code[7], "ldrne r1, ")
    value, limit = _value(code[3], "mov r1, #"), _value(code[5], "cmp r0, #")
    debug = image.symbol(constants.get(24))
    supply = state(code[-12], "ldr r0, ")
    period = state(code[-10], "ldr r0, ")
    if (None in (capacity, status, value, limit, debug, supply, period)
            or code[8] != code[7].replace("ldrne", "str") or min(supply, period) < 4):
        return None
    logs, i, tail = [], 9, len(code)-12
    while i < tail:
        if code[i:i+3] != ["ldr r0, [r4]", "cmp r0, #0", f"beq +{tail*4:x}"]:
            return None
        i += 3
        offset = status
        if logs:
            offset = state(code[i], "ldr r1, ")
            i += 1
        if offset is None or code[i:i+3] != ["movw r0", "movt r0", "bl printk"]:
            return None
        fmt = image.string(constants.get((i+1)*4, 0))
        if not re.fullmatch("[^%]*%d[^%]*", fmt or ""):
            return None
        logs.append(dict(offset=offset, format=fmt))
        i += 3
    if i == tail and logs:
        return dict(cpu=cpu, supply_from_work=supply-4, period_from_work=period-4, capacity=capacity+4,
                    status=status, full=value, threshold=limit, debug=debug, logs=logs)


def emit_worker(name, plan, quote):
    lines = []
    if plan["logs"]:
        lines.append(f"extern int {plan['debug']};")
    lines += [f"void {name}(struct work_struct *work)", "{", "    unsigned char *base = (unsigned char *)work;",
              "    struct workqueue_struct *queue;", "    unsigned int period;", ""]
    if plan["logs"]:
        def field(offset):
            return f"*(int *)(base + {offset-4:#x})"
        lines += [f"    {field(plan['status'])} = {field(plan['capacity'])} == {plan['threshold']} ?",
                  f"            {plan['full']} : {field(plan['status'])};"]
        for item in plan["logs"]:
            lines += [f"    if ({plan['debug']})", f"        printk({quote(item['format'])}, {field(item['offset'])});"]
    lines += [f"    power_supply_changed(*(struct power_supply **)(base + {plan['supply_from_work']:#x}));",
              f"    period = *(unsigned int *)(base + {plan['period_from_work']:#x});",
              "    queue = *(struct workqueue_struct **)(base - sizeof(queue));",
              f"    queue_delayed_work_on({plan['cpu']}, queue, (struct delayed_work *)work, __msecs_to_jiffies(period));",
              "}", ""]
    return "\n".join(lines)


def workers(cs, image, rows, hints, sources, quote):
    """Limit worker hypotheses to function addresses loaded in supply registration paths."""
    probes, seen = {}, set()
    for name, row in rows.items():
        span = row["stock"]
        if name in sources or not identifier(name) or not 128 <= span.get("size", 0) <= 4096:
            continue
        if not any(h["offset"] == 0 and h["symbol"].endswith("_driver") for h in hints.get(name, [])):
            continue
        code, const = arm_callbacks.decode(cs, image.data, image.origin, image.names, span)
        if "bl devm_power_supply_register" not in code or "bl queue_delayed_work_on" not in code:
            continue
        probes[name] = code, const
        for addr in const.values():
            target = image.symbol(addr)
            if target not in rows or target in sources:
                continue
            work = rows[target]["stock"]
            if not 52 <= work.get("size", 0) <= 1024:
                continue
            plan = worker(*arm_callbacks.decode(cs, image.data, image.origin, image.names, work), image)
            if plan:
                rows[target].update(rule="supply-delayed-work", probe=name, **plan)
                sources[target] = emit_worker(target, plan, quote)
                seen.add(target)
        for h in hints[name]:
            if h["offset"] or not h["symbol"].endswith("_driver"):
                continue
            raw = image.blob(h["symbol"])
            if len(raw) != 92:
                continue
            remove = image.symbol(struct.unpack_from("<I", raw, 4)[0])
            if remove not in rows or remove in sources or rows[remove]["stock"].get("size") != 36:
                continue
            seq, _ = arm_callbacks.decode(cs, image.data, image.origin, image.names, rows[remove]["stock"])
            if len(seq) != 9 or seq[4] not in ("push {r7, lr}", "push {fp, lr}"):
                continue
            offset = arm_callbacks.pointer_offset(seq[0])
            if offset is None or seq[1:] != ["ldr r0, [r0]", "cmp r0, #0", "beq +1c", seq[4],
                                              "bl destroy_workqueue", seq[4].replace("push", "pop"),
                                              "mov r0, #0", "bx lr"]:
                continue
            rows[remove].update(rule="platform-workqueue-remove", private_offset=offset, probe=name)
            sources[remove] = (f"int {remove}(struct platform_device *pdev)\n{{\n"
                               f"    void *state = *(void **)((char *)pdev + {offset:#x});\n"
                               "    struct workqueue_struct *queue = *(struct workqueue_struct **)state;\n\n"
                               "    if (queue)\n        destroy_workqueue(queue);\n    return 0;\n}\n")
            seen.add(remove)
    return WORK_HEADER if seen else "", probes

"""Source hypotheses for ARM platform drivers with GPIO and regulator sequences."""
import re
import struct

from . import arm_callbacks, driver


HEADER = """struct regulator;
struct arm_delay_ops {
    void (*delay)(unsigned long);
    void (*const_udelay)(unsigned long);
    void (*udelay)(unsigned long);
    unsigned long ticks_per_jiffy;
};
extern struct arm_delay_ops arm_delay_ops;
extern int gpiod_direction_output_raw(struct gpio_desc *, int);
extern int regulator_enable(struct regulator *);
extern int regulator_disable(struct regulator *);
extern struct regulator *regulator_get(struct device *, const char *);
extern struct gpio_desc *devm_gpiod_get(struct device *, const char *, int);
extern void *__attribute__((malloc)) devm_kmalloc(struct device *, unsigned int, unsigned int);
extern int device_create_file(struct device *, const struct device_attribute *);
extern void dev_err(const struct device *, const char *, ...);

static inline void mdelay(unsigned long ms)
{
    unsigned long n;

    if (ms <= 2)
        arm_delay_ops.const_udelay(ms * 1000 * UDELAY_MULT);
    else
        for (n = 0; n < ms; n++)
            arm_delay_ops.const_udelay(1000 * UDELAY_MULT);
}
"""


def multiplier(config):
    hz = re.search(rb"^CONFIG_HZ=(\d+)$", config, re.M)
    if hz and 0 < int(hz[1]) <= 1000:
        n = int(hz[1])
        return 2147*n + 483648*n//1000000


def immediate(text, prefix):
    if text.startswith(prefix) and re.fullmatch("0x[0-9a-f]+|[0-9]+", text[len(prefix):]):
        return int(text[len(prefix):], 0)


def resource_map(code, constants, data, origin):
    """Follow resource names into sequential pointer fields in a probe allocation."""
    if "bl devm_kmalloc" not in code:
        return None
    size = code.index("bl devm_kmalloc")
    if size < 2 or code[size-1] != "mov r0, r4":
        return None
    allocated = immediate(code[size-2], "mov r1, #")
    resources, previous = [], size
    for i, call in enumerate(code):
        if call not in ("bl devm_gpiod_get", "bl regulator_get"):
            continue
        pointers = [constants[j*4] for j in range(previous+1, i) if code[j] == "movt r1" and j*4 in constants]
        if not pointers or "mov r0, r4" not in code[previous+1:i]:
            return None
        name = driver.literal(data, pointers[-1]-origin)
        if not name or not re.fullmatch("[a-zA-Z_][a-zA-Z_0-9]*", name):
            return None
        stores = [s for s in code[i+1:i+6] if s.startswith("str r0, [r6")]
        if len(stores) != 1:
            return None
        match = re.fullmatch(r"str r0, \[r6(?:, #(0x[0-9a-f]+|\d+))?\]", stores[0])
        if not match or int(match[1] or "0", 0) != len(resources)*4:
            return None
        item = dict(name=name, offset=len(resources)*4, kind="regulator")
        if call == "bl devm_gpiod_get":
            flags = immediate(code[i-1], "mov r2, #")
            error = next((driver.literal(data, constants[j*4]-origin) for j in range(i+1, min(i+10, len(code)))
                          if code[j] == "movt r1" and j*4 in constants), None)
            if flags is None or not re.fullmatch("[^%]*%ld[^%]*", error or ""):
                return None
            item.update(kind="gpio_desc", flags=flags, error=error)
        resources.append(item)
        previous = i
    if resources and len({r["name"] for r in resources}) == len(resources) and allocated == len(resources)*4:
        return resources


def sequence(code, constants, labels, name, data, origin, unit, fields):
    """Walk successful edges. Validate every error branch, loop and shared return."""
    frame = "{r4, r5, r6, r7, r8, lr}"
    if (len(code) < 12 or code[:5] != ["push "+frame, code[1], "movw r0", "movt r0", "bl printk"]
            or code[1] not in ("mov r4, r0", "mov r5, r0")
            or code[-4:] != ["movw r0", "movt r0", "pop "+frame, "b printk"]):
        return None
    state = code[1][4:6]
    def literal(i):
        return driver.literal(data, constants.get(4*i, origin-1)-origin)

    start, finish = literal(3), literal(len(code)-3)
    if not start or not finish or "%" in start+finish:
        return None
    values, ops, tails, jumps = {}, [], set(), set()
    loop = None
    i, stop = 5, len(code)-4
    while i < stop:
        ins = code[i]
        if ins.startswith(("movw ", "movt ")) and ins[5:] in ("r4", "r5", "r6", "r7", "r8"):
            reg = ins[5:]
            if reg == state or loop and reg == loop[0]:
                return None
            values[reg] = constants.get(4*i)
            i += 1
            continue
        count = immediate(ins, "mov r6, #")
        if count is not None and not loop and 2 < count < 10000:
            values.pop("r6", None)
            loop = "r6", count
            i += 1
            continue
        if ins == "ldr r1, [r7, #4]" and labels.get(values.get("r7")) == "arm_delay_ops":
            entry = i
            i += 1
            if code[i] in ("movt r6", "movt r8"):
                if loop:
                    return None
                values[code[i][5:]] = constants.get(i*4)
                i += 1
            arg = values.get(code[i][8:]) if code[i].startswith("mov r0, ") else None
            if arg not in (unit, unit*2) or code[i+1] != "blx r1":
                return None
            i += 2
            if loop:
                if arg != unit or code[i:i+2] != ["subs r6, r6, #1", f"bne +{entry*4:x}"]:
                    return None
                ops.append(dict(delay_ms=loop[1], form="loop"))
                loop = None
                i += 2
            elif arg == unit and ops and ops[-1].get("form") == "unrolled":
                ops[-1]["delay_ms"] += 1
            else:
                ops.append(dict(delay_ms=arg//unit, form="unrolled" if arg == unit else "single"))
            continue
        load = re.fullmatch(r"ldr r0, \["+state+r"(?:, #(0x[0-9a-f]+|\d+))?\]", ins)
        if not load or loop or i+8 >= stop:
            return None
        offset = int(load[1] or "0", 0)
        if offset % 4 or offset//4 >= len(fields):
            return None
        field = fields[offset//4]
        action = dict(field=field["name"], offset=offset)
        if field["kind"] == "gpio_desc":
            level = immediate(code[i+1], "mov r1, #")
            if level not in (0, 1) or code[i+2] != "bl gpiod_direction_output_raw":
                return None
            action.update(call="gpiod_direction_output_raw", level=level)
            i += 3
        else:
            if (code[i+1] != "cmp r0, #0" or code[i+2] != code[i+5]
                    or code[i+3] not in ("bl regulator_enable", "bl regulator_disable")):
                return None
            action.update(call=code[i+3][3:])
            i += 4
        if code[i:i+5] != ["cmp r0, #0", code[i+1], "mov r2, r0", "movw r0", "movt r0"]:
            return None
        success, error = code[i+1], literal(i+4)
        if not re.fullmatch("[^%]*%s[^%]*%d[^%]*", error or ""):
            return None
        action["error"] = error
        ops.append(action)
        i += 5
        if code[i:i+4] == ["movw r1", "movt r1", "pop "+frame, "b printk"] and literal(i+1) == name:
            tails.add(f"b +{i*4:x}")
            i += 4
        else:
            jumps.add(code[i])
            i += 1
        if success != f"beq +{i*4:x}":
            return None
    if not loop and i == stop and tails and jumps <= tails:
        return dict(start=start, finish=finish, operations=ops)


def emit_sequence(name, tag, plan, quote, kernel=False):
    lines = ([f"static void {name}(struct {tag} *state)", "{"] if kernel else
             [f"void {name}(void *data)", "{", f"    struct {tag} *state = data;"])
    lines.append("    int rc;")
    if kernel and any(op.get("delay_ms", 0) > 2 for op in plan["operations"]):
        lines.append("    unsigned long i;")
    lines += ["", f"    printk({quote(plan['start'])});"]
    for op in plan["operations"]:
        if "delay_ms" in op:
            if kernel and op["delay_ms"] > 2:
                lines += [f"    for (i = 0; i < {op['delay_ms']}; i++)", "        udelay(1000);"]
            else:
                lines.append(f"    mdelay({op['delay_ms']});")
            continue
        field = "state->"+op["field"]
        pad = "    "
        if "level" not in op:
            lines.append(f"    if ({field}) {{")
            pad += "    "
        arg = f", {op['level']}" if "level" in op else ""
        lines += [pad+f"rc = {op['call']}({field}{arg});", pad+"if (rc) {",
                  pad+f"    printk({quote(op['error'])}, __func__, rc);", pad+"    return;", pad+"}"]
        if "level" not in op:
            lines.append("    }")
    lines += [f"    printk({quote(plan['finish'])});", "}", ""]
    return "\n".join(lines)


def probe(code, constants, labels, data, origin, fields):
    """Constrain the control flow and tie the probe to the registered sysfs attribute."""
    def literal(at):
        return driver.literal(data, constants.get(at, origin-1)-origin)

    if len(code) != 128 or len(fields) != 10 or [r["kind"] for r in fields] != ["gpio_desc"]*4+["regulator"]*6:
        return None
    device = immediate(code[5], "add r4, r5, #")
    private = re.fullmatch(r"str r6, \[r5, #(0x[0-9a-f]+|\d+)\]", code[116])
    attr = labels.get(constants.get(0x1e0), "")
    if (not private or device is None or not re.fullmatch(r"dev_attr_\w+", attr, re.ASCII)
            or not re.fullmatch(r"bl [a-zA-Z_]\w*", code[117], re.ASCII)):
        return None
    saved = "pop {r4, r5, r6, r7, r8, pc}"
    if code[:31] != ["push {r4, r5, r6, r7, r8, lr}", "mov r5, r0", "movw r0", "movt r0", "bl printk",
                     code[5], "movw r2", "movt r2", "mov r1, #0x28", "mov r0, r4", "bl devm_kmalloc",
                     "cmp r0, #0", "beq +70", "movw r1", "mov r6, r0", "movt r1", "mov r0, r4", code[17],
                     "bl devm_gpiod_get", "movw r8", "cmn r0, #0x1000", "movt r8", "str r0, [r6]", "bls +7c",
                     "movw r1", "mov r7, r0", "movt r1", "b +108", "mvn r6, #0xb", "mov r0, r6", saved]:
        return None
    for i, success in ((31, "bls +ac"), (43, "bls +dc"), (55, "bls +128")):
        if code[i:i+11] != ["movw r1", "mov r0, r4", "movt r1", code[i+3], "bl devm_gpiod_get",
                             "cmp r0, r8", code[i+6], success, "movw r1", "mov r7, r0", "movt r1"]:
            return None
        if i != 55 and code[i+11] != "b +108":
            return None
    if code[66:78] != ["mov r0, r4", "mov r2, r7", "bl dev_err", "mov r6, r7", "cmp r6, r8", "bls +1cc",
                       "mov r0, r6", saved, "movw r1", "mov r0, r4", "movt r1", "bl regulator_get"]:
        return None
    for i in (78, 83, 89, 94, 99):
        n = i+1 if i != 83 else i+2
        if (code[i] != "movw r1" or (i == 83 and code[i+1] != "mov r7, r0")
                or code[n+1:n+4] != ["movt r1", "mov r0, r4", "bl regulator_get"]):
            return None
    if code[104:] != ["cmp r7, r8", code[105], "bls +118", "movw r0", "movw r1", "movt r0", "movt r1",
                      "mov r2, r7", "bl printk", "cmp r6, r8", "bhi +120", "mov r0, r6", code[116], code[117],
                      "movw r1", "mov r0, r4", "movt r1", "bl device_create_file", "movw r0", "movt r0",
                      "bl printk", "mov r6, #0", "mov r0, r6", saved]:
        return None
    start, finish, error, helper = [literal(at) for at in (12, 0x1ec, 0x1b4, 0x1b8)]
    if (not start or not finish or "%" in start+finish or not re.fullmatch(r"[a-zA-Z_]\w*", helper or "", re.ASCII)
            or constants.get(0x54) != 0xfffff000
            or not re.fullmatch("[^%]*%s[^%]*%d[^%]*", error or "") or not constants.get(0x1c)):
        return None
    return dict(start=start, finish=finish, error=error, helper=helper, device_offset=device,
                private_offset=int(private[1], 0), attribute_symbol=attr, enable=code[117][3:],
                allocation_flags=constants[0x1c], checked_regulator=fields[5]["name"])


def emit_probe(name, tag, fields, p, quote):
    lines = [f"static inline struct {tag} *{p['helper']}(struct device *dev)", "{",
             f"    struct {tag} *state;", "",
             f"    state = devm_kmalloc(dev, sizeof(*state), {p['allocation_flags']:#x});",
             "    if (!state)", "        return (void *)-12;", ""]
    for item in fields:
        ref = "state->"+item["name"]
        if item["kind"] == "gpio_desc":
            lines += [f"    {ref} = devm_gpiod_get(dev, {quote(item['name'])}, {item['flags']});",
                      f"    if ((unsigned long){ref} > (unsigned long)-4096) {{",
                      f"        long error = (long){ref};", "",
                      f"        dev_err(dev, {quote(item['error'])}, error);",
                      "        return (void *)error;", "    }"]
        else:
            lines.append(f"    {ref} = regulator_get(dev, {quote(item['name'])});")
    checked = "state->"+p["checked_regulator"]
    lines += [f"    if ((unsigned long){checked} > (unsigned long)-4096)",
              f"        printk({quote(p['error'])}, __func__, (int){checked});", "",
              "    return state;", "}", "",
              f"int {name}(struct platform_device *pdev)", "{",
              f"    struct device *dev = (struct device *)((char *)pdev + {p['device_offset']:#x});",
              f"    struct {tag} *state;", "", f"    printk({quote(p['start'])});",
              f"    state = {p['helper']}(dev);",
              "    if ((unsigned long)state > (unsigned long)-4096)", "        return (long)state;",
              f"    *(void **)((char *)pdev + {p['private_offset']:#x}) = state;", f"    {p['enable']}(state);",
              f"    device_create_file(dev, &{p['attribute_symbol']});", f"    printk({quote(p['finish'])});",
              "    return 0;", "}", ""]
    return "\n".join(lines)


def expand(cs, data, origin, labels, config, rows, hints, sources, quote):
    """Connect a probe to the matching shutdown, command pair and two power sequences."""
    mult = multiplier(config)
    if not mult:
        return ""
    structs = []
    for shutdown in rows.values():
        if shutdown.get("rule") != "platform-shutdown":
            continue
        owner = shutdown["owner"]["symbol"]
        probes = [n for n, refs in hints.items() if dict(symbol=owner, offset=0) in refs]
        commands = [r for r in rows.values() if r.get("rule") == "sysfs-binary-command"
                    and r["low"] == shutdown["release"] and any(
                        "dev_attr_"+a["attribute"] == shutdown["attribute_symbol"] for a in r["attributes"])]
        if len(probes) != 1 or len(commands) != 1:
            continue
        name, cmd = probes[0], commands[0]
        if not re.fullmatch(r"[a-zA-Z_]\w*", name, re.ASCII):
            continue
        targets = [name, cmd["low"], cmd["high"]]
        if any(n in sources or n not in rows or not 40 < rows[n]["stock"].get("size", 0) <= 8192 for n in targets):
            continue
        decoded = [arm_callbacks.decode(cs, data, origin, labels, rows[n]["stock"]) for n in targets]
        fields = resource_map(*decoded[0], data, origin)
        p = probe(*decoded[0], labels, data, origin, fields) if fields else None
        if (not p or p["helper"] in rows or p["enable"] != cmd["high"]
                or p["private_offset"]-p["device_offset"] != cmd["private_offset"]
                or any(p[k] != shutdown[k] for k in ("device_offset", "private_offset", "attribute_symbol"))):
            continue
        tag = name+"_state"
        structs.append("struct "+tag+" {\n"+"".join(f"    struct {f['kind']} *{f['name']};\n" for f in fields)+"};\n")
        sources[name] = emit_probe(name, tag, fields, p, quote)
        rows[name].update(rule="platform-resource-probe", fields=fields, owner=owner, **p)
        for n, (code, constants) in zip(targets[1:], decoded[1:]):
            plan = sequence(code, constants, labels, n, data, origin, mult*1000, fields)
            if plan:
                sources[n] = emit_sequence(n, tag, plan, quote)
                rows[n].update(rule="platform-power-sequence", probe=name, delay_multiplier=mult, **plan)
    return f"#define UDELAY_MULT {mult}UL\n"+HEADER+"\n".join(structs) if structs else ""


def bindings(data, origin, table, rows):
    """Require a fully accounted-for platform_driver, device_attribute and OF table."""
    probes = [n for n, r in rows.items() if r.get("rule") == "platform-resource-probe"]
    if len(probes) != 1:
        return None
    name = probes[0]
    p = rows[name]
    by_name = {}
    by_addr = {}
    for (off, kind, symbol), (end, _, _) in zip(table, table[1:]):
        if kind in "DdRr" and 0 <= off < end <= len(data):
            by_name[symbol] = (off, end) if symbol not in by_name else None
            by_addr[origin+off] = symbol
    def blob(key):
        entry = by_name.get(key)
        return data[slice(*entry)] if entry else b""
    drv, attr = blob(p["owner"]), blob(p["attribute_symbol"])
    if len(drv) != 92 or len(attr) != 16:
        return None
    slots = struct.unpack("<23I", drv)
    ptr, mode, read, write = struct.unpack("<4I", attr)
    if any(v for i, v in enumerate(slots) if i not in (0, 2, 3, 4, 5, 11)):
        return None
    of_name = by_addr.get(slots[11])
    of = blob(of_name)
    compat = driver.literal(of, 64)
    title = driver.literal(data, slots[5]-origin)
    key = driver.literal(data, ptr-origin)
    if (not title or not key or not re.fullmatch("[a-zA-Z_][a-zA-Z_0-9]*", key)
            or not compat or len(compat) >= 128 or len(of) != 392 or not re.fullmatch(r"[a-zA-Z_]\w*", of_name)
            or of != bytes(64)+compat.encode()+bytes(328-len(compat)) or p["attribute_symbol"] != "dev_attr_"+key):
        return None
    text = {origin+r["stock"]["offset"]: n for n, r in rows.items() if "offset" in r["stock"]}
    callbacks = dict(probe=text.get(slots[0]), shutdown=text.get(slots[2]), suspend=text.get(slots[3]),
                     resume=text.get(slots[4]), show=text.get(read), store=text.get(write))
    expected = ("platform-resource-probe", "platform-shutdown", "platform-pm-time", "platform-pm-time",
                "sysfs-gpio-read", "sysfs-binary-command")
    if any(rows.get(n, {}).get("rule") != rule for n, rule in zip(callbacks.values(), expected)):
        return None
    show, store = rows[callbacks["show"]], rows[callbacks["store"]]
    if (callbacks["probe"] != name or show["private_offset"] != store["private_offset"]
            or show["gpio_offset"] >= len(p["fields"])*4 or show["gpio_offset"] % 4
            or p["fields"][show["gpio_offset"]//4]["kind"] != "gpio_desc"
            or any(rows.get(store[k], {}).get("rule") != "platform-power-sequence" for k in ("low", "high"))
            or any(f.get("flags", 3) not in (3, 7) for f in p["fields"])
            or mode > 0o777 or not all(n == key+"_"+role for role, n in list(callbacks.items())[-2:])):
        return None
    return dict(callbacks=callbacks, driver=p["owner"], name=title, match=of_name,
                compatible=compat, attribute=key, mode=mode)


def kernel_source(meta, rows, quote):
    """Render a private built-in trial using Linux interfaces, without isolated declarations."""
    cb = meta["callbacks"]
    probe = rows[cb["probe"]]
    show, store = rows[cb["show"]], rows[cb["store"]]
    tag = meta["driver"]+"_data"
    fields = probe["fields"]
    pin = fields[show["gpio_offset"]//4]["name"]
    lines = ["/* Private reconstruction trial. Verify all callers and lifetimes before use. */",
             *(f"#include <linux/{h}.h>" for h in ("delay", "gpio/consumer", "module", "of",
                                                    "platform_device", "regulator/consumer", "timekeeping")),
             "", f"struct {tag} {{"]
    lines += [f"    struct {f['kind']} *{f['name']};" for f in fields]
    lines += ["};", ""]
    for n in (store["high"], store["low"]):
        lines.append(emit_sequence(n, tag, rows[n], quote, kernel=True))
    args = "struct device *dev, struct device_attribute *attr,"
    lines += [f"static ssize_t {cb['show']}({args}", "        char *buf)", "{",
              f"    struct {tag} *state = dev_get_drvdata(dev);", "",
              f"    return sprintf(buf, {quote(show['format'])}, gpiod_get_value(state->{pin}) ?",
              f"            {quote(show['high'])} : {quote(show['low'])});", "}", "",
              f"static ssize_t {cb['store']}({args}", "        const char *buf, size_t count)", "{",
              f"    struct {tag} *state = dev_get_drvdata(dev);", "", "    if (buf[0] == '1')",
              f"        {store['high']}(state);", "    else if (buf[0] == '0')", f"        {store['low']}(state);",
              "    else", f"        printk({quote(store['error_format'])});", "    return count;", "}", "",
              f"static DEVICE_ATTR({meta['attribute']}, 0{meta['mode']:o}, {cb['show']}, {cb['store']});", "",
              f"static inline struct {tag} *{probe['helper']}(struct device *dev)", "{", f"    struct {tag} *state;", "",
              f"    BUILD_BUG_ON(sizeof(struct {tag}) != {len(fields)*4});",
              f"    BUILD_BUG_ON(offsetof(struct platform_device, dev) != {probe['device_offset']});",
              f"    BUILD_BUG_ON(offsetof(struct device, driver_data) != {store['private_offset']});",
              f"    BUILD_BUG_ON((GFP_KERNEL | __GFP_ZERO) != {probe['allocation_flags']:#x});",
              f"    BUILD_BUG_ON(UDELAY_MULT != {rows[store['high']]['delay_multiplier']});",
              "    BUILD_BUG_ON(sizeof(struct platform_driver) != 92);",
              "    BUILD_BUG_ON(sizeof(struct of_device_id) != 196);",
              "    BUILD_BUG_ON(sizeof(struct device_attribute) != 16);", "",
              "    state = devm_kzalloc(dev, sizeof(*state), GFP_KERNEL);",
              "    if (!state)", "        return ERR_PTR(-ENOMEM);", ""]
    for f in fields:
        ref = "state->"+f["name"]
        if f["kind"] == "gpio_desc":
            flags = "GPIOD_OUT_LOW" if f["flags"] == 3 else "GPIOD_OUT_HIGH"
            lines += [f"    {ref} = devm_gpiod_get(dev, {quote(f['name'])}, {flags});",
                      f"    if (IS_ERR({ref})) {{", f"        long error = PTR_ERR({ref});", "",
                      f"        dev_err(dev, {quote(f['error'])}, error);",
                      f"        return (struct {tag} *)error;", "    }"]
        else:
            lines.append(f"    {ref} = regulator_get(dev, {quote(f['name'])});")
    checked = "state->"+probe["checked_regulator"]
    lines += [f"    if (IS_ERR({checked}))",
              f"        printk({quote(probe['error'])}, __func__, (int)PTR_ERR({checked}));",
              "    return state;", "}", "", f"static int {cb['probe']}(struct platform_device *pdev)", "{",
              f"    struct {tag} *state;", "", f"    printk({quote(probe['start'])});",
              f"    state = {probe['helper']}(&pdev->dev);", "    if (IS_ERR(state))",
              "        return PTR_ERR(state);", "    platform_set_drvdata(pdev, state);",
              f"    {probe['enable']}(state);", f"    device_create_file(&pdev->dev, &{probe['attribute_symbol']});",
              f"    printk({quote(probe['finish'])});", "    return 0;", "}", "",
              f"static void {cb['shutdown']}(struct platform_device *pdev)", "{",
              f"    struct {tag} *state = platform_get_drvdata(pdev);", "", "    if (state) {",
              f"        {store['low']}(state);", f"        device_remove_file(&pdev->dev, &{probe['attribute_symbol']});",
              "    }", "}", ""]
    for role in ("suspend", "resume"):
        extra = ", pm_message_t state" if role == "suspend" else ""
        lines += [f"static int {cb[role]}(struct platform_device *pdev{extra})", "{",
                  "    struct timespec64 now = current_kernel_time64();", "",
                  f"    printk({quote(rows[cb[role]]['format'])}, __func__, (long)now.tv_sec);", "    return 0;", "}", ""]
    lines += [f"static const struct of_device_id {meta['match']}[] = {{",
              "    { .compatible = "+quote(meta["compatible"])+" },", "    { }", "};", "",
              f"static struct platform_driver {meta['driver']} = {{"]
    lines += [f"    .{role} = {cb[role]}," for role in ("probe", "shutdown", "suspend", "resume")]
    lines += ["    .driver = {", f"        .name = {quote(meta['name'])},",
              f"        .of_match_table = {meta['match']},", "    },", "};",
              f"module_platform_driver({meta['driver']});", ""]
    return "\n".join(lines)

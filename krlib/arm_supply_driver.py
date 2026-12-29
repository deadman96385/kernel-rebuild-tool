"""Cross-check power supply registration, sysfs and delayed work before a kernel trial."""
import re
import struct

from . import arm_callbacks
from .arm_supply import identifier, emit_getter, _value


def attribute_group(image, rows, symbol, global_name):
    raw = image.blob(symbol)
    if len(raw) != 20:
        return None
    name, visible, bin_visible, items, binary = struct.unpack("<5I", raw)
    group = image.symbol(items)
    if not group or any((name, visible, bin_visible, binary)):
        return None
    raw = image.blob(group)
    if not 8 <= len(raw) <= 1024 or len(raw) % 4 or raw[-4:] != bytes(4):
        return None
    attrs = []
    for ptr, in struct.iter_unpack("<I", raw[:-4]):
        pos = ptr-image.origin
        if not 0 <= pos <= len(image.data)-16:
            return None
        title, mode, get, put = struct.unpack_from("<4I", image.data, pos)
        key = image.string(title)
        if not identifier(key) or image.names.get(ptr) != "dev_attr_"+key or not 0 < mode <= 0o777:
            return None
        show, store = image.symbol(get), image.symbol(put)
        read, write = rows.get(show, {}), rows.get(store, {})
        if (read.get("rule") != "sysfs-integer-read" or write.get("rule") != "sysfs-integer-write"
                or read["base"] != ("global", global_name) or write["global_name"] != global_name
                or read["load"] != "ldr" or read["bits"] or read["target"] != "sprintf"
                or read["field_offset"] != write["field_offset"]):
            return None
        attrs.append(dict(key=key, mode=mode, show=show, store=store, symbol="dev_attr_"+key,
                          address=ptr, offset=read["field_offset"], dirty=write["flag_offset"]))
    if len({a["key"] for a in attrs}) != len(attrs) or len({a["dirty"] for a in attrs}) != 1:
        return None
    return dict(symbol=symbol, array=group, attributes=attrs)


def registration(code, constants, image, name):
    """Detect the dual-supply layout and exits, retaining all device literals as input."""
    calls = {i: s[3:] for i, s in enumerate(code) if s.startswith("bl ")}
    if len(code) != 192 or calls != {
            16: "_dev_info", 25: "_dev_info", 31: "devm_kmalloc", 47: "devm_power_supply_register",
            57: "dev_err", 66: "devm_power_supply_register", 73: "dev_err", 81: "__stack_chk_fail",
            107: "__alloc_workqueue_key", 122: "init_timer_key", 131: "queue_delayed_work_on",
            141: "__alloc_workqueue_key", 155: "init_timer_key", 164: "queue_delayed_work_on",
            169: "sysfs_create_group", 178: "dev_err", 182: "sysfs_remove_group", 186: "destroy_workqueue"}:
        return None
    expected = {21: "beq +6c", 26: "b +12c", 33: "beq +d8", 50: "bls +f0", 53: "b +120",
                59: "b +12c", 69: "bls +148", 171: "beq +2f4", 185: "beq +2ec", 188: "b +12c", 191: "b +60"}
    if {i: s for i, s in enumerate(code) if re.match(r"b\w* \+", s)} != expected:
        return None
    checks = {5: "add r4, fp, #0x10", 19: "ldr r0, [r6]", 34: "str r4, [r0, #0x68]",
              36: "str r0, [fp, #0x68]", 40: "str r0, [sp, #0x10]", 43: "str r5, [sp, #0xc]",
              44: "str r0, [sp, #0x14]", 49: "str r0, [r5, #0x6c]", 58: "mvn r7, #0xb",
              68: "str r0, [r5, #0x70]", 74: "mov r7, #0", 97: "str r5, [r6]", 109: "str r0, [r5]",
              115: "str r1, [r5, #0x10]", 121: "str r8, [sl, #4]!", 128: "mov r0, #8",
              144: "str r8, [r6, #0x38]!", 147: "str r0, [r6, #-4]", 153: "str r0, [r6, #0xc]",
              161: "mov r0, #8", 165: "add r6, fp, #0x18", 183: "ldr r0, [r5]", 187: "mov r7, r8"}
    if any(code[i] != s for i, s in checks.items()):
        return None

    def const(i):
        return constants.get(i*4, 0)

    def string(i):
        return image.string(const(i))

    def sym(i):
        return image.symbol(const(i))

    if (sym(4) != "__stack_chk_guard" or const(65) != 0xfffff000 or const(100) != 0xe000a
            or string(103) != "%s" or string(138) != "%s" or sym(125) != "delayed_work_timer_fn"
            or sym(158) != "delayed_work_timer_fn" or sym(167) != sym(181) or string(176) != name):
        return None
    size = _value(code[30], "mov r1, #")
    count = _value(code[41], "mov r0, #")
    if not size or size > 4096 or not count or count > 64:
        return None
    strings = dict(enter=string(10), again=string(23), bat_error=string(52), allocation_error=string(56),
                   ac_error=string(71), bat_queue=string(99), ac_queue=string(134), success=string(190))
    if any(not text or "%" in text for text in strings.values()) or not re.fullmatch("[^%]*%s[^%]*", string(175) or ""):
        return None
    labels = dict(global_name=sym(18), supplied_to=sym(38), battery=sym(45), ac=sym(63),
                  bat_work=sym(113), ac_work=sym(149), group=sym(167))
    if not all(labels.values()):
        return None
    # Recover the scalar assignments before the first workqueue allocation.
    regs, initial = {}, []
    for i in range(82, 106):
        ins = code[i]
        mov = re.fullmatch(r"mov (r\d+), #(0x[0-9a-f]+|\d+)", ins)
        store = re.fullmatch(r"str (r\d+), \[r5, #(0x[0-9a-f]+|\d+)\]", ins)
        if mov:
            regs[mov[1]] = int(mov[2], 0)
        elif store and store[1] in regs:
            initial.append(dict(offset=int(store[2], 0), value=regs[store[1]]))
        elif ins.startswith("movw ") and ", " in ins:
            reg, value = ins[5:].split(", #")
            regs[reg] = int(value, 0)
        elif i not in (96, 97, 98, 99, 100, 101, 102, 103, 104):
            return None
    if len(initial) != 8 or any(a["offset"]+4 > size for a in initial):
        return None
    return dict(**labels, **strings, group_error=string(175), allocation_size=size, allocation_flags=const(29),
                count=count, initial=initial)


def bindings(cs, image, rows, hints, probes):
    if len(probes) != 1:
        return None
    probe, (code, constants) = next(iter(probes.items()))
    plans = {}
    for n, row in rows.items():
        if row["stock"].get("size") == len(code)*4 and identifier(n):
            seq, values = arm_callbacks.decode(cs, image.data, image.origin, image.names, row["stock"])
            if seq == code:
                plan = registration(seq, values, image, n)
                if plan:
                    plans[n] = plan
    if probe not in plans:
        return None
    p = plans[probe]
    varying = {"enter", "success"}
    if any(any(q[k] != p[k] for k in p.keys()-varying) for q in plans.values()):
        return None
    owners = [r["symbol"] for r in hints[probe] if r["offset"] == 0 and r["symbol"].endswith("_driver")]
    if len(owners) != 1 or not identifier(owners[0]):
        return None
    owner = owners[0]
    driver = image.blob(owner)
    if len(driver) != 92:
        return None
    slots = struct.unpack("<23I", driver)
    remove, title, match = image.symbol(slots[1]), image.string(slots[5]), image.symbol(slots[11])
    if (any(v for i, v in enumerate(slots) if i not in (0, 1, 5, 11)) or image.symbol(slots[0]) != probe
            or rows.get(remove, {}).get("rule") != "platform-workqueue-remove"
            or rows[remove]["private_offset"] != 0x68 or not title):
        return None
    of = image.blob(match)
    compat = image.string((image.addr(match) or 0)+64)
    if not compat or len(compat) >= 128 or len(of) not in (196, 200, 392) or of != bytes(64)+compat.encode()+bytes(len(of)-64-len(compat)):
        return None
    group = attribute_group(image, rows, p["group"], p["global_name"])
    if not group:
        return None
    consumers = image.blob(p["supplied_to"])
    if len(consumers) != p["count"]*4:
        return None
    supplied = [image.string(ptr) for ptr, in struct.iter_unpack("<I", consumers)]
    if not all(supplied):
        return None
    getters = [n for n, r in rows.items() if r.get("rule") == "power-supply-switch"]
    pair = {}
    for role, index, work_off, kind in (("battery", "bat_work", 4, 1), ("ac", "ac_work", 56, 3)):
        found = [n for n in getters if rows[n]["descriptor"]["owner"] == p[role]]
        w = rows.get(p[index], {})
        if (len(found) != 1 or rows[found[0]]["descriptor"]["supply_type"] != kind
                or w.get("rule") != "supply-delayed-work" or w["probe"] != probe or w["cpu"] != 8
                or w["supply_from_work"]+work_off != (108 if kind == 1 else 112)
                or bool(w["logs"]) != (kind == 1)):
            return None
        pair[role] = found[0]
    bat, ac = rows[p["bat_work"]], rows[p["ac_work"]]
    for symbol in (p["global_name"], bat["debug"]):
        item = image.symbols.get(symbol)
        if not item or item[2] not in "bB" or item[1]-item[0] != 4:
            return None
    if bat["period_from_work"]+4 != ac["period_from_work"]+56:
        return None
    # Name fields only when the register data flow and independent consumers agree.
    fields = {a["offset"]: a["key"] for a in group["attributes"]}
    for c in rows[pair["battery"]]["cases"]:
        if c["op"] in ("field", "multiply", "override"):
            if fields.setdefault(c["offset"], c["name"]) != c["name"]:
                return None
    if (fields.get(bat["capacity"]) != "capacity" or fields.get(bat["status"]) != "status"
            or rows[pair["ac"]]["common"] is None or rows[pair["ac"]]["common"]["offset"] != bat["status"]):
        return None
    fields[group["attributes"][0]["dirty"]] = "changed"
    fields[bat["period_from_work"]+4] = "interval_ms"
    for a in p["initial"]:
        fields.setdefault(a["offset"], f"field_{a['offset']:x}")
    if (len(set(fields.values())) != len(fields) or min(fields) < 116 or max(fields)+4 > p["allocation_size"]
            or sorted(fields) != list(range(min(fields), max(fields)+4, 4))
            or any(i["offset"] not in fields for i in bat["logs"])
            or any(v not in fields for g in pair.values() for c in rows[g]["cases"]
                   for k, v in c.items() if k in ("offset", "test_offset"))):
        return None
    wrappers = [n for n, r in rows.items() if r.get("rule") == "platform-registration" and r["global_name"] == owner]
    if len(wrappers) != 2 or len({rows[n]["target"] for n in wrappers}) != 2:
        return None
    tables = {owner: 92, match: len(of)//196*196, p["supplied_to"]: len(consumers), group["symbol"]: 20,
              group["array"]: 4*(1+len(group["attributes"]))}
    for n in pair.values():
        desc = rows[n]["descriptor"]
        tables.update({desc["owner"]: 44, desc["array"]: 4*len(desc["properties"])})
    for a in group["attributes"]:
        tables[a["symbol"]] = 16
    param = image.integer_parameter(bat["debug"])
    if param:
        tables[param["symbol"]] = 20
    return dict(family="dual-supply", driver=owner, title=title, match=match, compatible=compat,
                parameter=param,
                state_symbols=[p["global_name"], bat["debug"]],
                local_state=[s for s in (p["global_name"], bat["debug"]) if image.symbols[s][2] == "b"],
                of_terminated=len(of) == 392, probe=probe, remove=remove, initializers=plans, getters=pair,
                group=group, supplied=supplied, wrappers=wrappers, tables=tables,
                fields=[dict(offset=off, name=fields[off]) for off in sorted(fields)])


def emit_sysfs(meta, rows, quote, global_name):
    group = meta["group"]
    lines = []
    for attr in group["attributes"]:
        show, store, key = attr["show"], attr["store"], attr["key"]
        w, r = rows[store], rows[show]
        local = ["    struct supply_readings *data;"] if w["update"] == "if-changed" else []
        lines += [f"static ssize_t {show}(struct device *dev,",
                  "        struct device_attribute *attr, char *buf)", "{",
                  f"    return sprintf(buf, {quote(r['format'])}, readings({global_name})->{key});", "}", "",
                  f"static ssize_t {store}(struct device *dev,",
                  "        struct device_attribute *attr, const char *buf, size_t count)", "{",
                  *local, "    int value = 0;", "",
                  "    if (kstrtoint(buf, 0, &value)) {", f"        printk({quote(w['error_format'])}, __func__);",
                  "        return count;", "    }"]
        if w["value_format"]:
            lines.append(f"    printk({quote(w['value_format'])}, __func__, value);")
        if w["update"] == "if-changed":
            lines.append(f"    data = readings({global_name});")
            scale = w["multiplier"]
            expr = "value" if scale == 1 else f"(int)((unsigned int)value * {scale}u)"
            lines += [f"    if (data->{key} != value) {{", "        WRITE_ONCE(data->changed, 1);",
                      f"        WRITE_ONCE(data->{key}, {expr});", "    }"]
        else:
            condition, first, other = arm_callbacks.mapped_values(w["update"])
            field = f"readings({global_name})->{key}"
            lines += [f"    if ({condition})", f"        WRITE_ONCE({field}, {first});",
                      "    else", f"        {field} = {other};",
                      f"    WRITE_ONCE(readings({global_name})->changed, 1);"]
        lines += ["    return count;", "}", "", f"static DEVICE_ATTR({key}, 0{attr['mode']:o}, {show}, {store});", ""]
    lines += [f"static struct attribute *{group['array']}[] = {{"]
    lines += [f"    &{a['symbol']}.attr," for a in group["attributes"]]
    return lines+["    NULL,", "};", "", f"static struct attribute_group {group['symbol']} = {{",
                  f"    .attrs = {group['array']},", "};", ""]


def emit_init(meta, name, plan, fields, quote):
    p = plan
    prefix = "static " if name == meta["probe"] else ""
    lines = [f"{prefix}int {name}(struct platform_device *pdev)", "{", "    struct device *dev = &pdev->dev;",
             "    struct power_supply_config cfg = { };", "    struct supply_state *state;",
             "    struct supply_readings *data;", "    int rc;", "",
             f"    dev_info(dev, {quote(p['enter'])});", f"    if ({p['global_name']}) {{",
             f"        dev_info(dev, {quote(p['again'])});", "        return 0;", "    }", "",
             "    state = devm_kzalloc(dev, SUPPLY_ALLOCATION_SIZE, GFP_KERNEL);", "    if (!state) {",
             f"        dev_err(dev, {quote(p['allocation_error'])});", "        return -ENOMEM;", "    }",
             "    state->dev = dev;", "    platform_set_drvdata(pdev, state);", "",
             f"    cfg.supplied_to = {p['supplied_to']};", f"    cfg.num_supplicants = ARRAY_SIZE({p['supplied_to']});",
             "    cfg.drv_data = state;"]
    for role, msg in (("battery", "bat_error"), ("ac", "ac_error")):
        lines += [f"    state->{role} = devm_power_supply_register(dev, &{p[role]}, &cfg);",
                  f"    if (IS_ERR(state->{role})) {{", f"        dev_err(dev, {quote(p[msg])});",
                  "        return 0;", "    }"]
    lines += ["", "    data = readings(state);"]
    for a in p["initial"]:
        if fields[a["offset"]] == "changed":
            lines.append(f"    {p['global_name']} = state;")
        lines.append(f"    WRITE_ONCE(data->{fields[a['offset']]}, {a['value']});")
    for k in ("bat", "ac"):
        lines += ["", f"    state->{k}_queue = create_singlethread_workqueue({quote(p[k+'_queue'])});"]
        if k == "bat":
            lines += ["    /* Stock publishes the first queue before initializing its work list. */", "    barrier();"]
        lines += [f"    INIT_DELAYED_WORK(&state->{k}_work, {p[k+'_work']});",
                  f"    queue_delayed_work(state->{k}_queue, &state->{k}_work, 0);"]
    lines += ["", f"    rc = sysfs_create_group(&dev->kobj, &{p['group']});", "    if (rc) {",
              f"        dev_err(dev, {quote(p['group_error'])}, __func__);",
              f"        sysfs_remove_group(&dev->kobj, &{p['group']});", "        if (state->bat_queue)",
              "            destroy_workqueue(state->bat_queue);", "        return rc;", "    }",
              f"    dev_info(dev, {quote(p['success'])});", "    return 0;", "}", ""]
    return lines


def kernel_source(meta, rows, quote):
    p = meta["initializers"][meta["probe"]]
    fields = {item["offset"]: item["name"] for item in meta["fields"]}
    debug = rows[p["bat_work"]]["debug"]

    def storage(symbol):
        return "static " if symbol in meta["local_state"] else ""

    param = meta.get("parameter")
    registration = []
    if param:
        registration = [f"module_param_named({param['name']}, {debug}, int, 0{param['mode']:o});", ""]
    lines = ["/* Private reconstruction. Registration failures and teardown follow stock traces.",
             " * Review workqueue lifetimes and driver data before any integration. */",
             *(f"#include <linux/{s}.h>" for s in ("device", "module", "of", "platform_device",
                                                   "power_supply", "sysfs", "workqueue")), "",
             "struct supply_state {", "    struct workqueue_struct *bat_queue;", "    struct delayed_work bat_work;",
             "    struct workqueue_struct *ac_queue;", "    struct delayed_work ac_work;", "    struct device *dev;",
             "    struct power_supply *battery;", "    struct power_supply *ac;", "};", "",
             "/* Only the observed ranges have known types. The allocation spans both. */",
             f"#define SUPPLY_ALLOCATION_SIZE {p['allocation_size']}", f"#define READINGS_OFFSET {min(fields):#x}", "",
             "struct supply_readings {", *(f"    int {field};" for field in fields.values()), "};", "",
             f"{storage(debug)}int {debug};",
             f"{storage(p['global_name'])}struct supply_state *{p['global_name']};", "", *registration,
             "static inline struct supply_readings *readings(struct supply_state *state)", "{",
             "    BUILD_BUG_ON(sizeof(struct supply_state) > READINGS_OFFSET);",
             "    BUILD_BUG_ON(READINGS_OFFSET + sizeof(struct supply_readings) > SUPPLY_ALLOCATION_SIZE);",
             "    BUILD_BUG_ON(offsetof(struct supply_state, bat_work) != 4);",
             "    BUILD_BUG_ON(offsetof(struct supply_state, ac_work) != 56);",
             "    BUILD_BUG_ON(offsetof(struct supply_state, dev) != 104);",
             "    BUILD_BUG_ON(offsetof(struct supply_state, battery) != 108);",
             "    BUILD_BUG_ON(offsetof(struct supply_state, ac) != 112);",
             "    BUILD_BUG_ON(offsetof(struct platform_device, dev) + offsetof(struct device, driver_data) != 104);",
             f"    BUILD_BUG_ON((GFP_KERNEL | __GFP_ZERO) != {p['allocation_flags']:#x});",
             "    BUILD_BUG_ON(sizeof(struct power_supply_desc) != 44);",
             "    BUILD_BUG_ON(sizeof(struct power_supply_config) != 16);"]
    for prop in sorted({(c["id"], c["name"]) for getter in meta["getters"].values() for c in rows[getter]["cases"]}):
        lines.append(f"    BUILD_BUG_ON(POWER_SUPPLY_PROP_{prop[1].upper()} != {prop[0]});")
    lines += ["    return (struct supply_readings *)((char *)state + READINGS_OFFSET);", "}", ""]
    for k in ("bat", "ac"):
        n, role = p[k+"_work"], "battery" if k == "bat" else "ac"
        w = rows[n]
        lines += [f"static void {n}(struct work_struct *work)", "{",
                  "    struct supply_state *state = container_of(to_delayed_work(work),",
                  f"            struct supply_state, {k}_work);", "    struct supply_readings *data = readings(state);", ""]
        if w["logs"]:
            lines += [f"    data->status = data->capacity == {w['threshold']} ? {w['full']} : data->status;"]
            for item in w["logs"]:
                lines += [f"    if ({debug})", f"        printk({quote(item['format'])}, data->{fields[item['offset']]});"]
        lines += [f"    power_supply_changed(state->{role});",
                  f"    queue_delayed_work(state->{k}_queue, &state->{k}_work,",
                  "            msecs_to_jiffies(data->interval_ms));", "}", ""]
    for role, getter in meta["getters"].items():
        desc = rows[getter]["descriptor"]
        kind = "BATTERY" if role == "battery" else "MAINS"
        lines += [emit_getter(getter, rows[getter], lambda off: "readings(state)->"+fields[off], "supply_state"),
                  f"static enum power_supply_property {desc['array']}[] = {{"]
        lines += [f"    POWER_SUPPLY_PROP_{item['name'].upper()}," for item in desc["properties"]]
        lines += ["};", "", f"static const struct power_supply_desc {desc['owner']} = {{",
                  f"    .name = {quote(desc['supply'])},", f"    .type = POWER_SUPPLY_TYPE_{kind},",
                  f"    .properties = {desc['array']},", f"    .num_properties = ARRAY_SIZE({desc['array']}),",
                  f"    .get_property = {getter},", "};", ""]
    lines += [f"static char *{p['supplied_to']}[] = {{", *(f"    {quote(s)}," for s in meta["supplied"]), "};", ""]
    lines += emit_sysfs(meta, rows, quote, p["global_name"])
    for name, plan in meta["initializers"].items():
        lines += emit_init(meta, name, plan, fields, quote)
    lines += [f"static int {meta['remove']}(struct platform_device *pdev)", "{",
              "    struct supply_state *state = platform_get_drvdata(pdev);", "", "    if (state->bat_queue)",
              "        destroy_workqueue(state->bat_queue);", "    return 0;", "}", "",
              f"static const struct of_device_id {meta['match']}[] = {{",
              "    { .compatible = "+quote(meta["compatible"])+" },", "    { }", "};", "",
              f"static struct platform_driver {meta['driver']} = {{", f"    .probe = {meta['probe']},",
              f"    .remove = {meta['remove']},", "    .driver = {", f"        .name = {quote(meta['title'])},",
              f"        .of_match_table = {meta['match']},", "    },", "};", ""]
    for name in meta["wrappers"]:
        row = rows[name]
        init = row["target"] == "__platform_driver_register"
        kind, action = ("int __init", "return platform_driver_register") if init else ("void __exit", "platform_driver_unregister")
        lines += [f"static {kind} {name}(void)", "{"]
        if row["log"]:
            lines.append(f"    printk({quote(row['log'])});")
        lines += [f"    {action}(&{meta['driver']});", "}", f"module_{'init' if init else 'exit'}({name});", ""]
    return "\n".join(lines)

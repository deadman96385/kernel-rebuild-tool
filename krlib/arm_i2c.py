"""Typed A32 trials for two-GPIO I2C devices with inline register transfers."""
import re
import struct

from . import arm_callbacks, arm_power
from .arm_supply import identifier


def transfers(code, start, strings):
    """Check the two bytes sent on every path and both signed-result log sites."""
    sends = [i for i, ins in enumerate(code) if ins == "bl i2c_master_send"]
    if not sends or len(sends) > 32:
        return
    entries = []
    for i in sends:
        if i < 5 or i+13 > len(code) or (entries and i != previous+18):
            return
        previous = i
        word = re.fullmatch(r"movw? r0, #(0x[0-9a-f]+|\d+)", code[i-5])
        ptr = re.fullmatch(r"add r1, sp, #(0x[0-9a-f]+|\d+)", code[i-4])
        if not word or not ptr or int(word[1], 0) > 65535:
            return
        reg, value = struct.pack("<H", int(word[1], 0))
        if code[i-3:i+13] != [
                f"strh r0, [sp, #{ptr[1]}]", "mov r0, r4", "mov r2, #2", "bl i2c_master_send",
                "cmp r0, #0", f"ble #{start+4*(i+9):#x}", "movw r0", f"mov r1, #{imm(reg)}", "movt r0",
                f"mov r2, #{imm(value)}", "bl printk", f"b +{4*(i+13):x}", "mov r1, r0",
                "movw r0", "movt r0", "bl printk"]:
            return
        good, bad = strings.get((i+5)*4), strings.get((i+11)*4)
        if not fmt(good, "xx") or not fmt(bad, "d"):
            return
        if entries and (good, bad) != (success, failure):
            return
        success, failure = good, bad
        entries.append(dict(register=reg, value=value, offset=i*4))
    return dict(writes=entries, success=success, failure=failure)


def imm(n):
    return str(n) if n < 10 else hex(n)


def fmt(text, args):
    return bool(text and text.count("%") == len(args) and "".join(re.findall("%([sdx])", text)) == args)


def body(cs, image, rows, name):
    span = rows.get(name, {}).get("stock", {})
    if "size" not in span or span.get("reason") or not image.addr(name):
        return [], {}
    return arm_callbacks.decode(cs, image.data, image.origin, image.names, span)


def table(image, owner):
    raw = image.blob(owner)
    if len(raw) != 112:
        return
    slots = struct.unpack("<28I", raw)
    if {i for i, v in enumerate(slots) if v} != {2, 3, 7, 13, 23}:
        return
    probe, remove, match, ids = (image.symbol(slots[i]) for i in (2, 3, 13, 23))
    title = image.string(slots[7])
    if not (probe and remove and match and ids and identifier(title) and len(title) < 20):
        return
    of = image.blob(match)
    if len(of) != 392 or image.blob(ids) != title.encode("ascii").ljust(48, b"\0"):
        return
    compat = image.string(slots[13]+64)
    if (not compat or len(compat) >= 128 or "," not in compat
            or of != bytes(64)+compat.encode("ascii").ljust(328, b"\0")):
        return
    return dict(probe=probe, remove=remove, driver=owner, title=title, compatible=compat,
                match=match, ids=ids, tables={owner: 112, match: 392, ids: 48})


def interrupt(cs, image, rows, fn, supply, config):
    code, refs = body(cs, image, rows, fn)
    mult = arm_power.multiplier(config)
    if not mult or len(code) < 20 or (len(code)-17) % 3:
        return
    count = (len(code)-17)//3
    if not 1 <= count <= 100 or code != [
            "push {r4, r5, r6, lr}", "movw r5", "movw r0", "movt r5", "movt r0", "ldr r1, [r5]",
            "bl printk", "ldr r0, [r5]", "bl regulator_enable", "movw r6", "movw r4", "movt r6",
            "movt r4", *(["ldr r1, [r6, #4]", "mov r0, r4", "blx r1"]*count),
            "ldr r0, [r5]", "bl regulator_disable", "mov r0, #1", "pop {r4, r5, r6, pc}"]:
        return
    log = image.string(refs[16])
    if (image.symbol(refs[12]) == supply and image.symbol(refs[44]) == "arm_delay_ops"
            and refs[48] == 1000*mult and fmt(log, "d")):
        return dict(callback=fn, state=supply, delay_ms=count, multiplier=mult, log=log)


def match(cs, image, rows, init, config):
    code, refs = body(cs, image, rows, init)
    if code != ["push {r7, lr}", "movw r0", "movw r1", "movt r0", "movt r1", "bl printk",
                "movw r1", "mov r0, #0", "movt r1", "pop {r7, lr}", "b i2c_register_driver"]:
        return
    owner, message = image.symbol(refs[32]), image.string(refs[12])
    if not owner or image.string(refs[16]) != init or not fmt(message, "s"):
        return
    call = image.symbols.get("__initcall_"+init+"6")
    if (not call or call[1]-call[0] != 4 or not 0 <= call[0] <= len(image.data)-4
            or struct.unpack_from("<I", image.data, call[0])[0] != image.addr(init)):
        return
    plan = table(image, owner)
    if not plan:
        return
    exit_name = init[:-4]+"exit"
    code, refs = body(cs, image, rows, exit_name)
    if code != ["movw r0", "movt r0", "b i2c_del_driver"] or image.symbol(refs[4]) != owner:
        return
    probe, remove = plan["probe"], plan["remove"]
    code, refs = body(cs, image, rows, remove)
    if len(code) not in (21, 25):
        return
    irq = len(code) == 21
    enter, leave = image.string(refs.get(20, 0)), image.string(refs.get(len(code)*4-20, 0))
    if (not fmt(enter, "s") or not fmt(leave, "s") or image.string(refs.get(16, 0)) != remove
            or image.string(refs.get(len(code)*4-16, 0)) != remove
            or code[2] != "ldr r4, [r0, #0x78]"
            or [i for i in code if i.startswith("bl ")] != ["bl printk"]+["bl gpio_free"]*(1 if irq else 2)
            + ["bl kfree", "bl printk"]):
        return
    code, refs = body(cs, image, rows, probe)
    if not code or image.symbol(refs.get(16)) != "__stack_chk_guard":
        return
    strings = {p: image.string(a) for p, a in refs.items()}
    transfer = transfers(code, image.addr(probe), strings)
    if not transfer:
        return
    calls = [ins[3:] for ins in code if ins.startswith("bl ")]
    common = ["devm_kmalloc", "printk", "regulator_get"]
    pins = ["of_get_named_gpio_flags"]*2
    requests = ["gpio_request"]*2
    output = ["gpio_to_desc", "gpiod_direction_output_raw"]
    read = ["gpio_to_desc", "gpiod_get_raw_value"]
    if irq:
        expected = (["printk"]+common+["regulator_get", "printk"]+pins+["printk"]+requests
                    +["printk"]*2+["regulator_enable"]+output+["gpio_to_desc", "gpiod_export",
                      "gpio_to_desc", "gpiod_direction_input", "gpio_to_desc", "gpiod_to_irq",
                      "request_threaded_irq", "printk"]+read+["printk"])
        offsets = dict(pre=32, addr=92, regulator=112, second=128, voltage=156, pin0=176,
                       pin1=212, irq_number=244, label0=272, label1=292, request_error=324,
                       alloc_error=344, enable=372, irq_name=456, irq_success=496, irq_failure=508, report=536)
        flags, client = refs.get(52), image.symbol(refs.get(260))
        callback, supply = image.symbol(refs.get(460)), image.symbol(refs.get(172))
        if (not callback or not supply or code[14] != "mov r1, #0x10"
                or code[117:120] != ["mov r1, #0", "movw r3, #0x2001", "bl request_threaded_irq"]):
            return
        plan["irq"] = interrupt(cs, image, rows, callback, supply, config)
        if not plan["irq"]:
            return
    else:
        expected = common+pins+requests+["printk"]*4+["regulator_enable"]+output*2+read*2+["printk"]
        offsets = dict(addr=80, regulator=100, pin0=116, pin1=148, label0=188, label1=212, marker=228,
                       request_error=256, alloc_error=280, enable=308, report=400)
        flags, client = refs.get(36), image.symbol(refs.get(180))
        if code[11] != "mov r1, #0xc":
            return
    expected += ["i2c_master_send", "printk", "printk"]*len(transfer["writes"])+["printk", "__stack_chk_fail"]
    if calls != expected or not client or not flags:
        return
    params = {name: strings.get(off) for name, off in offsets.items()}
    params["done"] = strings.get(len(code)*4-40)
    formats = dict(addr="sx", request_error="sd", alloc_error="s", enable="s", done="s",
                   report="dd" if irq else "ddd", voltage="d", irq_number="d")
    if (any(not fmt(s, formats.get(key, "")) for key, s in params.items())
            or sum(s == probe for s in strings.values()) != 5):
        return
    states = [client]+([supply] if irq else [])
    for state in states:
        info = image.symbols.get(state)
        if not info or info[2] != "B" or info[1]-info[0] != 4:
            return
    functions = dict(init=init, exit=exit_name, probe=probe, remove=remove)
    if irq:
        functions["thread"] = callback
    if len(set(functions.values())) != len(functions):
        return
    return dict(**plan, family="i2c-gpio", functions=functions, client=client, state_symbols=states,
                strings=params, allocation_flags=flags, init_message=message, enter=enter, leave=leave, **transfer)


def candidates(cs, image, rows, config):
    plans = []
    for name, row in rows.items():
        if row["stock"].get("size") == 44 and identifier(name) and name.endswith("_init"):
            plan = match(cs, image, rows, name, config)
            if plan:
                plans.append(plan)
    return plans


def kernel_source(meta, rows, quote):
    f = meta["functions"]
    s = {k: quote(v) for k, v in meta["strings"].items()}
    irq = meta.get("irq")
    second = "irq_gpio" if irq else "second_gpio"
    extra = "    struct regulator *irq_supply;\n" if irq else ""
    writes = "\n".join(f"    write_register(client, 0x{pair['register']:02x}, 0x{pair['value']:02x});"
                       for pair in meta["writes"])
    pre = get_supply = gpio_log = marker = handler = free_second = ""
    if irq:
        pre = f"    printk({s['pre']});\n"
        get_supply = f"""    state->irq_supply = regulator_get(dev, {s['second']});
    printk({s['voltage']}, (int)state->irq_supply);
    {irq['state']} = state->irq_supply;
"""
        gpio_log = f"    printk({s['irq_number']}, state->irq_gpio);\n"
        handler = f"""struct regulator *{irq['state']};

static irqreturn_t {irq['callback']}(int irq, void *arg)
{{
    int i;

    BUILD_BUG_ON(UDELAY_MULT != {irq['multiplier']});
    printk({quote(irq['log'])}, (int){irq['state']});
    regulator_enable({irq['state']});
    for (i = 0; i < {irq['delay_ms']}; i++)
        udelay(1000);
    regulator_disable({irq['state']});
    return IRQ_HANDLED;
}}

"""
        setup = f"""        gpio_export(state->irq_gpio, true);
        gpio_direction_input(state->irq_gpio);
        rc = request_threaded_irq(gpio_to_irq(state->irq_gpio), NULL, {irq['callback']},
                                  IRQF_TRIGGER_RISING | IRQF_ONESHOT, {s['irq_name']}, state);
        if (rc < 0)
            printk({s['irq_failure']});
        else
            printk({s['irq_success']});
        printk({s['report']}, gpio_get_value(state->enable_gpio), rc);"""
    else:
        marker = f"    printk({s['marker']});\n"
        setup = f"""        rc = gpio_direction_output(state->second_gpio, 1);
        printk({s['report']}, gpio_get_value(state->second_gpio),
               gpio_get_value(state->enable_gpio), rc);"""
        free_second = """    if (gpio_is_valid(state->second_gpio))
        gpio_free(state->second_gpio);
"""
    return f"""/* Private ARM driver trial. Preserve the observed error paths and return value.
 * Review GPIO, interrupt, regulator and managed allocation lifetimes before use. */
#include <linux/delay.h>
#include <linux/gpio.h>
#include <linux/i2c.h>
#include <linux/interrupt.h>
#include <linux/module.h>
#include <linux/of_gpio.h>
#include <linux/regulator/consumer.h>
#include <linux/slab.h>

struct chip_state {{
    int enable_gpio;
    int {second};
    struct regulator *supply;
{extra}}};

struct i2c_client *{meta['client']};
{handler}
static inline void write_register(struct i2c_client *client, u8 reg, u8 value)
{{
    const char command[2] = {{ reg, value }};
    int rc = i2c_master_send(client, command, sizeof(command));

    if (rc <= 0)
        printk({quote(meta['failure'])}, rc);
    else
        printk({quote(meta['success'])}, reg, value);
}}

static int {f['probe']}(struct i2c_client *client, const struct i2c_device_id *id)
{{
    struct device *dev = &client->dev;
    struct device_node *node = dev->of_node;
    struct chip_state *state;
    int rc;

    BUILD_BUG_ON(sizeof(*state) != {16 if irq else 12});
    BUILD_BUG_ON(offsetof(struct i2c_client, dev) != 32);
    BUILD_BUG_ON(offsetof(struct device, of_node) + 32 != 348);
    BUILD_BUG_ON(offsetof(struct device, driver_data) + 32 != 120);
    BUILD_BUG_ON((GFP_KERNEL | __GFP_ZERO) != {meta['allocation_flags']:#x});
{pre}    state = devm_kzalloc(dev, sizeof(*state), GFP_KERNEL);
    if (!state) {{
        printk({s['alloc_error']}, __func__);
        return -ENOMEM;
    }}
    printk({s['addr']}, __func__, client->addr);
    state->supply = regulator_get(dev, {s['regulator']});
{get_supply}    state->enable_gpio = of_get_named_gpio(node, {s['pin0']}, 0);
    state->{second} = of_get_named_gpio(node, {s['pin1']}, 0);
{gpio_log}    i2c_set_clientdata(client, state);
    {meta['client']} = client;

    /* Only the second request determines whether setup runs. */
    gpio_request(state->enable_gpio, {s['label0']});
    rc = gpio_request(state->{second}, {s['label1']});
{marker}    if (rc) {{
        printk({s['request_error']}, __func__, state->enable_gpio);
    }} else {{
        printk({s['enable']}, __func__);
        regulator_enable(state->supply);
        gpio_direction_output(state->enable_gpio, 1);
{setup}
    }}

    /* Both paths issue all transfers. Their results are logged separately. */
{writes}
    printk({s['done']}, __func__);
    return rc;
}}

static int {f['remove']}(struct i2c_client *client)
{{
    struct chip_state *state = i2c_get_clientdata(client);

    BUILD_BUG_ON(ARCH_NR_GPIOS != 1024);
    printk({quote(meta['enter'])}, __func__);
    if (gpio_is_valid(state->enable_gpio))
        gpio_free(state->enable_gpio);
{free_second}    kfree(state);
    printk({quote(meta['leave'])}, __func__);
    return 0;
}}

static const struct i2c_device_id {meta['ids']}[] = {{
    {{ {quote(meta['title'])}, 0 }},
    {{ }}
}};

static struct of_device_id {meta['match']}[] = {{
    {{ .compatible = {quote(meta['compatible'])} }},
    {{ }}
}};

static struct i2c_driver {meta['driver']} = {{
    .driver = {{
        .name = {quote(meta['title'])},
        .of_match_table = {meta['match']},
    }},
    .probe = {f['probe']},
    .remove = {f['remove']},
    .id_table = {meta['ids']},
}};

static int __init {f['init']}(void)
{{
    printk({quote(meta['init_message'])}, __func__);
    return i2c_add_driver(&{meta['driver']});
}}

static void __exit {f['exit']}(void)
{{
    i2c_del_driver(&{meta['driver']});
}}
module_init({f['init']});
module_exit({f['exit']});
"""

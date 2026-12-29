"""Recognize bounded ARM sysfs and platform callbacks including error paths."""
import re

from . import driver


def decode(cs, data, origin, labels, span):
    """Keep operands and every branch edge. Pair split address loads by register."""
    from capstone import arm
    pos, size = span["offset"], span["size"]
    start = origin+pos
    code, low, constants = [], {}, {}
    standalone = {}
    for ins in cs.disasm(data[pos:pos+size], start):
        mnemonic, ops = ins.mnemonic, ins.operands
        text = ins.op_str
        if mnemonic in ("bl", "b", "beq", "bne", "bls", "bhi") and ops[0].type == arm.ARM_OP_IMM:
            addr = ops[0].imm & 0xffffffff
            text = f"+{addr-start:x}" if start <= addr < start+size else labels.get(addr, "?")
        elif mnemonic in ("movw", "movt"):
            reg = ops[0].reg
            text = ins.reg_name(reg)
            if mnemonic == "movw":
                low[reg] = ops[1].imm, len(code)
                standalone[len(code)] = ins.op_str
            elif reg in low:
                value, first = low.pop(reg)
                standalone.pop(first)
                constants[ins.address-start] = (ops[1].imm << 16) | value
        else:
            for reg in ins.regs_access()[1]:
                low.pop(reg, None)
        code.append(mnemonic+" "+text)
    if len(code)*4 != size:
        return [], {}
    for index, operands in standalone.items():
        code[index] = "movw "+operands
    return code, constants


def write_pattern(code, constants):
    """Match the update between parse success and stack check. Reject extra side effects."""
    body = code[21:-7]
    # Only aligned, non-overlapping word fields on the same object.
    offsets = []
    for i, text in enumerate(body):
        match = re.fullmatch(r"((?:ldr|str|strne) r[12], )\[r0, #(0x[0-9a-f]+|[0-9]+)\]", text)
        if match:
            offset = int(match[2], 0)
            if offset % 4:
                return None
            offsets.append(offset)
            body[i] = match[1]+"[field]"
    end = f"+{(len(code)-7)*4:x}"
    test = ["movw r0", "ldr r1, [sp]", "movt r0", "ldr r0, [r0]", "ldr r2, [field]", "cmp r2, r1"]
    commit = ["str r1, [field]", "mov r1, #1", "str r1, [field]"]
    if body[:6] == test and len(offsets) == 3 and offsets[0] == offsets[2]:
        value, dirty, _ = offsets
        if body[6:] == ["movne r2, #1", "strne r2, [field]", "strne r1, [field]"]:
            return "if-changed", value, dirty, constants.get(0x5c), 1
        if (len(body) == 12 and body[6:9] == ["beq "+end, "mov r2, #1", "str r2, [field]"]
                and body[10:] == ["mul r1, r1, r2", "str r1, [field]"]):
            scale = re.fullmatch(r"mov r2, #(0x[0-9a-f]+|[0-9]+)", body[9])
            if scale and 1 < int(scale[1], 0) < 2**31:
                return "if-changed", value, dirty, constants.get(0x5c), int(scale[1], 0)
    if len(offsets) != 2:
        return None
    if body == ["ldr r1, [sp]", "movw r0", "movt r0", "cmp r1, #0", "beq +7c", "sub r1, r1, #1",
                "ldr r0, [r0]", "clz r1, r1", "lsr r1, r1, #5", "b +84", "ldr r0, [r0]", "mov r1, #2",
                *commit]:
        return "map-0-1", *offsets, constants.get(0x5c), None
    if body == ["ldr r2, [sp]", "movw r0", "movw r1", "movt r0", "movt r1", "bl printk",
                "ldr r1, [sp]", "orr r0, r1, #1", "cmp r0, #3", "bne +8c", "movw r0", "mov r1, #3",
                "movt r0", "b +9c", "movw r0", "cmp r1, #1", "movt r0", "movwne r1, #2", "ldr r0, [r0]",
                *commit] and constants.get(0x84) == constants.get(0x94):
        return "map-1-2-3", *offsets, constants.get(0x84), None


def pointer_offset(text):
    match = re.fullmatch(r"ldr r0, \[r0(?:, #(0x[0-9a-f]+|\d+))?\]", text)
    if match:
        offset = int(match[1] or "0", 0)
        if offset % 4 == 0:
            return offset


def switch_callback(cs, data, origin, labels, name, span, roles, c_string):
    """Two-state GPIO display or first-byte command dispatch with a logged default."""
    code, constants = decode(cs, data, origin, labels, span)

    def literal(at):
        return driver.literal(data, constants.get(at, origin-1)-origin)

    args = "struct device *dev, struct device_attribute *attr"
    if len(code) == 16 and "show" in roles:
        private, gpio = pointer_offset(code[1]), pointer_offset(code[3])
        if None in (private, gpio) or code != [
                "push {r4, lr}", code[1], "mov r4, r2", code[3], "bl gpiod_get_value", "movw r1", "movw r2",
                "cmp r0, #0", "movt r1", "movt r2", "mov r0, r4", "moveq r2, r1", "movw r1", "movt r1",
                "pop {r4, lr}", "b sprintf"]:
            return None
        low, high, fmt = literal(0x20), literal(0x24), literal(0x34)
        if not low or not high or not re.fullmatch("[^%]*%s[^%]*", fmt or ""):
            return None
        source = (f"long {name}({args}, char *buf)\n{{\n"
                  f"    char *state = *(char **)((char *)dev + {private:#x});\n"
                  f"    struct gpio_desc *pin = *(struct gpio_desc **)(state + {gpio:#x});\n\n"
                  f"    return sprintf(buf, {c_string(fmt)}, gpiod_get_value(pin) ? {c_string(high)} : {c_string(low)});\n}}\n")
        return dict(rule="sysfs-gpio-read", private_offset=private, gpio_offset=gpio, low=low, high=high,
                    format=fmt, source=source)
    if len(code) != 19 or "store" not in roles:
        return None
    private = pointer_offset(code[3])
    ret = ["mov r0, r4", "pop {r4, pc}"]
    if private is None or code != [
            "push {r4, lr}", "ldrb r1, [r2]", "mov r4, r3", code[3], "cmp r1, #0x30", "beq +2c",
            "cmp r1, #0x31", "bne +38", code[8], *ret, code[11], *ret, "movw r0", "movt r0", "bl printk", *ret]:
        return None
    if not all(re.fullmatch(r"bl [a-zA-Z_]\w*", code[i], re.ASCII) for i in (8, 11)):
        return None
    high, low, error = code[8][3:], code[11][3:], literal(0x3c)
    if not error or "%" in error or len({high, low, name}) < 3:
        return None
    source = (f"long {name}({args},\n        const char *buf, unsigned int count)\n{{\n"
              f"    void *state = *(void **)((char *)dev + {private:#x});\n\n"
              f"    if (buf[0] == '1')\n        {high}(state);\n"
              f"    else if (buf[0] == '0')\n        {low}(state);\n"
              f"    else\n        printk({c_string(error)});\n    return count;\n}}\n")
    return dict(rule="sysfs-binary-command", private_offset=private, high=high, low=low,
                error_format=error, source=source)


def platform_callback(cs, data, origin, labels, name, span, slots, c_string):
    """Use the first five platform_driver pointers in classic 32-bit kernel headers."""
    code, constants = decode(cs, data, origin, labels, span)
    if len(code) == 11 and slots == {8}:
        private = pointer_offset(code[2])
        device = re.fullmatch(r"add r0, r4, #(0x[0-9a-f]+|\d+)", code[7])
        attr = labels.get(constants.get(0x20), "")
        if (private is None or not device or not re.fullmatch(r"dev_attr_\w+", attr, re.ASCII)
                or not re.fullmatch(r"bl [a-zA-Z_]\w*", code[5], re.ASCII)
                or code != ["push {r4, lr}", "mov r4, r0", code[2], "cmp r0, #0", "popeq {r4, pc}",
                            code[5], "movw r1", code[7], "movt r1", "pop {r4, lr}", "b device_remove_file"]):
            return None
        off, release = int(device[1], 0), code[5][3:]
        if off % 4 or off >= private or release == name:
            return None
        source = (f"extern struct device_attribute {attr};\n"
                  f"void {name}(struct platform_device *pdev)\n{{\n"
                  f"    void *state = *(void **)((char *)pdev + {private:#x});\n\n"
                  "    if (state) {\n"
                  f"        {release}(state);\n"
                  f"        device_remove_file((struct device *)((char *)pdev + {off:#x}), &{attr});\n"
                  "    }\n}\n")
        return dict(rule="platform-shutdown", private_offset=private, device_offset=off,
                    attribute_symbol=attr, release=release, source=source)
    if slots not in ({12}, {16}) or code != [
            "push {r4, lr}", "sub sp, sp, #0x18", "movw r4", "movt r4", "ldr r0, [r4]", "str r0, [sp, #0x14]",
            "mov r0, sp", "bl current_kernel_time64", "ldr r2, [sp]", "movw r0", "movw r1", "movt r0", "movt r1",
            "bl printk", "ldr r0, [r4]", "ldr r1, [sp, #0x14]", "subs r0, r0, r1", "moveq r0, #0",
            "addeq sp, sp, #0x18", "popeq {r4, pc}", "bl __stack_chk_fail"]:
        return None
    if labels.get(constants.get(12)) != "__stack_chk_guard":
        return None
    fmt = driver.literal(data, constants[0x2c]-origin)
    if (driver.literal(data, constants[0x30]-origin) != name or
            not re.fullmatch("[^%]*%s[^%]*%ld[^%]*", fmt or "")):
        return None
    extra = ", pm_message_t state" if slots == {12} else ""
    source = (f"int {name}(struct platform_device *pdev{extra})\n{{\n"
              "    struct timespec64 now = current_kernel_time64();\n\n"
              f"    printk({c_string(fmt)}, __func__, (long)now.tv_sec);\n"
              "    return 0;\n}\n")
    return dict(rule="platform-pm-time", slot=next(iter(slots)), format=fmt, source=source)


def mapped_values(mode):
    """Keep the first decision separate from the equality on the other path."""
    return {
        "map-0-1": ("value == 0", 2, "value == 1 ? 1 : 0"),
        "map-1-2-3": ("value == 2 || value == 3", 3, "value == 1 ? 1 : 2"),
    }[mode]


def infer(cs, data, origin, labels, name, span, c_string):
    code, constants = decode(cs, data, origin, labels, span)
    if not code:
        return None
    frame = next((fp for fp in ("r7", "fp") if code[0] == "push {r4, r5, "+fp+", lr}"), None)
    if not frame or code[1:21] != [
            "sub sp, sp, #8", "movw r5", "mov r0, r2", "movt r5", "mov r2, sp", "ldr r1, [r5]",
            "mov r4, r3", "str r1, [sp, #4]", "mov r1, #0", "str r1, [sp]", "mov r1, #0",
            "bl kstrtoint", "cmp r0, #0", "beq +54", "movw r0", "movw r1", "movt r0", "movt r1",
            "bl printk", f"b +{(len(code)-7)*4:x}"]:
        return None
    if code[-7:] != ["ldr r0, [r5]", "ldr r1, [sp, #4]", "subs r0, r0, r1", "moveq r0, r4",
                     "addeq sp, sp, #8", "popeq {r4, r5, "+frame+", pc}", "bl __stack_chk_fail"]:
        return None
    if labels.get(constants.get(0x10)) != "__stack_chk_guard":
        return None
    pattern = write_pattern(code, constants)
    if not pattern:
        return None
    mode, field, dirty, address, scale = pattern
    variable = labels.get(address, "")
    if not re.fullmatch(r"[a-zA-Z_]\w*", variable, re.ASCII) or field == dirty:
        return None

    def literal(at):
        return driver.literal(data, constants.get(at, origin-1)-origin)

    error = literal(0x44)
    if literal(0x48) != name or not re.fullmatch("[^%]*%s[^%]*", error or ""):
        return None
    info = None
    if mode == "map-1-2-3":
        info = literal(0x60)
        if literal(0x64) != name or not re.fullmatch("[^%]*%s[^%]*%d[^%]*", info or ""):
            return None
    log = f"    printk({c_string(info)}, __func__, value);\n" if info else ""
    declarations = ""
    if mode == "if-changed":
        declarations = "    int *field;\n    volatile int *dirty;\n"
        expression = "value" if scale == 1 else f"(int)((unsigned int)value * {scale}u)"
        update = (f"    field = (int *)({variable} + {field:#x});\n"
                  f"    dirty = (int *)({variable} + {dirty:#x});\n"
                  "    if (*field != value) {\n"
                  "        *dirty = 1;\n"
                  f"        *(volatile int *)field = {expression};\n"
                  "    }\n")
    else:
        condition, first, other = mapped_values(mode)
        update = (f"    if ({condition})\n"
                  f"        *(volatile int *)({variable} + {field:#x}) = {first};\n"
                  f"    else\n"
                  f"        *(int *)({variable} + {field:#x}) = {other};\n"
                  f"    *(volatile int *)({variable} + {dirty:#x}) = 1;\n")
    source = (f"extern unsigned char *{variable};\n"
              f"long {name}(struct device *dev, struct device_attribute *attr,\n"
              "        const char *buf, unsigned int count)\n"
              "{\n    int value = 0;\n"
              f"{declarations}\n"
              "    if (kstrtoint(buf, 0, &value)) {\n"
              f"        printk({c_string(error)}, __func__);\n"
              "        return count;\n    }\n"
              f"{log}{update}    return count;\n}}\n")
    return dict(rule="sysfs-integer-write", global_name=variable, field_offset=field, flag_offset=dirty,
                update=mode, multiplier=scale, error_format=error, value_format=info, source=source)

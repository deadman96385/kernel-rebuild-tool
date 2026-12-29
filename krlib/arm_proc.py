"""Recover a bounded single_open procfs reader from legacy ARM stock evidence."""
import re
import struct

from .arm_callbacks import decode
from .arm_supply import identifier


def match(cs, image, rows, init):
    """Join the initcall, proc_create, file_operations, single_open and seq_printf."""
    def body(name, size):
        span = rows.get(name, {}).get("stock", {})
        if span.get("size") != size or not image.addr(name):
            return [], {}
        return decode(cs, image.data, image.origin, image.names, span)

    code, refs = body(init, 84)
    if not code or code[0] not in ("push {r7, lr}", "push {fp, lr}"):
        return
    if code[1:] != ["sub sp, sp, #8", "mov r0, #0", "movw r3", "str r0, [sp]", "movw r0",
                    "movt r0", "movt r3", "mov r1, #0", "mov r2, #0", "bl proc_create_data",
                    "cmp r0, #0", "bne +48", "movw r0", "movw r1", "movt r0", "movt r1",
                    "bl printk", "mov r0, #0", "add sp, sp, #8", code[0].replace("push", "pop").replace("lr}", "pc}")]:
        return
    node, error = image.string(refs[24]), image.string(refs[60])
    if (not identifier(node) or image.string(refs[64]) != init or not re.fullmatch(r"[^%]*%s[^%]*", error or "")
            or node not in error or not init.endswith("_init")):
        return
    ops = image.symbol(refs[28])
    raw = image.blob(ops)
    if len(raw) != 120:
        return
    slots = struct.unpack("<30I", raw)
    op = image.symbol(slots[12])
    if (any(x for i, x in enumerate(slots) if i not in (2, 12))
            or image.symbol(slots[2]) != "seq_read" or not op):
        return
    code, refs = body(op, 20)
    if code != ["mov r0, r1", "movw r1", "movt r1", "mov r2, #0", "b single_open"]:
        return
    show = image.symbol(refs[8])
    code, refs = body(show, 36)
    if (not code or code[0] not in ("push {r7, lr}", "push {fp, lr}")
            or code[1:] != ["movw r1", "movt r1", "ldr r2, [r1]", "movw r1", "movt r1", "bl seq_printf",
                           "mov r0, #0", code[0].replace("push", "pop").replace("lr}", "pc}")]):
        return
    fmt, state = image.string(refs[20]), image.symbol(refs[8])
    if fmt not in ("%d", "%d\n") or not state or len(image.blob(state)) != 4 or image.symbols[state][2] != "D":
        return
    exit_name = init[:-4]+"exit"
    # A name alone cannot justify an empty exit. Require exactly one returning instruction.
    if body(exit_name, 4)[0] != ["bx lr"]:
        return
    call = image.symbols.get("__initcall_"+init+"6")
    if (not call or call[1]-call[0] != 4 or not 0 <= call[0] <= len(image.data)-4
            or struct.unpack_from("<I", image.data, call[0])[0] != image.addr(init)):
        return
    return dict(family="proc-single-int", node=node, error=error, fmt=fmt, state=state,
                initial=struct.unpack("<i", image.blob(state))[0], ops=ops, external_callbacks=["seq_read"],
                tables={ops: 120, state: 4}, functions=dict(init=init, exit=exit_name, open=op, show=show))


def candidates(cs, image, rows):
    plans = []
    for name, row in rows.items():
        if row["stock"].get("size") == 84 and identifier(name) and name.endswith("_init"):
            plan = match(cs, image, rows, name)
            if plan:
                plans.append(plan)
    return plans


def kernel_source(meta, rows, quote):
    f = meta["functions"]
    return f"""/* Private procfs reconstruction. Verify other users of the shared value.
 * Stock supplies no release callback and does not remove the entry on exit. */
#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>

int {meta['state']} = {meta['initial']};

static int {f['show']}(struct seq_file *seq, void *unused)
{{
    seq_printf(seq, {quote(meta['fmt'])}, {meta['state']});
    return 0;
}}

static int {f['open']}(struct inode *inode, struct file *file)
{{
    return single_open(file, {f['show']}, NULL);
}}

static const struct file_operations {meta['ops']} = {{
    .read = seq_read,
    .open = {f['open']},
}};

static int __init {f['init']}(void)
{{
    BUILD_BUG_ON(sizeof(struct file_operations) != 120);
    BUILD_BUG_ON(offsetof(struct file_operations, read) != 8);
    BUILD_BUG_ON(offsetof(struct file_operations, open) != 48);
    if (!proc_create({quote(meta['node'])}, 0, NULL, &{meta['ops']}))
        printk({quote(meta['error'])}, __func__);
    return 0;
}}

static void __exit {f['exit']}(void)
{{
    /* The complete stock exit function returns immediately. */
    return;
}}
module_init({f['init']});
module_exit({f['exit']});
"""

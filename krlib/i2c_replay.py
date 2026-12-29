"""Offline A32 replay for I2C register sequences. No hardware or real kernel calls."""
import re
import struct

from . import driver
from .supply_replay import Machine, STACK, STATE, compare, word

CLIENT, NODE, REGULATOR, DELAY = 0xd00000, 0xe00000, 0xf00000, 0x3000000


class Device(Machine):
    """Observe state accesses, callbacks, command bytes, service arguments and logs."""
    def __init__(self, code, start, symbols, strings, rodata, row):
        meta, role = row
        self.role = role
        self.services = ["printk"]
        if role == "probe":
            self.services.extend(("devm_kmalloc", "regulator_get", "of_get_named_gpio_flags",
                                  "gpio_request", "regulator_enable", "gpio_to_desc",
                                  "gpiod_direction_output_raw", "gpiod_get_raw_value", "i2c_master_send"))
            if meta.get("irq"):
                self.services.extend(("gpiod_export", "gpiod_direction_input", "gpiod_to_irq", "request_threaded_irq"))
        elif role == "thread":
            self.services.extend(("regulator_enable", "regulator_disable"))
        else:
            self.services.extend(dict(init=["i2c_register_driver"], exit=["i2c_del_driver"],
                                      remove=["gpio_free", "kfree"])[role])
        super().__init__(code, start, symbols, strings, rodata, meta)
        self.globals = {symbols[n]: n for n in meta["state_symbols"]}
        self.guard = symbols["__stack_chk_guard"]
        self.length = 16 if meta.get("irq") else 12
        if role == "thread":
            self.calls[DELAY] = "delay"
            self.load(DELAY, bytes(4))
            self.load(symbols["arm_delay_ops"]+4, word(DELAY))

    @staticmethod
    def cases(row):
        meta, role = row
        if role == "probe":
            for name in ("normal", "no-memory", "first-request", "second-request", "enable",
                         "first-output", "second-output", "invalid-pin"):
                yield (name,)
            if meta.get("irq"):
                yield ("irq-failed",)
                yield ("irq-positive",)
            for i in range(len(meta["writes"])):
                for result in (-5, 0, 1):
                    yield ("send", i, result)
        elif role == "remove":
            for a in (-1, 0, 1023, 1024):
                for b in (-1, 1023, 1024):
                    yield (a, b)
        elif role == "init":
            yield (0,)
            yield (-16,)
        elif role == "thread":
            yield ("normal",)
            yield ("enable",)
        else:
            yield ("exit",)

    def prepare(self, case):
        self.case = case
        self.sends = self.gets = self.requests = self.outputs = self.regulators = 0
        self.load(CLIENT, bytes(512))
        self.load(CLIENT+2, struct.pack("<H", 0x37))
        self.load(CLIENT+348, word(NODE))
        self.load(self.guard, word(0xeabb3129))
        for addr, name in self.globals.items():
            self.load(addr, word(REGULATOR+16 if self.role == "thread" else 0))
        if self.role == "remove":
            self.load(CLIENT+120, word(STATE))
            self.load(STATE, word(case[0])+word(case[1]))
        if self.role == "thread":
            return [23, STATE, 0, 0]
        return [CLIENT, self.symbols[self.row["ids"]], 0, 0]

    def access(self, uc, kind, addr, size, value, context):
        import unicorn as u
        if addr == self.guard and size == 4 and kind == u.UC_MEM_READ:
            return
        if (self.role == "thread" and addr == self.symbols["arm_delay_ops"]+4 and
                size == 4 and kind == u.UC_MEM_READ):
            self.effects.append(["delay-op"])
            return
        if addr in self.globals and size == 4:
            location = self.globals[addr]
        elif CLIENT <= addr <= CLIENT+512-size:
            location = ["client", addr-CLIENT]
        elif STATE <= addr < STATE+4096:
            if addr+size > STATE+self.length:
                raise ValueError("unexpected state offset")
            location = ["state", addr-STATE]
        else:
            return super().access(uc, kind, addr, size, value, context)
        if kind == u.UC_MEM_WRITE:
            self.effects.append(["store", location, size, value & ((1 << (size*8))-1)])
        else:
            self.effects.append(["load", location, size])

    def literal(self, address):
        base, data = self.strings
        text = driver.literal(data, address-base)
        if not text:
            raise ValueError("unresolved string")
        return text

    def service(self, name, args):
        from unicorn import arm_const as a
        x, y, z, w = args
        case = self.case[0]
        result = 0
        if name == "printk":
            message = self.literal(x)
            fields = re.findall("%([sdx])", message)
            if len(fields) != message.count("%") or len(fields) > 3:
                raise ValueError("unsupported format")
            args = [message]+[self.literal(v) if kind == "s" else v for kind, v in zip(fields, args[1:])]
            result = 13
        elif name == "devm_kmalloc":
            args = [x, y, z]
            if y != self.length or x != CLIENT+32:
                raise ValueError("unexpected allocation")
            self.load(STATE, bytes(y))
            result = 0 if case == "no-memory" else STATE
        elif name == "regulator_get":
            args = [x, self.literal(y)]
            result = REGULATOR+16*self.regulators
            self.regulators += 1
        elif name == "of_get_named_gpio_flags":
            args = [x, self.literal(y), z, w]
            result = -1 if case == "invalid-pin" else 18+self.gets
            self.gets += 1
        elif name == "gpio_request":
            args = [x, self.literal(y)]
            self.requests += 1
            if case == ("first-request" if self.requests == 1 else "second-request"):
                result = -16
        elif name == "gpiod_direction_output_raw":
            args = [x, y]
            self.outputs += 1
            if case == ("first-output" if self.outputs == 1 else "second-output"):
                result = -22
        elif name == "request_threaded_irq":
            sp = self.get(a.UC_ARM_REG_SP)
            if not STACK-4096 <= sp <= STACK-8:
                raise ValueError("invalid interrupt arguments")
            title, context = struct.unpack("<II", self.cpu.mem_read(sp, 8))
            target = self.row["irq"]["callback"]
            if z != self.symbols[target]:
                raise ValueError("unexpected interrupt callback")
            args = [x, y, target, w, self.literal(title), context]
            result = {"irq-failed": -16, "irq-positive": 1}.get(case, 0)
        elif name == "i2c_master_send":
            if x != CLIENT or z != 2 or not STACK-4096 <= y <= STACK-z:
                raise ValueError("unexpected transfer buffer")
            args = [x, list(self.cpu.mem_read(y, z))]
            result = self.case[2] if case == "send" and self.case[1] == self.sends else 2
            self.sends += 1
        elif name in ("i2c_register_driver", "i2c_del_driver"):
            owner = self.row["driver"]
            if (name == "i2c_register_driver" and x != 0) or (y if self.role == "init" else x) != self.symbols[owner]:
                raise ValueError("unexpected driver")
            args = [owner]
            result = case if self.role == "init" else 0
        elif name == "gpiod_export":
            args = [x, y]
        else:
            args = [x]
            if name == "gpio_to_desc":
                result = 0x700000+x*8
            elif name == "gpiod_get_raw_value":
                result = (x >> 3) & 1
            elif name == "gpiod_to_irq":
                result = 23
            elif name == "regulator_enable" and case == "enable":
                result = -5
        self.effects.append([name, args, result])
        return result

    def execute(self, case):
        effects = super().execute(case)
        if self.role != "exit":
            effects.append(["return", self.get(self.reg[0])])
        return effects


def replay(stock, trial, meta, name):
    role, = [role for role, fn in meta["functions"].items() if fn == name]
    return compare(Device, stock, trial, (meta, role))

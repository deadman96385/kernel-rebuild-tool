"""Bounded ARM callback replay with modeled power supply and workqueue services."""
from hashlib import sha256
import json
import struct
from . import driver

STACK, STATE, OUTPUT, END, PSY = 0x800000, 0x900000, 0xa00000, 0xb00000, 0xc00000


def word(value):
    return struct.pack("<I", value & 0xffffffff)


class Machine:
    """Map just the callback and its small input buffers. Reset before every execution."""
    def __init__(self, code, start, symbols, strings, rodata, row):
        import unicorn as u
        from unicorn import arm_const as a
        self.cpu = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_ARM)
        self.start, self.stop = start, start+len(code)
        self.reg = [a.UC_ARM_REG_R0+i for i in range(13)]
        self.get, self.put = self.cpu.reg_read, self.cpu.reg_write
        self.pages, self.ro = set(), None
        self.symbols, self.row = symbols, row
        self.strings = strings
        self.load(start, code)
        if rodata and strings[1]:
            self.load(*strings)
            self.ro = (strings[0], strings[0]+len(strings[1]))
        self.load(STACK-4096, bytes(4096))
        self.load(STATE, bytes(4096))
        self.load(OUTPUT, bytes(4096))
        self.load(END, bytes(4))
        self.calls = {symbols[n]: n for n in self.services}
        for address in self.calls:
            self.load(address, bytes(4))
        self.saved = [0xe1000000+i for i in range(8)]
        self.cpu.hook_add(u.UC_HOOK_CODE, self.step)
        self.cpu.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, self.access)
        self.initial = self.cpu.context_save()

    def load(self, addr, contents):
        for page in range(addr & ~4095, addr+len(contents), 4096):
            if page not in self.pages:
                self.cpu.mem_map(page, 4096)
                self.pages.add(page)
        self.cpu.mem_write(addr, contents)

    def access(self, _, kind, addr, size, number, context):
        import unicorn as u
        if STACK-4096 <= addr <= STACK-size:
            return
        if kind == u.UC_MEM_READ:
            if self.start <= addr <= self.stop-size or self.ro and self.ro[0] <= addr <= self.ro[1]-size:
                return
            if STATE <= addr <= STATE+4096-size:
                self.effects.append(["read", addr-STATE, size])
                return
        if kind == u.UC_MEM_WRITE and addr == OUTPUT and size == 4:
            self.effects.append(["output", number & 0xffffffff])
            return
        raise ValueError("unexpected memory access")

    def step(self, _, pc, size, context):
        from unicorn import arm_const as a
        if self.start <= pc < self.stop:
            return
        if pc not in self.calls:
            raise ValueError("unexpected transfer")
        args = [self.get(reg) for reg in self.reg[:4]]
        result = self.service(self.calls[pc], args)
        for r in (1, 2, 3, 12):
            self.put(self.reg[r], 0x31000000+r)
        self.put(self.reg[0], result & 0xffffffff)
        self.put(a.UC_ARM_REG_PC, self.get(a.UC_ARM_REG_LR))

    def execute(self, case):
        from unicorn import arm_const as a
        self.cpu.context_restore(self.initial)
        self.load(STACK-4096, bytes(4096))
        self.load(OUTPUT, word(0x8fa27354))
        self.load(STATE, b"\x5a"*4096)
        self.effects = []
        args = self.prepare(case)
        for r, value in zip(self.reg, [*args, *self.saved]):
            self.put(r, value & 0xffffffff)
        self.put(a.UC_ARM_REG_SP, STACK)
        self.put(a.UC_ARM_REG_LR, END)
        self.cpu.emu_start(self.start, END, count=256)
        if (self.get(a.UC_ARM_REG_PC) != END or self.get(a.UC_ARM_REG_SP) != STACK
                or [self.get(r) for r in self.reg[4:12]] != self.saved):
            raise ValueError("return or preserved registers differ")
        return self.effects


class Getter(Machine):
    services = ("power_supply_get_drvdata",)

    @staticmethod
    def cases(row):
        maximum = (len(row["targets"])-1)*row["stride"]
        for prop in [*range(maximum+2), 0x7fffffff, 0x80000000, 0xffffffff]:
            yield (prop, None)
        for item in row["cases"]:
            points = {-2147483648, -1, 0, 1, 2, 2147483647}
            for k in ("value", "threshold"):
                if k in item:
                    points.update(item[k]+i for i in (-1, 0, 1))
            for value in sorted(points):
                yield (item["id"], value)

    def prepare(self, case):
        prop, value = case
        for item in self.row["cases"]:
            for key in ("offset", "test_offset"):
                if key in item:
                    off = item[key]
                    self.load(STATE+off, word(value if value is not None else 0x10100+off))
        return [PSY, prop, OUTPUT, 0x1313]

    def service(self, name, args):
        if name != self.services[0] or args[0] != PSY:
            raise ValueError("unexpected power supply argument")
        self.effects.append([name])
        return STATE

    def execute(self, case):
        effects = super().execute(case)
        return [*effects, ["return", self.get(self.reg[0])]]


def compare(machine, stock, trial, row):
    import unicorn
    traces = []
    try:
        original, candidate = machine(*stock, row), machine(*trial, row)
        for case in machine.cases(row):
            expected = original.execute(case)
            observed = candidate.execute(case)
            if expected != observed:
                return dict(status="different", passed=len(traces), case=list(case), stock=expected, trial=observed)
            traces.append([case, observed])
    except (ValueError, unicorn.UcError) as exc:
        return dict(status="inconclusive", passed=len(traces), detail=str(exc))
    return dict(status="sampled-equal", passed=len(traces),
                trace_sha256=sha256(json.dumps(traces, separators=(",", ":")).encode()).hexdigest())


class Work(Machine):
    services = ("power_supply_changed", "queue_delayed_work_on", "__msecs_to_jiffies", "printk")

    @staticmethod
    def cases(row):
        if not row["logs"]:
            for period in (0, 1, 5000, 0xffffffff):
                yield 0, 0, period
            return
        for capacity in (0, row["threshold"]-1, row["threshold"], row["threshold"]+1):
            for stop in range(len(row["logs"])+1):
                yield capacity, stop, 5000

    def prepare(self, case):
        capacity, self.stop_after, period = case
        self.trace_count = 0
        self.debug = self.symbols[self.row["debug"]] if self.row["logs"] else None
        start = 4 if self.row["logs"] else 56
        if self.debug:
            self.load(self.debug, word(int(bool(self.stop_after))))
            self.load(STATE+self.row["capacity"], word(capacity))
            self.load(STATE+self.row["status"], word(3))
            for item in self.row["logs"]:
                if item["offset"] not in (self.row["status"], self.row["capacity"]):
                    self.load(STATE+item["offset"], word(300+item["offset"]))
        self.load(STATE+start-4, word(0x40000+start))
        self.load(STATE+start+self.row["supply_from_work"], word(PSY))
        self.load(STATE+start+self.row["period_from_work"], word(period))
        return [STATE+start, 0, 0, 0]

    def access(self, uc, kind, addr, size, value, context):
        import unicorn as u
        if addr == self.debug and size == 4 and kind == u.UC_MEM_READ:
            self.effects.append(["debug"])
        elif STATE <= addr < STATE+4096 and size == 4 and kind == u.UC_MEM_WRITE:
            self.effects.append(["write", addr-STATE, value & 0xffffffff])
        else:
            super().access(uc, kind, addr, size, value, context)

    def service(self, name, args):
        if name == "printk":
            base, data = self.strings
            fmt = driver.literal(data, args[0]-base)
            if not fmt or not self.debug:
                raise ValueError("unknown log")
            self.effects.append([name, fmt, args[1]])
            self.trace_count += 1
            if self.trace_count == self.stop_after:
                self.load(self.debug, word(0))
            return 10
        if name == "__msecs_to_jiffies":
            self.effects.append([name, args[0]])
            return 0x10203
        self.effects.append([name, *args[:1 if name == "power_supply_changed" else 4]])
        return 1


class Remove(Machine):
    services = ("destroy_workqueue",)

    @staticmethod
    def cases(row):
        yield (0,)
        yield (0x40000,)

    def prepare(self, case):
        self.load(STATE+self.row["private_offset"], word(STATE+1024))
        self.load(STATE+1024, word(case[0]))
        return [STATE, 0, 0, 0]

    def service(self, name, args):
        self.effects.append([name, args[0]])
        return 1234

    def execute(self, case):
        return [*super().execute(case), ["return", self.get(self.reg[0])]]


class Registration(Machine):
    services = ("printk", "__platform_driver_register", "platform_driver_unregister")

    @staticmethod
    def cases(row):
        yield (0,)
        if row["target"] == "__platform_driver_register":
            yield (-19,)

    def prepare(self, case):
        self.result = case[0]
        return [0x1111, 0x2222, 0x3333, 0x4444]

    def service(self, name, args):
        if name == "printk":
            base, data = self.strings
            fmt = driver.literal(data, args[0]-base)
            if not fmt or "%" in fmt:
                raise ValueError("unexpected registration log")
            self.effects.append([name, fmt])
            return 8
        if args[0] != self.symbols[self.row["global_name"]]:
            raise ValueError("wrong platform driver")
        self.effects.append([name, *args[1:2 if name == "__platform_driver_register" else 1]])
        return self.result

    def execute(self, case):
        effects = super().execute(case)
        if self.row["target"] == "__platform_driver_register":
            effects.append(["return", self.get(self.reg[0])])
        return effects


class Reader(Machine):
    services = ("sprintf",)

    @staticmethod
    def cases(row):
        for value in (-2147483648, -1, 0, 1, 2147483647):
            yield (value,)

    def prepare(self, case):
        self.pointer = self.symbols[self.row["base"][1]]
        self.load(self.pointer, word(STATE))
        self.load(STATE+self.row["field_offset"], word(case[0]))
        return [PSY, 0, OUTPUT, 0]

    def access(self, uc, kind, addr, size, value, context):
        import unicorn as u
        if kind == u.UC_MEM_READ and addr == self.pointer and size == 4:
            self.effects.append(["global"])
        else:
            super().access(uc, kind, addr, size, value, context)

    def service(self, name, args):
        base, data = self.strings
        fmt = driver.literal(data, args[1]-base)
        if args[0] != OUTPUT or not fmt:
            raise ValueError("unknown sprintf arguments")
        self.effects.append([name, fmt, args[2]])
        return 19

    def execute(self, case):
        return [*super().execute(case), ["return", self.get(self.reg[0])]]


class Initialization(Machine):
    services = ("_dev_info", "dev_err", "devm_kmalloc", "devm_power_supply_register",
                "__alloc_workqueue_key", "init_timer_key", "queue_delayed_work_on", "sysfs_create_group",
                "sysfs_remove_group", "destroy_workqueue")

    @staticmethod
    def cases(row):
        for scenario in ("existing", "allocation", "battery", "ac", "success", "sysfs", "no-first-queue",
                         "no-second-queue", "sysfs-no-queue"):
            yield (scenario,)

    def prepare(self, case):
        self.scenario, = case
        self.guard = self.symbols["__stack_chk_guard"]
        self.pointer = self.symbols[self.row["global_name"]]
        self.load(self.guard, word(0x7e11113b))
        self.load(self.pointer, word(OUTPUT if self.scenario == "existing" else 0))
        self.load(STATE, bytes(4096))
        self.load(OUTPUT, bytes(4096))
        self.reverse = {self.symbols[n]: n for n in (self.row["bat_work"], self.row["ac_work"], "delayed_work_timer_fn")}
        self.queue = 0
        return [STATE, 0, 0, 0]

    def access(self, uc, kind, addr, size, value, context):
        import unicorn as u
        if addr == self.guard and size == 4 and kind == u.UC_MEM_READ:
            return
        if STACK-4096 <= addr <= STACK-size:
            return
        if (addr == self.pointer or STATE <= addr < STATE+512 or OUTPUT <= addr < OUTPUT+self.row["allocation_size"]):
            if addr % 4 or size != 4:
                raise ValueError("unexpected initialization access width")
            where = "global" if addr == self.pointer else f"state+{addr-OUTPUT}" if addr >= OUTPUT else f"pdev+{addr-STATE}"
            if kind == u.UC_MEM_WRITE:
                v = value & 0xffffffff
                self.effects.append(["write", where, self.reverse.get(v, v)])
            else:
                self.effects.append(["read", where])
            return
        raise ValueError("unexpected initialization memory access")

    def service(self, name, args):
        from unicorn import arm_const as a
        x, y, z, w = args
        def literal(address):
            base, data = self.strings
            s = driver.literal(data, address-base)
            if not s:
                raise ValueError("unknown service literal")
            return s
        if name in ("dev_err", "_dev_info"):
            message = literal(y)
            self.effects.append([name, x, message, literal(z) if "%s" in message else None])
        elif name == "devm_kmalloc":
            self.effects.append([name, x, y, z])
            return 0 if self.scenario == "allocation" else OUTPUT
        elif name == "devm_power_supply_register":
            desc = next((key for key in ("battery", "ac") if self.symbols[self.row[key]] == y), None)
            if not desc or not STACK-4096 <= z <= STACK-16:
                raise ValueError("unexpected supply registration")
            node, private, supplied, count = struct.unpack("<4I", self.cpu.mem_read(z, 16))
            if supplied != self.symbols[self.row["supplied_to"]]:
                raise ValueError("unexpected consumer pointer")
            self.effects.append([name, x, desc, node, private, count])
            return -19 if self.scenario == desc else PSY+int(desc == "ac")*128
        elif name == "__alloc_workqueue_key":
            sp = self.get(a.UC_ARM_REG_SP)
            if not STACK-4096 <= sp <= STACK-8:
                raise ValueError("unexpected queue arguments")
            key, title = struct.unpack("<II", self.cpu.mem_read(sp, 8))
            self.effects.append([name, literal(x), y, z, w, key, literal(title)])
            self.queue += 1
            if (self.queue == 1 and self.scenario in ("no-first-queue", "sysfs-no-queue")
                    or self.queue == 2 and self.scenario == "no-second-queue"):
                return 0
            return 0x40000+64*self.queue
        elif name in ("sysfs_create_group", "sysfs_remove_group"):
            if y != self.symbols[self.row["group"]]:
                raise ValueError("unexpected attribute group")
            self.effects.append([name, x])
            return -12 if name == "sysfs_create_group" and self.scenario.startswith("sysfs") else 0
        elif name == "destroy_workqueue":
            self.effects.append([name, x])
        else:
            self.effects.append([name, *args])
        return 0

    def execute(self, case):
        return [*super().execute(case), ["return", self.get(self.reg[0])]]


def kernel_replay(data, origin, addresses, rows, meta, obj, imports):
    """Compare each function from the same linked trial, including its internal references."""
    from elftools.elf.elffile import ELFFile
    import shutil
    from . import build, store_replay
    from .config import ConfigError
    from pathlib import Path
    try:
        import unicorn
    except ImportError:
        raise ConfigError("kernel replay requires the unicorn Python package")
    linker = shutil.which("ld.lld")
    if not linker:
        raise ConfigError("kernel replay requires ld.lld")
    extern, _, _, _, ro, strings = store_replay.link(obj, imports, linker)
    unique = {s: next(iter(items)) for s, items in addresses.items() if len(items) == 1}
    trial_symbols, bodies = dict(extern), {}
    with obj.with_suffix(".elf").open("rb") as stream:
        elf = ELFFile(stream)
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            typ, index = sym["st_info"]["type"], sym["st_shndx"]
            if typ not in ("STT_FUNC", "STT_OBJECT") or not isinstance(index, int) or not index:
                continue
            addr = sym["st_value"]
            if sym.name in trial_symbols:
                raise ConfigError(f"ambiguous trial symbol {sym.name}")
            trial_symbols[sym.name] = addr
            if typ == "STT_FUNC":
                section = elf.get_section(index)
                off = addr-section["sh_addr"]
                bodies[sym.name] = section.data()[off:off+sym["st_size"]]
    results = {}
    machines = {"sysfs-integer-read": Reader, "power-supply-switch": Getter, "supply-delayed-work": Work,
                "platform-workqueue-remove": Remove, "platform-registration": Registration}
    for name, row in rows.items():
        if name not in bodies or "offset" not in row["stock"]:
            results[name] = dict(status="inconclusive", detail="missing named body")
            continue
        off, size = row["stock"]["offset"], row["stock"]["size"]
        stock = data[off:off+size], origin+off, unique, (origin, data), False
        trial = bodies[name], trial_symbols[name], trial_symbols, (ro, strings), True
        try:
            if meta.get("family") == "i2c-gpio":
                from . import i2c_replay
                result = i2c_replay.replay(stock, trial, meta, name)
            elif name in meta["initializers"]:
                result = compare(Initialization, stock, trial, meta["initializers"][name])
            elif row.get("rule") == "sysfs-integer-write":
                result = store_replay.compare(stock, trial, row)
            elif row.get("rule") in machines:
                result = compare(machines[row["rule"]], stock, trial, row)
            else:
                result = dict(status="inconclusive", detail="no replay rule")
        except KeyError as exc:
            result = dict(status="inconclusive", detail=f"unresolved symbol {exc}")
        results[name] = result
    return dict(unicorn=unicorn.__version__, linker_sha256=build.digest(Path(linker)),
                linked_sha256=build.digest(obj.with_suffix(".elf")), functions=results)

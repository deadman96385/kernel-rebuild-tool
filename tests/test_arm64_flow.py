"""Addresses followed along branches, switches, saved registers and faults."""
import struct
import unittest

from krlib import kernel_image
from krlib.arm64_aligned import functions, objects, same_place
from krlib.arm64_flow import OTHER, Flow, bits, effects

BASE = 0xffffff8008080000
RET, CLEAR = 0xd65f03c0, 0xaa1f03e8                        # ret, mov x8, xzr
CODE, HELPER, DATA, TABLE = 0x1000, 0x1800, 0x4000, 0x5100


def adrp(reg, pc, target):
    pages = (target >> 12)-(pc >> 12)
    return 0x90000000 | (pages & 3) << 29 | (pages >> 2 & 0x7ffff) << 5 | reg


def low(reg, base, target):
    return 0x91000000 | (target & 4095) << 10 | base << 5 | reg


def ldr(reg, base, target):
    return 0xf9400000 | (target & 4095)//8 << 10 | base << 5 | reg


def jump(words):
    return 0x14000000 | words & 0x3ffffff


def call(at, target):
    return 0x94000000 | (target-at)//4 & 0x3ffffff


def cbz(reg, words):
    return 0x34000000 | words << 5 | reg


def adr(reg, words):
    return 0x10000000 | words << 5 | reg


def image(body, shift=0, table=(), extra=(), blob=()):
    """One function `f`. `body` is called with the address of a symbol by name."""
    names = dict(helper=HELPER+shift, first=DATA+shift*2, second=DATA+shift*2+64, table=TABLE+shift*2)
    raw = bytearray(0x8000)
    raw[56:60] = b"ARM\x64"
    words = body(names)
    raw[CODE:CODE+4*len(words)] = struct.pack(f"<{len(words)}I", *words)
    raw[names["helper"]:names["helper"]+4] = struct.pack("<I", RET)
    raw[names["table"]:names["table"]+len(table)] = bytes(table)
    for at, value in blob:
        raw[at:at+len(value)] = value
    symbols = [(0, "T", "_text"), (CODE, "t", "f"), (CODE+4*len(words), "t", "g"), (names["helper"], "t", "helper"),
               (names["helper"]+4, "t", "after"), (names["first"], "d", "first"), (names["second"], "d", "second"),
               (names["second"]+64, "d", "last"), *extra]
    return kernel_image.Image(bytes(raw), BASE, sorted(symbols))


def verdict(a, b, name="f"):
    row, found = next((r, f) for r, f in functions(a, b) if r["symbol"] == name)
    return row["status"], found, row.get("reason", "")


def branches(second="second", plain=False):
    """One page load used on both sides of a branch. A call on the first side ends its life there."""
    def body(n):
        return [adrp(8, CODE, n["first"]), cbz(0, 4), low(0, 8, n["first"]), call(CODE+12, n["helper"]), RET,
                CLEAR if plain else ldr(1, 8, n[second]), RET]
    return body


def saved(slot=16, clobber=None):
    """The page survives a call in a stack slot."""
    def body(n):
        return [0xf9000000 | slot//8 << 10 | 31 << 5 | 8 if i == 1 else w for i, w in enumerate((
            adrp(8, CODE, n["first"]), 0, clobber or 0xd503201f, call(CODE+12, n["helper"]),
            0xf9400000 | 2 << 10 | 31 << 5 | 9, ldr(0, 9, n["first"]), RET))]
    return body


def switch(limit=(0x7100081f, 0x54000128), index=0):       # cmp w0, #2 and b.hi to the end
    """Three cases, each with its own result."""
    def body(n):
        return [*limit, adrp(9, CODE+4*len(limit), n["table"]), low(9, 9, n["table"]), adr(10, 5),
                0x38606800 | index << 16 | 9 << 5 | 11, 0x8b0b094a, 0xd61f0140, 0xd503201f,
                0xd2800020, RET, 0xd2800040, RET]
    return body


class Follow(unittest.TestCase):
    def test_use_on_another_branch(self):
        a = image(branches())
        self.assertEqual(verdict(a, image(branches(), 0x40)), ("same", [], ""))
        self.assertEqual(verdict(a, image(branches("first"), 0x40))[1], [(20, "target", "second", "first")])

    def test_two_loads_must_both_match(self):
        def body(target):
            return lambda n: [cbz(0, 3), adrp(8, CODE+4, n["first"]), jump(2), adrp(8, CODE+12, n[target]),
                              ldr(0, 8, n["first"]), RET]
        flow = Flow(struct.unpack("<6I", image(body("first")).data[CODE:CODE+24]), CODE)
        self.assertEqual(flow.lows, {4: {1, 3}})
        self.assertEqual(verdict(image(body("first")), image(body("first"), 0x40))[0], "same")

    def test_page_on_one_path_only_is_not_settled(self):
        def body(n):
            return [cbz(0, 2), adrp(8, CODE+4, n["first"]), ldr(0, 8, n["first"]), RET]
        flow = Flow(struct.unpack("<4I", image(body).data[CODE:CODE+16]), CODE)
        self.assertEqual(flow.lows, {2: {OTHER, 1}})
        self.assertEqual(verdict(image(body), image(body, 0x40))[::2], ("unsure", "address or plain offset"))

    def test_saved_on_the_stack(self):
        a = image(saved())
        self.assertEqual(verdict(a, image(saved(), 0x40))[0], "same")
        for other in (saved(slot=24), saved(clobber=0xb90013ff), saved(clobber=0x910043ff)):    # other slot, str wzr, add sp
            self.assertEqual(verdict(image(other), image(other, 0x40))[0], "unsure")

    def test_code_without_a_way_in(self):
        def body(n):
            return [RET, CLEAR, RET]
        self.assertEqual(verdict(image(body), image(body))[0], "same")    # settled by straight comparison
        self.assertFalse(Flow([RET, CLEAR, RET]).complete)
        self.assertTrue(Flow([RET, 0xd503201f]).complete)
        self.assertTrue(Flow([RET, CLEAR, RET], CODE, fixups={CODE: CODE+4}).complete)


    def test_flow_is_reused_only_when_addresses_alone_differ(self):
        words = [adrp(8, CODE, DATA), cbz(0, 2), low(0, 8, DATA), call(CODE+12, HELPER), RET]
        flow = Flow(words, CODE)
        for i, new in ((0, adrp(8, CODE, DATA+0x3000)), (2, low(0, 8, DATA+16)), (3, call(CODE+12, HELPER+64))):
            other = [*words[:i], new, *words[i+1:]]
            again, moved = Flow(other, CODE), flow.moved(other, CODE, {})
            self.assertEqual((moved.uses, moved.lows, moved.info), (again.uses, again.lows, again.info))
        for i, new in ((0, adrp(9, CODE, DATA)), (1, cbz(0, 3)), (2, CLEAR), (3, call(CODE+12, CODE))):
            self.assertIsNone(flow.moved([*words[:i], new, *words[i+1:]], CODE, {}))
        self.assertIsNone(flow.moved(words, CODE, {CODE+8: CODE+16}))


class Switch(unittest.TestCase):
    TARGETS = bytes((0, 2, 0))

    def test_cases_are_read(self):
        a, b = image(switch(), table=self.TARGETS), image(switch(), 0x40, self.TARGETS)
        flow = Flow(struct.unpack("<13I", a.data[CODE:CODE+52]), CODE, a.data)
        self.assertEqual((flow.tables, flow.complete), ({7: (9, 11, 9)}, True))
        self.assertEqual(verdict(a, b)[0], "same")

    def test_changed_case_is_found(self):
        b = image(switch(), 0x40, bytes((0, 2, 2)))
        self.assertEqual(verdict(image(switch(), table=self.TARGETS), b)[:2],
                         ("different", [(28, "switch", "case 2: 0x24", "case 2: 0x2c")]))

    def test_limit_must_belong_to_the_index(self):
        for body in (switch((0x7100083f, 0x54000128)), switch((0xd503201f, 0xd503201f)), switch(index=5)):
            a = image(body, table=self.TARGETS)
            self.assertFalse(Flow(struct.unpack("<13I", a.data[CODE:CODE+52]), CODE, a.data).complete)

    def test_masked_index_needs_no_limit(self):
        body = switch((0xd503201f, 0x12000400))            # and w0, w0, #3
        a = image(body, table=bytes((0, 2, 0, 2)))
        self.assertEqual(Flow(struct.unpack("<13I", a.data[CODE:CODE+52]), CODE, a.data).tables, {7: (9, 11, 9, 11)})

    def test_case_outside_the_function(self):
        a = image(switch(), table=bytes((0, 200, 0)))
        self.assertFalse(Flow(struct.unpack("<13I", a.data[CODE:CODE+52]), CODE, a.data).complete)


class Decode(unittest.TestCase):
    def test_registers(self):
        for word, reads, writes in ((0xf9400023, (1,), (3,)), (0xf9000023, (1, 3), ()), (0xf8408443, (2,), (3, 2)),
                                    (0xa9400443, (2,), (3, 1)), (0x9b020c20, (1, 2, 3), (0,)), (0xf2800020, (0,), (0,)),
                                    (0x9e670020, (1,), ()), (0x9e660020, (), (0,)), (0xd53b4243, (), (3,)), (0xd51b4243, (3,), ()),
                                    (0xb8627823, (1, 2), (3,)), (0x3dc00023, (1,), ())):
            with self.subTest(hex(word)):
                self.assertEqual(effects(word)[2:], (reads, writes))

    def test_width(self):
        self.assertEqual([bits(w) for w in (0x12000400, 0x531e7c00, 0x53060c00, 0x121f0400, 0x12003c00)], [2, 2, 0, 0, 0])


class Sorting(unittest.TestCase):
    def test_initialization_data_is_not_code(self):
        def make(text, shift):
            at = 0x6000+shift
            return image(branches(), extra=[(at, "T", "__setup_start"), (at+1, "t", "__setup_str_x"), (at+6, "T", "__setup_end"),
                                            (0x7000, "D", "_sdata")], blob=[(at+1, text)])
        a = make(b"quiet", 0)
        self.assertNotIn("__setup_str_x", [r["symbol"] for r, _ in functions(a, make(b"quiet", 8))])
        tally = {"init data": 0, "data": 0}
        data = {r["symbol"] for r in objects(a, make(b"quiet", 8), tally)}
        self.assertNotIn("__setup_str_x", data)
        self.assertEqual(tally["init data"], 1)
        self.assertEqual([(r["symbol"], r["status"]) for r in objects(a, make(b"quick", 8)) if r["symbol"] != "last"], [("__setup_str_x", "different")])

    def test_repeated_names_pair_in_order(self):
        def make(first, second):
            return image(branches(), extra=[(0x2000, "t", "h.1"), (0x2004, "t", "h.2"), (0x2008, "t", "end")],
                         blob=[(0x2000, struct.pack("<II", first, second))])
        a = make(RET, CLEAR)
        self.assertEqual([verdict(a, a, f"h#{k}")[0] for k in (1, 2)], ["same", "same"])
        self.assertEqual([verdict(a, make(CLEAR, RET), f"h#{k}")[0] for k in (1, 2)], ["repeated", "repeated"])

    def test_named_start_against_the_middle_of_something(self):
        a = image(branches())
        self.assertEqual(same_place(a, a, DATA+64, DATA+8), "target")
        self.assertEqual(same_place(a, a, DATA+8, DATA+64), "target")
        # The end of `first` is also the start of `second`, which moved away in b.
        b = kernel_image.Image(a.data, BASE, [(o+32 if n in ("second", "last") else o, k, n) for o, k, n in a.table])
        self.assertEqual(same_place(a, b, DATA+64, DATA+64), "unsure")


if __name__ == "__main__":
    unittest.main()

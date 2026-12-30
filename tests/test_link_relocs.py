from pathlib import Path
import re
import struct
import tempfile
import unittest
from unittest import mock

from krlib import file_versions, image_align as ia, kernel_report, link_relocs, try_source
from krlib.config import ConfigError
from tests.test_image_align import BASE, RODATA, Image, aligned

ORIGIN = 0xC0008000


def link(text, places, extra=(), origin=ORIGIN):
    """A small 32-bit link with one loaded section, more loaded sections and relocations for the first."""
    names = b"\0.text\0.rel.text\0"+b"".join(n.encode()+b"\0" for n, _ in extra)+b".shstrtab\0"
    parts, rows, at = [], [(0,)*10], 52
    def add(name, kind, flags, address, blob, info=0):
        nonlocal at
        rows.append((names.index(b"\0"+name.encode()+b"\0")+1, kind, flags, address, at, len(blob), 0, info, 4, 0))
        parts.append(blob)
        at += len(blob)
    add(".text", 1, 6, origin, text)
    where = origin+len(text)
    for name, blob in extra:
        add(name, 1, 2, where, blob)
        where += len(blob)
    add(".rel.text", 9, 0, 0, b"".join(struct.pack("<2I", origin+p, kind) for p, kind in places), 1)
    add(".shstrtab", 3, 0, 0, names)
    head = b"\x7fELF\1\1\1"+bytes(9)+struct.pack("<2H5I6H", 2, 40, 1, 0, 0, at, 0, 52, 0, 0, 40, len(rows), len(rows)-1)
    return head+b"".join(parts)+b"".join(struct.pack("<10I", *r) for r in rows)


class LinkRelocTests(unittest.TestCase):
    def read(self, elf, data, flag=None):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"vmlinux"
            path.write_bytes(elf)
            return link_relocs.read(path, data, ORIGIN, flag)

    def test_only_words_that_change_a_value_count(self):
        text = bytes(range(64))
        self.assertEqual(self.read(link(text, [(0, 2), (8, 0), (12, 40), (16, 43)]), text), {0, 16})

    def test_a_link_that_differs_from_the_image_is_rejected(self):
        text = bytes(range(64))
        for bit in range(0, 512, 37):
            changed = bytearray(text)
            changed[bit//8] ^= 1 << bit % 8
            with self.assertRaisesRegex(ConfigError, "differs"):
                self.read(link(text, [(0, 2)]), bytes(changed))

    def test_the_sort_flag_is_the_only_allowed_word(self):
        linked, image = bytes(8)+b"\1\0\0\0"+bytes(52), bytes(64)
        self.assertEqual(self.read(link(linked, [(0, 2)]), image, 8), {0})
        for flag in (None, 4, 12):
            with self.assertRaises(ConfigError):
                self.read(link(linked, [(0, 2)]), image, flag)

    def test_sorted_exceptions_may_move_but_too_little_coverage_fails(self):
        text = bytes(range(64))
        self.assertEqual(self.read(link(text, [(4, 2)], [("__ex_table", b"abcd")]), text+b"cdab"), {4})
        with self.assertRaisesRegex(ConfigError, "too little"):
            self.read(link(text, [(4, 2)]), text+bytes(64))
        with self.assertRaisesRegex(ConfigError, "too little"):
            self.read(link(text, []), text)

    def test_plain_numbers_that_look_like_addresses(self):
        """The same word is an address with a relocation and a plain number without one."""
        def verdict(value, other, places):
            images = []
            for number in (value, other):
                made = Image()
                body = bytearray(made.data)
                struct.pack_into("<I", body, made.at["table"]+4, number)
                made.data = bytes(body)
                images.append(made)
            with mock.patch.object(ia.builtins, "symbol_table", side_effect=[(BASE, im.symbols) for im in images]):
                a = ia.Alignment(*(ia.Side(im.data) for im in images), [(BASE+RODATA, BASE+0x200)]*2, places)
            return a.table(6)[0]
        spot = Image().at["table"]
        self.assertEqual(verdict(BASE+0x13, BASE+0x13, {spot}), "agree")
        self.assertNotEqual(verdict(BASE+0x13, BASE+0x17, {spot}), "agree")
        self.assertNotEqual(verdict(BASE+0x30, BASE+0x40, {spot, spot+4}), "agree")


class CauseTests(unittest.TestCase):
    def cause(self, change):
        stock, linked = Image(), Image()
        body = bytearray(linked.data)
        change(body, linked.at["caller"])
        linked.data = bytes(body)
        return aligned(stock, linked).cause(1)

    def test_changed_operation_is_code(self):
        self.assertEqual(self.cause(lambda b, at: struct.pack_into("<I", b, at, 0xE92D4030)), "code")

    def test_moved_call_is_not_called_code(self):
        self.assertNotEqual(self.cause(lambda b, at: struct.pack_into("<I", b, at+12, 0xEB000040)), "code")


class ReportTests(unittest.TestCase):
    def test_settings_known_to_stock_only(self):
        gaps = kernel_report.config_gaps("CONFIG_A=y\n# CONFIG_B is not set\nCONFIG_C=3\n# text\n", "CONFIG_A=y\nCONFIG_C=4\nCONFIG_D=y\n")
        self.assertEqual(gaps, dict(absent=["CONFIG_B"], extra=["CONFIG_D"], changed=["CONFIG_C: stock 3, built 4"]))

    def test_linkage_and_missing_names(self):
        a = [(0, "T", "one"), (4, "t", "two"), (8, "t", "twin"), (12, "T", "twin"), (16, "D", "gone")]
        b = [(0, "t", "one"), (4, "t", "two"), (8, "t", "twin"), (12, "b", "new")]
        gaps = kernel_report.symbol_gaps(a, b)
        self.assertEqual(gaps, dict(stock_only=["gone"], built_only=["new"], linkage=["one: stock T, built t"]))


class TrySourceTests(unittest.TestCase):
    def test_only_linked_values_are_hidden(self):
        same = [(0xEB000001, 0xEB0000FF), (0xE3001234, 0xE30F1FFF), (0xE3401001, 0xE34C1000)]
        for a, b in same:
            self.assertEqual(try_source.distance([a], [b]), 0)
        for a, b in [(0xEB000001, 0x0B000001), (0xE3001234, 0xE3002234), (0xE3A00001, 0xE3A00002), (0xE5910004, 0xE5910008)]:
            self.assertEqual(try_source.distance([a], [b]), 1)
        self.assertEqual(try_source.distance([1, 2, 3], [1, 3]), 1)
        self.assertEqual(try_source.distance([1, try_source.POINTER], [1, try_source.POINTER]), 0)
        self.assertEqual(try_source.distance([1, try_source.POINTER], [1, 0xE3A00001]), 1)
        # `bxgt lr` lies in the address range of a kernel at c0008000.
        code = try_source.Address(0xC12FFF1E)
        self.assertEqual(try_source.distance([1, 0xC12FFF1E], [1, code]), 0)
        self.assertEqual(try_source.distance([1, try_source.POINTER], [1, code]), 0)
        self.assertEqual(try_source.distance([1, 0xD12FFF1E], [1, code]), 1)
        # Fill behind the function does not count, a missing last instruction does.
        self.assertEqual(try_source.distance([1, 2], [1, 2, 0, 0xE320F000]), 0)
        # Code behind the function counts only if the function goes there. 0x0a000000 is `beq` two words ahead.
        self.assertEqual(try_source.distance([1, 2, 3], [1, 2, 3, 4, 0]), 0)
        self.assertEqual(try_source.distance([1, 0x0A000005, 3], [1, 0x0A000000, 3, 4, 0]), 1)
        self.assertEqual(try_source.distance([1, 0xEAFFFFFE, 3], [1, 0xEAFFFFFE, 3, 4]), 0)
        self.assertEqual(try_source.distance([1, 2, 0], [1, 2]), 1)

    def test_versions_are_ranked_over_the_whole_file(self):
        # Every line of these sources is a function and its distance to stock.
        def bodies(path):
            return {n: [int(d)] for n, d in re.findall(r"int (\w+)\(void\)\n\{\n\treturn (\d+);", Path(path).read_text())}

        def source(**functions):
            return "".join(f"int {n}(void)\n{{\n\treturn {d};\n}}\n" for n, d in functions.items()).encode()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root/"d").mkdir()
            (root/"d/a.c").write_bytes(source(f=5, g=0, h=9))
            (root/"d/.a.o.cmd").write_text(f"cmd_d/a.o := false -c -o d/a.o {root}/d/a.c\n")
            (root/"System.map").write_text("c0000000 T f\nc0000004 T g\nc0000008 t elsewhere\n")
            versions = [("v2", source(f=0, g=7, h=9, elsewhere=3), None), ("v1", source(f=6, g=0, h=4), None), ("bad", b"", None)]
            with mock.patch.object(try_source, "bodies", bodies), mock.patch.object(try_source, "distance", lambda a, b: a[0]), \
                    mock.patch.object(file_versions.Bench, "compile", lambda _, place, text, extra=(): (
                        (Path(place, "o").write_bytes(text), Path(place, "o"))[1] if text else "no text")):
                results = try_source.run(dict.fromkeys("fgh", [1])|{"elsewhere": [1]}, root, root, "d/a.c", (), versions, {})
        ranked, names = try_source.rank(results, lambda n: 100)
        # `elsewhere` now lives in another file. `h` is open in every version, so its body is also tried alone.
        self.assertEqual(names, {"f", "g", "h"})
        self.assertEqual([(total, label) for total, label, _ in ranked],
                         [(9, "v1 [only h]"), (10, "v1"), (14, "current"), (16, "v2")])
        self.assertIn(("bad", "no text"), results)

    def test_recorded_command(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder)
            (out/"a").mkdir()
            (out/"a/.b.o.cmd").write_text("cmd_a/b.o := cc -Wp,-MD,a/.b.o.d -DX='\"y\"' -c -o a/b.o /src/a/b.c\nmore\n")
            self.assertEqual(try_source.command(out, "a/b.c"), ["cc", "-Wp,-MD,/dev/null", '-DX="y"', "-c", "-o", "a/b.o", "/src/a/b.c"])
            with self.assertRaises(ConfigError):
                try_source.command(out, "a/c.c")


if __name__ == "__main__":
    unittest.main()

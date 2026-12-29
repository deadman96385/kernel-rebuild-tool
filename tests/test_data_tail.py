"""Independent byte-tail evidence, including a device-free pair of ARM inputs."""
from copy import deepcopy
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import build, data_tail as dt
from krlib.config import ConfigError
from krlib.corpus_profile import Image


def words(*items):
    return struct.pack("<"+"I"*len(items), *items)


COPY = (0xe3520000, 0x13003000, 0x15d8207c, 0x13403000, 0x15c32000)
TARGET = (".data", 0, 4)


class ByteTailTests(unittest.TestCase):
    def test_predicated_copy(self):
        refs = {(4, 43): (TARGET,), (12, 44): (TARGET,)}
        hit = dt.witness(words(*COPY), 0, "write", refs, TARGET)
        self.assertEqual(hit, dict(low=4, high=12, access=16, field=124, action="write", width=1))
        for n, bit in ((0, 0), (1, 28), (2, 22), (3, 12), (4, 28), (4, 22), (4, 0), (4, 12)):
            with self.subTest(word=n, bit=bit), self.assertRaises(ConfigError):
                changed = list(COPY)
                changed[n] ^= 1 << bit
                dt.witness(words(*changed), 0, "write", refs, TARGET)
        with self.assertRaises(ConfigError):
            dt.witness(words(*COPY), 0, "write", {**refs, (8, 2): (TARGET,)}, TARGET)
        with self.assertRaises(ConfigError):
            dt.witness(words(*COPY), 0, "write", refs, (".data", 0, 8))
        with self.assertRaises(ConfigError):
            dt.witness(words(*COPY, *COPY), 0, "write")
        with self.assertRaises(ConfigError):
            dt.witness(words(0xea000000, *COPY), 0, "write")  # Branch into the middle of the copy.

    def test_direct_read(self):
        code = words(0xe3000000, 0xe3400000, 0xe5d00000)
        refs = {(0, 43): (TARGET,), (4, 44): (TARGET,)}
        self.assertEqual(dt.witness(code, 0, "read", refs, TARGET)["access"], 8)
        with self.assertRaises(ConfigError):
            dt.witness(code, 0, "read", {**refs, (8, 2): (TARGET,)}, TARGET)
        with self.assertRaises(ConfigError):
            dt.witness(code, 1, "read")
        with self.assertRaises(ConfigError):
            dt.witness(code, 0, "read", {**refs, (4, 44): (TARGET, TARGET)}, TARGET)

    def test_placement(self):
        entries = [(0, "previous", 4, "D"), (4, "flag", 1, "d")]
        following = [(0, "next", 4, "d")]
        data = b"abcd\xff\0\0\0efgh"
        image = SimpleNamespace(data=data, origin=0, addresses={"previous": {0}, "flag": {4}, "next": {8}})
        table = [(-4, "t", "before"), (0, "D", "previous"), (4, "d", "flag"), (8, "d", "next"),
                 (12, "T", "after")]
        args = [(data[:5], entries, []), (data[8:], following, []),
                (data, entries+[(8, "next", 4, "d")], []), "flag", image, table]
        self.assertEqual(dt.placement(*args)["alignment_gap"], 3)
        for n, item in [(0, (b"abcd\x00", entries, [])), (0, (data[:5], entries, [2])),
                        (2, (data, args[2][1], [4])), (3, "unknown"),
                        (4, SimpleNamespace(data=data[:5]+b"X"+data[6:], origin=0, addresses=image.addresses)),
                        (5, table[:2]+[(4, "d", "alias")]+table[2:]), (5, table[:-1]),
                        (5, table[:-1]+[(13, "T", "after")])]:
            with self.subTest(changed=n, value=item), self.assertRaises(ConfigError):
                dt.placement(*args[:n], item, *args[n+1:])


ASSEMBLER = shutil.which("arm-linux-gnueabihf-as")
LINKER = shutil.which("arm-linux-gnueabihf-ld")
SOURCE = """
.syntax unified
.arm
.data
.balign 4
.type previous, %object
previous: .word 65535
.size previous, 4
.type flag, %object
flag: .byte 255
.size flag, 1

.section READER,"ax"
.global consume
.type consume, %function
consume:
    movw r0, #:lower16:flag
    movt r0, #:upper16:flag
    ldrb r0, [r0]
    bx lr
.size consume, .-consume

.section WRITER,"ax"
.global capture
.type capture, %function
capture:
    cmp r2, #0
    movwne r3, #:lower16:flag
    ldrbne r2, [r8, #124]
    movtne r3, #:upper16:flag
    strbne r2, [r3]
    bx lr
.size capture, .-capture
"""
NEIGHBOR = """
.data
.balign 4
.type following, %object
following: .word 123
.size following, 4
"""


@unittest.skipUnless(ASSEMBLER and LINKER, "requires ARM GNU as and ld")
class LinkedByteTailTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.spec = dict(source="owner.c", neighbor="neighbor.c", symbol="flag", reader="consume", writer="capture")
        self.cfg = dict(partial_link=dict(linker=LINKER, sha256=build.digest(Path(LINKER)),
                                          units=["owner.c", "neighbor.c"]))
        self.builds = []
        for i in range(4):
            reader = ".text.consume" if i >= 2 else ".text"
            writer = ".text.capture" if i >= 2 else ".text"
            src = SOURCE.replace("READER", reader).replace("WRITER", writer)
            objects = {}
            for name, text in (("owner.c", src), ("neighbor.c", NEIGHBOR)):
                path = self.root/str(i)/f"{name}.o"
                path.parent.mkdir(exist_ok=True)
                subprocess.run([ASSEMBLER, "-o", path], input=text.encode(), check=True)
                objects[name] = path
            self.builds.append(objects)
        linked = self.root/"bundle.o"
        subprocess.run([LINKER, "-r", "-o", linked, *self.builds[0].values()], check=True)
        # Absolute address of flag is 44 in this miniature stock image.
        code = words(0xe300002c, 0xe3400000, 0xe5d00000, 0xe12fff1e,
                     COPY[0], COPY[1] | 44, *COPY[2:], 0xe12fff1e)
        data = code+words(65535, 255, 123)
        self.table = [(0, "T", "consume"), (16, "T", "capture"), (40, "d", "previous"),
                      (44, "d", "flag"), (48, "d", "following"), (52, "D", "end")]
        self.image = Image(data, (0, self.table))
        stock = self.root/"kernel"
        stock.write_bytes(data)
        self.dev = SimpleNamespace(stock_kernel=stock)
        rows = {n: dict(status="unresolved", sources=["owner.c"], stock=s) for n, s in self.image.spans.items()}
        unit = dict(functions=dict(consume=dict(status="unresolved", offset=4),
                                   capture=dict(status="unresolved", offset=12)),
                    tables=dict(flag=dict(status="extent-diff", image=["d", 4], section=".data", size=1)))
        self.report = dict(stock_sha256=build.digest(stock), partial_link=dict(sha256=build.digest(linked)),
                           functions=rows, units={"owner.c": unit})

    def verify(self):
        with patch.object(dt.stock, "kernel_bytes", lambda path: path.read_bytes()):
            dt.verify(self.dev, self.cfg, self.spec, self.image, self.table, self.report, self.builds, self.root)

    def test_reader_only(self):
        old = deepcopy(self.report)
        self.verify()
        self.assertEqual(self.report["data_tail"]["comparisons"], 8)
        self.assertEqual(self.report["counts"], {"agree": 1, "unresolved": 1})
        self.assertEqual(self.report["functions"]["capture"], old["functions"]["capture"])
        unit = self.report["units"]["owner.c"]
        self.assertEqual(unit["functions"]["consume"]["original"], old["units"]["owner.c"]["functions"]["consume"])
        self.assertEqual(unit["functions"]["consume"]["checked_targets"], ["flag"])
        self.assertEqual(unit["tables"], old["units"]["owner.c"]["tables"])

    def test_reject_different_split_body(self):
        altered = SOURCE.replace("READER", ".text.consume").replace("WRITER", ".text.capture")
        altered = altered.replace("ldrb r0,", "ldr r0,")
        subprocess.run([ASSEMBLER, "-o", self.builds[-1]["owner.c"]], input=altered.encode(), check=True)
        original = deepcopy(self.report)
        with self.assertRaisesRegex(ConfigError, "byte read"):
            self.verify()
        self.assertEqual(original, self.report)

    def test_reject_reused_inputs_or_writer_from_another_source(self):
        saved = self.builds[1]
        self.builds[1] = self.builds[0]
        with self.assertRaisesRegex(ConfigError, "independent input"):
            self.verify()
        self.builds[1] = saved
        self.report["functions"]["capture"]["sources"] = ["neighbor.c"]
        with self.assertRaisesRegex(ConfigError, "stock writer"):
            self.verify()

    def test_reject_unrelated_reader_change(self):
        altered = SOURCE.replace("READER", ".text.consume").replace("WRITER", ".text.capture")
        altered = altered.replace("bx lr", "mov pc, lr", 1)
        subprocess.run([ASSEMBLER, "-o", self.builds[-1]["owner.c"]], input=altered.encode(), check=True)
        with self.assertRaisesRegex(ConfigError, "incomplete byte reader"):
            self.verify()
        self.assertNotIn("data_tail", self.report)

    def test_reject_unpinned_link_or_wrong_order(self):
        self.cfg["partial_link"]["units"].reverse()
        with self.assertRaises(ConfigError):
            self.verify()
        self.cfg["partial_link"]["units"].reverse()
        self.report["partial_link"]["sha256"] = "0"*64
        with self.assertRaises(ConfigError):
            self.verify()


if __name__ == "__main__":
    unittest.main()

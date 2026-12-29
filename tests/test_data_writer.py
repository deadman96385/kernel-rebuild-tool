"""A32 writer proof with real relocations, a neighboring BSS object and local calls."""
from copy import deepcopy
import json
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
from krlib import build, data_tail, data_writer, link_audit, state_anchor, stock
from krlib.config import ConfigError
from krlib.corpus_profile import Image

AS = shutil.which("arm-linux-gnueabihf-as")
LD = shutil.which("arm-linux-gnueabihf-ld")
OWNER = """
.syntax unified
.arm
.data
.balign 4
.type previous, %object
previous: .word 9
.size previous, 4
.type flag, %object
flag: .byte 255
.size flag, 1
.bss
.balign 4
.type reset, %object
reset: .space 1
.size reset, 1

.section READER,"ax"
.type consume, %function
consume:
    movw r0, #:lower16:flag
    movt r0, #:upper16:flag
    ldrb r0, [r0]
    bx lr
.size consume, .-consume

.section WRITER,"ax"
.type capture, %function
capture:
    .rept 3
    movw r0, #:lower16:reset
    movt r0, #:upper16:reset
    ldrb r2, [r0]
    .endr
    cmp r2, #0
    movwne r3, #:lower16:flag
    ldrbne r2, [r8, #124]
    movtne r3, #:upper16:flag
    strbne r2, [r3]
    bl DEST
    bx lr
.size capture, .-capture

.section CALLEE,"ax"
.type finish, %function
finish:
1:  bx lr
.size finish, .-finish

.section STORE,"ax"
.type publish, %function
publish:
    movw r0, #:lower16:reset
    movt r0, #:upper16:reset
    strb r1, [r0]
    bx lr
.size publish, .-publish
"""
MARKER = """
.bss
.balign 4
.type marker, %object
marker: .space 4
.size marker, 4
"""
NEIGHBOR = MARKER+"""
.data
.balign 4
.type following, %object
following: .word 11
.size following, 4
"""


def assemble(path, source):
    path.parent.mkdir(exist_ok=True)
    subprocess.run([AS, "-o", path], input=source.encode(), check=True)


def owner(split):
    source = OWNER.replace("DEST", "finish" if split else "1f")
    for key, name in zip(("READER", "WRITER", "CALLEE", "STORE"), ("consume", "capture", "finish", "publish")):
        source = source.replace(key, ".text."+name if split else ".text")
    return source


@unittest.skipUnless(AS and LD, "requires ARM GNU as and ld")
class WriterTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        root = self.root = Path(workspace.name)
        self.builds = []
        for i in range(4):
            objects = {s: root/str(i)/(s+".o") for s in ("owner.c", "next.c")}
            assemble(objects["owner.c"], owner(i >= 2))
            assemble(objects["next.c"], NEIGHBOR)
            self.builds.append(objects)
        anchor = root/"anchor.o"
        assemble(anchor, MARKER.replace("marker", "anchor"))
        bundle = root/"bundle.o"
        objects = self.builds[0]
        subprocess.run([LD, "-r", "-o", bundle, *objects.values()], check=True)
        partial = dict(units=list(objects), linker=LD, sha256=build.digest(Path(LD)))
        link = dict(**partial, byte_flags={"reset": dict(read="capture", write="publish")},
                    neighbor=dict(object=anchor.name, sha256=build.digest(anchor)))
        self.cfg = dict(partial_link=partial, state_link=link)
        # The stock local callee follows publish. In the object it precedes it.
        words = ([0xe3000068, 0xe3400000, 0xe5d00000, 0xe12fff1e]
                 + [0xe3000070, 0xe3400000, 0xe5d02000]*3
                 + [0xe3520000, 0x13003068, 0x15d8207c, 0x13403000, 0x15c32000,
                    0xeb000004, 0xe12fff1e, 0xe3000070, 0xe3400000, 0xe5c01000, 0xe12fff1e,
                    0xe12fff1e, 9, 255, 11])
        data = struct.pack("<28I", *words)
        table = [(0, "t", "consume"), (16, "t", "capture"), (80, "t", "publish"), (96, "t", "finish"),
                 (100, "d", "previous"), (104, "d", "flag"), (108, "d", "following"), (112, "b", "reset"),
                 (116, "b", "marker"), (120, "b", "anchor"), (124, "B", "end")]
        image = self.image = Image(data, (0, table))
        self.dev = SimpleNamespace(stock_kernel=root/"kernel", out=root)
        self.dev.stock_kernel.write_bytes(data)
        reader = patch.object(stock, "kernel_bytes", lambda path: path.read_bytes())
        reader.start()
        self.addCleanup(reader.stop)
        units = link_audit.imported_functions(data, 0, image.addresses, table, objects, check_bss=True)
        state = state_anchor.verify(root, link, objects, units, image.spans, data, 0, table, image.addresses)
        rows = {n: dict(status=v["status"], sources=["owner.c"], stock=image.spans[n])
                for n, v in units["owner.c"]["functions"].items()}
        self.report = dict(stock_sha256=build.digest(self.dev.stock_kernel), state_link=state,
                           partial_link=dict(sha256=build.digest(bundle)), functions=rows, units=units)
        spec = dict(source="owner.c", neighbor="next.c", symbol="flag", reader="consume", writer="capture")
        data_tail.verify(self.dev, self.cfg, spec, image, table, self.report, self.builds, root)

    def verify(self):
        data_writer.verify(self.dev, self.cfg, self.image, self.report, self.builds, self.root)

    def test_complete_writer(self):
        self.verify()
        proof = self.report["data_writer"]
        self.assertEqual(proof["comparisons"], 8)
        self.assertEqual(proof["calls"], [dict(offset=56, target="finish", object_target=80,
                                               stock_target=96, relocation=28)])
        self.assertEqual(proof["regular"]["word_offsets"], [56])
        self.assertEqual(proof["split"]["checked_targets"], ["reset"]*3+["flag", "finish"])
        self.assertEqual(self.report["functions"]["capture"]["status"], "agree")
        self.assertEqual(self.report["units"]["owner.c"]["tables"]["flag"]["status"], "extent-diff")
        json.dumps(self.report)
        with self.assertRaises(ConfigError):
            self.verify()

    def reject(self, reason):
        before = deepcopy(self.report)
        with self.assertRaisesRegex(ConfigError, reason):
            self.verify()
        self.assertEqual(before, self.report)

    def test_missing_or_changed_proof(self):
        original = deepcopy(self.report)
        for mutate, reason in [
            (lambda p: p.pop("data_tail"), "missing paired"),
            (lambda p: p["state_link"]["byte_flags"].pop("reset"), "missing writer byte"),
            (lambda p: p["state_link"]["records"]["reset"].update(address=111), "missing writer byte"),
            (lambda p: p["state_link"]["records"]["reset"].update(alignment_gap=1), "missing writer byte"),
            (lambda p: p["data_tail"]["split"].pop("placement"), "incomplete writer evidence"),
            (lambda p: p["data_tail"]["witnesses"]["writer"].update(field=125), "different stock"),
            (lambda p: p["functions"]["capture"].update(sources=["next.c"]), "unexpected writer"),
            (lambda p: p["state_link"].update(sha256="0"*64), "changed writer state link"),
        ]:
            with self.subTest(reason=reason):
                self.report = deepcopy(original)
                mutate(self.report)
                self.reject(reason)

    def test_reject_partial_witness_set(self):
        reads = self.report["state_link"]["byte_flags"]["reset"]["read"]
        reads["stock"] = reads["compiled"] = reads["stock"][:1]
        self.reject("ambiguous state byte access")

    def test_reject_reused_build_and_changed_repeat(self):
        self.builds[3] = self.builds[2]
        self.reject("distinct driver inputs")
        self.builds[3] = {name: self.root/"3"/(name+".o") for name in self.builds[2]}
        assemble(self.builds[3]["owner.c"], owner(True).replace("bl finish", "bl publish"))
        self.reject("changed writer inputs")

    def test_reject_changed_instruction_in_both_split_builds(self):
        for old, new, reason in [
            ("bl finish", "bl publish", "incomplete writer comparison"),
            ("#124", "#125", "different writer access"),
            ("ldrb r2", "ldrb r1", "incomplete writer comparison"),
            (".byte 255", ".byte 254", "different initialized byte"),
            ("strb r1", "str r1", "ambiguous state byte access"),
        ]:
            with self.subTest(change=new):
                for objects in self.builds[2:]:
                    path = objects["owner.c"]
                    assemble(path, owner(True).replace(old, new))
                    # Both inputs agree. The independent stock check must still reject them.
                    self.report["data_tail"]["split"]["objects"]["owner.c"] = build.digest(path)
                self.reject(reason)

    def test_reject_local_call_to_other_entry(self):
        normal = self.root/"bad.o"
        assemble(normal, owner(False).replace("bl 1f", "bl 2f").replace("publish:", "publish:\n2:"))
        with self.assertRaisesRegex(ConfigError, "unproven local writer branches"):
            data_writer.calls(self.image, "capture", normal, self.builds[2]["owner.c"],
                              dict(word_offsets=[56], different_words=1))


if __name__ == "__main__":
    unittest.main()

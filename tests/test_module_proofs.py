"""Relocation operands, Linux device aliases and private ARM tables in real ELF inputs."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import module_bodies as mb


META = '__attribute__((section(".modinfo"), used)) static const char meta[] = "name=sample";'


class ModuleProofs(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def compile(self, text, lang="c", name="test.o"):
        path = self.root/name
        flags = ["-O2", "-fno-pic", "-ffreestanding"] if lang == "c" else []
        subprocess.run(["clang", "--target=arm-linux-gnueabihf", "-marm", *flags,
                        "-Wa,-L", "-c", "-x", lang, "-", "-o", path],
                       input=text.encode(), check=True)
        return path

    def dispatch(self, shift=0, op="movw r0, :lower16:value", jump="case_one"):
        path = self.compile(f"""
        .section .modinfo,"a"
        .asciz "name=sample"
        .text
        .arm
        {f".space {shift}" if shift else ""}
        .type dispatch,%function
        dispatch:
          ldr pc, [pc, r0, lsl #2]
          nop
          .word {jump}
        case_one:
          {op}
          bx lr
        .size dispatch, .-dispatch
        """, "assembler")
        return mb.Index(path, "sample")

    def test_case_entries_require_code_and_verified_operands(self):
        key = ".text", "dispatch"
        for op, expected in [("movw r0, :lower16:value", "movw"), ("bl value", "bl"), ("b value", "b")]:
            with self.subTest(op=op):
                a, b = self.dispatch(0, op), self.dispatch(8, op)
                proof = mb.verify(a, b, key)
                self.assertEqual(proof["status"], "agree")
                self.assertEqual(proof["moved"][0]["landing"], dict(offset=12, instruction=expected))
                self.assertIn("value", [target for pos, _, target in proof["relocations"] if pos == 12])
                changed = self.dispatch(8, op.replace("value", "another"))
                self.assertEqual(mb.verify(a, changed, key)["status"], "relocation-diff")
                self.assertEqual(mb.verify(a, self.dispatch(8, op, "case_one+4"), key)["status"],
                                 "relocation-diff")
                b.marks[".text"][20] = {"$d"}
                self.assertEqual(mb.verify(a, b, key)["status"], "relocation-diff")

    def test_case_rejects_unsupported_landing(self):
        op = "movt r0, :upper16:value"
        a, b = self.dispatch(0, op), self.dispatch(8, op)
        self.assertEqual(mb.verify(a, b, (".text", "dispatch"))["status"], "relocation-diff")

    def alias(self, name="__mod_of__ids_device_table", number=19):
        source = META + f"""
        static const int ids[] __attribute__((used)) = {{7, {number}, 0}};
        asm(".global {name}\\n.set {name}, ids");
        const int *driver = ids;
        const int **get(void) {{ return &driver; }}
        """
        return mb.Index(self.compile(source), "sample")

    def test_device_alias_needs_both_names_and_entire_array(self):
        a, b = self.alias(), self.alias()
        key = ".text", "get"
        tables = mb.Tables(a, b)
        self.assertEqual(mb.verify(a, b, key, tables)["status"], "agree")
        self.assertEqual(tables.records["__mod_of__ids_device_table"]["identity"]["local"], "ids")
        for bad in (self.alias(number=20), self.alias("__mod_usb__ids_device_table"),
                    self.alias("__mod_of__another_device_table")):
            self.assertEqual(mb.verify(a, bad, key)["status"], "unresolved")

    def twins(self, second="open_b", first="open_a", number=5):
        paths = []
        for i, action in enumerate((first, second)):
            text = (META if not i else "") + f"""
            int open_a(void);
            int open_b(void);
            int open_{'ab'[i]}(void) {{ return {i}; }}
            struct ops {{ int (*open)(void); int mode; }};
            static const struct ops operations = {{ {action}, {number} }};
            const struct ops *driver{i} = &operations;
            const struct ops **get{i}(void) {{ return &driver{i}; }}
            """
            paths.append(self.compile(text, name=f"{i}.o"))
        path = self.root/"pair.o"
        subprocess.run(["ld.lld", "-r", *paths, "-o", path], check=True)
        return mb.Index(path, "sample")

    def test_duplicate_table_needs_distinguishing_callback_and_all_fields(self):
        key = ".text", "get0"
        a, b = self.twins(), self.twins()
        tables = mb.Tables(a, b)
        self.assertEqual(mb.verify(a, b, key, tables)["status"], "agree")
        identity, = [r["identity"] for r in tables.records.values() if "identity" in r]
        self.assertEqual(identity, dict(local="operations", callback="open_a", offset=0, siblings=2))
        for bad in (self.twins(second="open_a"), self.twins(first="open_b", second="open_a"),
                    self.twins(number=7)):
            self.assertEqual(mb.verify(a, bad, key)["status"], "unresolved")

    def constant(self, label, number=13, extra=""):
        text = META + f"""
        static const int item[] asm("{label}") = {{5, {number}}};
        const int *get(void) {{ return item; }}
        {extra}
        """
        return mb.Index(self.compile(text), "sample")

    def test_private_constant_requires_exact_spelling_pair_and_unique_extent(self):
        a = self.constant(".Lget.item")
        key = ".text", "get"
        tagged = ".L__const.get.item"
        b = self.constant(tagged)
        tables = mb.Tables(a, b)
        self.assertEqual(mb.verify(a, b, key, tables)["status"], "agree")
        self.assertEqual(tables.records[".Lget.item"]["identity"]["trial_label"], tagged)
        other = 'static const int twin[] asm(".Lget.item") __attribute__((used)) = {8, 1};'
        for bad in (self.constant(".L__const.other.item"), self.constant(tagged, 15),
                    self.constant(tagged, extra=other)):
            self.assertNotEqual(mb.verify(a, bad, key)["status"], "agree")

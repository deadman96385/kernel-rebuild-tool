"""ARM pointer graphs must agree even across cycles and changed link layouts."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import module_bodies


def example(path, shifted=False, child=37, action='run', text='legacy'):
    prefix = """
    int mode = 9;
    int unused_entry(void) { return mode; }
    """ if shifted else ""
    source = prefix + f"""
    __attribute__((section(".modinfo"), used)) static const char meta[] = "name=sample";
    struct node {{
        const char *name;
        int (*callback)(int);
        struct node *next;
        int number;
    }};
    static int run(int x) {{ return x + 1; }}
    static int step(int x) {{ return x + 2; }}
    extern struct node first;
    struct node second = {{ "{text}", step, &first, {child} }};
    struct node first = {{ "value", {action}, &second, 29 }};
    struct node *get_table(void) {{ return &first; }}
    """
    subprocess.run(["clang", "--target=arm-linux-gnueabihf", "-marm", "-O2", "-fno-pic",
                    "-ffreestanding", "-c", "-x", "c", "-", "-o", path], input=source.encode(), check=True)
    return module_bodies.Index(path, "sample")


def numbered(path, suffix, edit=lambda source: source):
    source = f"""
    __attribute__((section(".modinfo"),used)) static const char meta[] = "name=sample";
    static const unsigned int gain[4] __asm__(".Lswitch.table.lookup.{suffix}") __attribute__((used)) = {{2,4,23,42}};
    int lookup(unsigned int n) {{ return gain[n & 3]; }}
    static unsigned int child[2] __asm__(".compoundliteral.{suffix}") = {{1,2}};
    static unsigned int sibling[2] __asm__(".compoundliteral.{suffix+1}") = {{1,2}};
    struct parent {{ int id; unsigned int *ptr; }};
    struct parent settings = {{1,child}};
    struct parent other = {{1,sibling}};
    struct parent *get_settings(void) {{ return &settings; }}
    """
    subprocess.run(["clang", "--target=arm-linux-gnueabihf", "-marm", "-O2", "-fno-pic", "-Wa,-L",
                    "-ffreestanding", "-c", "-x", "c", "-", "-o", path], input=edit(source).encode(), check=True)
    return module_bodies.Index(path, "sample")


class Tables(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.trial = Path(directory.name)/"trial"
        self.a = example(Path(directory.name)/"stock")
        self.key = ".text", "get_table"

    def test_follow_both_directions_of_cycle(self):
        b = example(self.trial, True)
        tables = module_bodies.Tables(self.a, b)
        proof = module_bodies.verify(self.a, b, self.key, tables)
        self.assertEqual(proof["status"], "agree")
        self.assertEqual(proof["tables"], ["first"])
        data = tables.used(proof["tables"])
        self.assertEqual(set(data), {"first", "second"})
        self.assertNotEqual(data["first"]["stock"], data["first"]["trial"])
        self.assertIn(dict(offset=8, object="first", displacement=0), data["second"]["pointers"])
        self.assertIn("step", [p.get("callback") for p in data["second"]["pointers"]])

    def test_switch_table_requires_unique_bytes_and_owner(self):
        a = numbered(self.trial, 1)
        b = numbered(self.trial, 11)
        key = (".text", "lookup")
        tables = module_bodies.Tables(a, b)
        result = module_bodies.verify(a, b, key, tables)
        self.assertEqual(result["status"], "agree")
        label, = result["tables"]
        identity = tables.records[label]["identity"]
        self.assertEqual(identity, {"stock_label": ".Lswitch.table.lookup.1",
                                    "trial_label": ".Lswitch.table.lookup.11"})
        left, = a.bodies[key][1][0, 43]
        self.assertIsNone(tables.prove(left, left, caller="unrelated"))
        for edit in (lambda s: s.replace("23,42", "23,41"),
                     lambda s: s.replace("lookup.11", "lookup.bad"),
                     lambda s: s.replace("lookup.11", "other.11"),
                     lambda s: s+'static const unsigned int twin[4] __asm__(".Lswitch.table.lookup.12") '
                                 '__attribute__((used)) = {2,4,23,42};'):
            changed = numbered(self.trial, 11, edit)
            self.assertNotEqual(module_bodies.verify(a, changed, key)["status"], "agree")

    def test_literal_identity_is_a_single_parent_slot(self):
        a = numbered(self.trial, 1)
        b = numbered(self.trial, 11)
        key = (".text", "get_settings")
        tables = module_bodies.Tables(a, b)
        self.assertEqual(module_bodies.verify(a, b, key, tables)["status"], "agree")
        child = tables.records["settings"]["pointers"][0]["object"]
        self.assertEqual(tables.records[child]["identity"], dict(parent="settings", parent_section=".data", slot=4))
        for edit in (lambda s: s.replace("= {1,2}", "= {1,3}", 1),
                     lambda s: s+"unsigned int *another = child;",
                     lambda s: s+"unsigned int *inside = child + 1;",
                     lambda s: s.replace("{1,child}", "{2,child}"),
                     lambda s: s.replace("compoundliteral.11", "compoundliteral.unknown")):
            changed = numbered(self.trial, 11, edit)
            self.assertNotEqual(module_bodies.verify(a, changed, key)["status"], "agree")
        pending = []
        start = next(pos for (section, pos), (_, _, proof) in a.children.items() if proof["parent"] == "settings")
        ref = (".data", 0, start)
        self.assertIsNone(tables.pointer(ref, ref, pending, ("other", ".data", 4)))
        self.assertIsNone(tables.pointer(ref, ref, pending, ("settings", ".data", 8)))
        self.assertFalse(pending)

    def test_changed_callback_scalar_and_string_fail_closed(self):
        for args in [dict(child=38), dict(action="step"), dict(text="new")]:
            with self.subTest(**args):
                b = example(self.trial, True, **args)
                tables = module_bodies.Tables(self.a, b)
                proof = module_bodies.verify(self.a, b, self.key, tables)
                self.assertEqual(proof["status"], "relocation-diff")
                self.assertFalse(tables.records)

    def test_overlapping_and_unsupported_fields(self):
        for mutation in ("alias", "shift", "unsupported", "interior"):
            with self.subTest(mutation=mutation):
                b = example(self.trial, True)
                base, = [entry[2] for entry, v in b.entries.items() if v[0] == "second"]
                refs = b.module.sections[".data"][1]
                if mutation == "alias":
                    b.data_ranges[".data"].append((base+4, base+8))
                elif mutation == "shift":
                    refs[base+6, 2] = refs.pop((base+4, 2))
                elif mutation == "unsupported":
                    refs[base+4, 3] = refs.pop((base+4, 2))
                else:
                    (section, which, offset), = refs[base+8, 2]
                    refs[base+8, 2] = ((section, which, offset+4),)
                self.assertEqual(module_bodies.verify(self.a, b, self.key)["status"], "relocation-diff")

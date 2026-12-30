from collections import Counter
from struct import pack
import unittest

from krlib.kernel_calls import calls, compare, targets
from krlib.kernel_drift import inventory


def words(*values):
    return pack("<%dI" % len(values), *values)


class BranchTests(unittest.TestCase):
    def test_direction_kind_and_multiplicity(self):
        data = words(0, 0x97ffffff, 0x97fffffe, 0x14000001, 0)
        self.assertEqual(calls(data, ("a", 4, 12), {0:"b", 16:"c"}, "arm64"),
                         {("bl","b"):2, ("b","c"):1})

    def test_skip_inside_unknown_indirect_conditional(self):
        data = words(0x14000000, 0x94000005, 0xd63f0000, 0x54000020, 0)
        self.assertEqual(calls(data, ("a", 0, 16), {0:"a", 16:"b"}, "arm64"), {})

    def test_bounds(self):
        for off, size in [(-4,4), (0,-4), (2,4), (0,2), (0,None), (4,8)]:
            self.assertIsNone(calls(bytes(8), ("a", off, size), {}, "arm64"))

    def test_aliases(self):
        self.assertEqual(targets(inventory([(4,"t","b.321"),(4,"T","a"),(4,"D","c")])), {4:"a|b"})

    def test_move_and_change(self):
        a = words(0x94000001, 0, 0)
        b = words(0, 0x94000001, 0, 0)
        ta = [(0,"t","f.123"),(4,"T","g"),(8,"D","end")]
        tb = [(4,"t","f.456"),(8,"T","g"),(12,"D","end")]
        self.assertFalse(list(compare(a,b,ta,tb,Counter(), "arm64")))
        tb[1] = (8,"T","h")
        rows = list(compare(a,b,ta,tb,Counter(), "arm64"))
        self.assertEqual([(r["caller"],r["target"],r["delta"]) for r in rows],
                         [("f","g",-1), ("f","h",1)])

    def test_repeated_callers(self):
        ta = [(0,"t","f.22"),(4,"t","f.23"),(8,"D","end")]
        stats = Counter()
        self.assertFalse(list(compare(bytes(8),bytes(8),ta,ta,stats, "arm64")))
        self.assertEqual(stats, {"ambiguous":1})

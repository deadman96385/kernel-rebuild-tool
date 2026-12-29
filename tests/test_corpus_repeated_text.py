"""Repeated local text bodies need a file proof and two full instruction comparisons."""
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_owners as owners, corpus_profile as profile, corpus_repeated as rep


class LocalBodies(unittest.TestCase):
    def setUp(self):
        self.names = ["before", "start", "stop", "between", "start", "stop", "after", "end"]
        self.image = self.make(100)
        self.donor = self.make(200)
        self.layout = owners.Layout()
        self.layout.files["driver.c"] = 1
        self.layout.functions["driver.c", "start"] = [(".text", 204, 4)]
        self.layout.starts[".text", 204] = 1
        self.claims = owners.Claims()
        self.claims.files["driver.c"] = 1
        self.claims[".text", 0, 0] = "driver.c", "start", 4
        self.body = bytes(4), {}
        self.entries = {(".text", 0, 0): ("start", 4)}
        self.units = [dict(source="driver.c", object="driver.o")]

    def make(self, origin, extra=()):
        table = [(4*i, "t", n) for i, n in enumerate(self.names)]
        return profile.Image(bytes(32), (origin, sorted(table+list(extra))))

    def check(self):
        obj = SimpleNamespace(functions={(".text", "start"): [(0, 4)]},
                              bodies=lambda: {(".text", "start"): self.body})
        options = {"start": [(u["source"], self.body) for u in self.units]}
        with patch.object(rep, "Module", return_value=obj), \
                patch.object(rep.kernel_trial, "layout", return_value=self.entries), \
                patch.object(owners, "inputs", return_value=self.claims):
            return rep.compare(self.image, self.donor, options, Path("."), self.units, self.layout, {})

    def test_multiple_entries_inside_one_interval(self):
        result, = self.check()
        self.assertEqual((result["stock"]["offset"], result["linked"]["offset"]), (4, 4))
        self.assertEqual(result["sequence"], ("start", "stop"))
        self.assertEqual(self.image.addresses["start"], {104, 116})

    def test_rounds_require_new_addresses_and_prior_callback_support(self):
        from krlib.config import ConfigError
        seed = dict(stock={"offset": 4}, locals=[])
        child = dict(stock={"offset": 8}, locals=[dict(proof={"method": "previous verified callback"})])
        args = (self.image, self.donor, {}, Path("."), self.units, self.layout, {})
        with patch.object(rep, "compare", side_effect=[[seed], [child], []]):
            proofs, counts = rep.resolve(*args)
        self.assertEqual(counts, [1, 1])
        self.assertEqual([proofs[i]["round"] for i in (4, 8)], [0, 1])
        for bad in (seed, dict(child, locals=[])):
            with patch.object(rep, "compare", side_effect=[[seed], [bad], []]):
                self.assertRaises(ConfigError, rep.resolve, *args)

    def test_callback_must_have_one_prior_proof_in_the_same_object(self):
        entry, = self.check()
        images = self.image, self.donor
        loc = (".text", 0, entry["input_offset"])
        entries = {loc: ("start", 4)}
        jobs = [({"symbol": "stop"},)]
        def resolve(prior, src="driver.c", jobs=jobs):
            return rep.trusted_targets(src, jobs, entries, {loc}, prior, images)
        self.assertEqual(resolve({4: entry}), {loc: entry})
        self.assertFalse(resolve({}))
        self.assertFalse(resolve({4: entry, 16: entry}))
        self.assertFalse(resolve({4: entry}, "other.c"))
        self.assertFalse(resolve({4: entry}, jobs=[({"symbol": "start"},)]))
        self.assertFalse(resolve({4: dict(entry, input_offset=20)}))
        self.assertFalse(resolve({4: dict(entry, linked=dict(offset=8, size=4))}))
        self.assertEqual(self.image.rows[16]["status"], "ambiguous")

    def test_no_ordinal_or_alias_assignment(self):
        for extra in ([(4, "t", "alias")], [(6, "t", "other")], [(8, "d", "unexpected")]):
            self.image = self.make(100, extra)
            self.assertFalse(self.check())
        self.names[2] = "start"
        self.image, self.donor = self.make(100), self.make(200)
        self.assertFalse(self.check())

    def test_both_bodies_and_both_anchors(self):
        for image in (self.image, self.donor):
            image.data = bytes(4)+b"diff"+bytes(24)
            self.assertFalse(self.check())
            image.data = bytes(32)
        for index in (0, 2, 3):
            saved = self.names[index]
            self.names[index] = "changed"
            self.image = self.make(100)
            self.assertFalse(self.check())
            self.names[index] = saved

    def test_ambiguous_input_or_output_file(self):
        self.units.append(dict(source="other/driver.c", object="other/driver.o"))
        self.assertFalse(self.check())
        self.units.pop()
        self.layout.files["driver.c"] = 2
        self.assertFalse(self.check())
        self.layout.files["driver.c"] = 1
        self.layout.starts[".text", 204] += 1
        self.assertFalse(self.check())
        self.layout.starts[".text", 204] = 1
        self.claims[".text", 0, 0] = "other.c", "start", 4
        self.assertFalse(self.check())

    def test_no_credit_for_unresolved_relocation(self):
        self.body = bytes(4), {(0, 999): (("external", "missing", 0),)}
        self.assertFalse(self.check())


if __name__ == "__main__":
    unittest.main()

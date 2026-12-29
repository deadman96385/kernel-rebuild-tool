from copy import deepcopy
import unittest

from krlib.config import ConfigError
from krlib import diagnostic_replay as replay


class DiagnosticReplay(unittest.TestCase):
    def test_line_number_collision_with_sleep_arguments(self):
        import struct
        site = dict(offset=0, donor=251, predicate=14, register=0)
        row = dict(symbol="wait", status="unchanged", changed=[], unchanged=[site])
        tables = {}
        for mode in ("control", "candidate", "control-split", "candidate-split"):
            section = ".text.wait" if mode.endswith("-split") else ".text"
            code = struct.pack("<3I", 0xe3a000fb, 0xe3a01ffa, 0xebfffffe)
            tables[mode] = {(section, "wait"): (code, {(8, 28): (("external", "usleep_range", -8),)})}
        self.assertEqual(replay.poll_delays(row, tables, True), [dict(offset=0, minimum=251, maximum=1000)])
        self.assertFalse(replay.poll_delays(row, tables, False))
        self.assertFalse(replay.poll_delays(dict(row, changed=[site]), tables, True))
        for mode in tables:
            bad = deepcopy(tables)
            body, slots = next(iter(bad[mode].values()))
            slots[8, 28] = (("external", "other", -8),)
            self.assertFalse(replay.poll_delays(row, bad, True))
        for value in (0xe3a01ff9, 0x13a01ffa, 0xe3a02ffa):
            bad = deepcopy(tables)
            for mode, units in bad.items():
                key = next(iter(units))
                body, slots = units[key]
                units[key] = body[:4]+struct.pack("<I", value)+body[8:], slots
            self.assertFalse(replay.poll_delays(row, bad, True))

    def test_branch_differences_must_exactly_partition_the_original(self):
        def words(*offsets):
            return dict(status="code-diff", different_words=len(offsets), word_offsets=list(offsets))
        replay.branch_partition(words(0, 8, 12), words(8), [0, 12])
        for after, lines in ((words(0, 8), [0, 12]), (words(8), [0]), (words(8, 16), [0, 12]),
                             (words(), [0, 8, 12]), (words(0, 8, 12), [])):
            with self.assertRaises(ConfigError):
                replay.branch_partition(words(0, 8, 12), after, lines)

    def setUp(self):
        ref = {(4, 28): (("function", "other", -8),)}
        self.original = [(b"abcd1234", ref)] * 2
        self.changed = [(b"ABCD1234", ref)] * 2
        self.words = [dict(offset=0)]
        agree = dict(status="agree", span={"offset": 124, "size": 8}, checked_targets=["other"])
        diff = dict(agree, status="code-diff", word_offsets=[0], different_words=1)
        self.before = deepcopy(dict(stock=diff, linked=agree, bindings=[]))
        self.after = deepcopy(dict(stock=agree, linked=diff, bindings=[]))

    def verify(self):
        replay.validate_change(self.original, self.changed, self.words, self.before, self.after)

    def test_two_sided(self):
        self.verify()
        self.after["stock"]["status"] = "code-diff"
        with self.assertRaises(ConfigError):
            self.verify()

    def test_bad_split_or_relocation(self):
        for part in (None, (b"ZZZZ1234", self.original[0][1]), (b"ABCD1234", {}),
                     (b"ABCD1235", self.original[0][1])):
            self.changed[1] = part
            with self.assertRaises(ConfigError):
                self.verify()

    def test_target_and_extent(self):
        for k, value in (("checked_targets", ["elsewhere"]), ("span", {"size": 8}),
                         ("different_words", 2), ("word_offsets", [4])):
            with self.subTest(key=k), self.assertRaises(ConfigError):
                saved = self.after["linked"][k]
                self.after["linked"][k] = value
                self.verify()
            self.after["linked"][k] = saved
        self.after["bindings"].append("new")
        with self.assertRaises(ConfigError):
            self.verify()

    def test_distinct_site_support_and_holdouts(self):
        def row(name, n, holdout):
            return dict(symbol=name, holdout=holdout, status="candidate", unchanged=[],
                        changed=[dict(offset=0, donor=n, stock=n+3, start=n, end=n+1, delta=3)])
        training = [row("a", 17, False), row("b", 23, False)]
        sample = row("c", 17, True)
        cfg = dict(regions=[[14, 26, 3]], holdouts=["c"])
        replay.assess(training+[sample], cfg)
        for batch in (training, training[:1]+[sample], training+[row("c", 30, True)]):
            with self.assertRaises(ConfigError):
                replay.assess(batch, cfg)
        sample["changed"][0]["delta"] = -3
        with self.assertRaises(ConfigError):
            replay.assess(training+[sample], cfg)

    def test_independent_controls(self):
        def control(run):
            unit = dict(source_sha256="src", generated_sha256="out", regions=[[1, 8, 2]],
                        command_sha256=run, object_sha256=run)
            matches = {"fn": dict(sites=self.words, after=self.after)}
            return deepcopy(dict(build=dict(run=run, units={"file": unit}), pins=dict(vmlinux=run),
                                 units={"file": dict(matches=matches)}))
        a, b = control("a"), control("b")
        self.assertEqual(replay.paired(a, b)["fn"]["source"], "file")
        for report in (a, b):
            unit = report["units"]["file"]
            unit["reconfirmed"] = {"prior": deepcopy(unit["matches"]["fn"])}
        self.assertEqual(set(replay.paired(a, b)), {"fn"})
        b["units"]["file"]["reconfirmed"]["prior"]["sites"][0]["offset"] = 999
        with self.assertRaises(ConfigError):
            replay.paired(a, b)
        a, b = control("a"), control("b")
        with self.assertRaises(ConfigError):
            replay.paired(a, a)
        b["units"]["file"]["matches"]["fn"]["sites"][0]["offset"] = 4
        with self.assertRaises(ConfigError):
            replay.paired(a, b)
        b["units"]["file"]["matches"].clear()
        with self.assertRaises(ConfigError):
            replay.paired(a, b)

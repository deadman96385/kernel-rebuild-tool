from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import stage_queue
from krlib.config import ConfigError, tomllib


class QueueDraft(unittest.TestCase):
    template = """[corpus]
module_trials = ["original"]
[corpus.branch_trials.main]
old = "old-pin"
[corpus.linked_controls]
main = ["old"]
[unrelated]
setting = true
"""

    def test_extend_without_changing_parent(self):
        queue = dict(sources=["driver-benchmarks/touch/proof.json"], modules=["audio"],
                     control_evidence=["owners"])
        result = stage_queue.draft(self.template, "main", queue, {"next": "a"*64})
        cfg = tomllib.loads(result)
        self.assertTrue(cfg["unrelated"]["setting"])
        corpus = cfg["corpus"]
        self.assertEqual(corpus["linked_controls"]["main"], ["old", "next"])
        self.assertEqual(corpus["branch_trials"]["main"], dict(old="old-pin", next="a"*64))
        self.assertEqual(corpus["module_trials"], ["original", "audio"])
        self.assertEqual(corpus["driver_benchmarks"], ["touch"])
        self.assertEqual(corpus["control_evidence"], ["owners"])

    def test_second_queue_preserves_first(self):
        initial = stage_queue.draft(self.template, "main", dict(control_evidence=["first"]), {})
        text = initial+'[scout_queue.previous]\ncontrol_evidence = ["first"]\n'
        draft = stage_queue.draft(text, "main", dict(control_evidence=["second"]), {})
        self.assertEqual(tomllib.loads(draft)["corpus"]["control_evidence"], ["first", "second"])
        self.assertEqual(tomllib.loads(draft)["scout_queue"], tomllib.loads(text)["scout_queue"])

    def test_reject_unsupported_or_conflicting_inputs(self):
        for q in (dict(sources=["unknown/trial/proof.json"]), dict(modules=["original"]),
                  dict(control_evidence=["same","same"]), dict(export_holds=["next"])):
            with self.assertRaises(ConfigError):
                stage_queue.draft(self.template, "main", q, {"next": "d"*64})
        with self.assertRaises(ConfigError):
            stage_queue.draft(self.template, "main", {}, {"old": "c"*64})

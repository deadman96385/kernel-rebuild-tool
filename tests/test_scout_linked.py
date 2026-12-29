"""A lead counted in several builds is still one location."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import scout_linked as scout
from krlib.config import ConfigError


def row(pos, status):
    ok = status == "linked-verified"
    return dict(scope="builtin", image="kernel", section="kallsyms", symbol="label"+str(pos),
                offset=str(pos), size="16", status=status, aliases="", source="driver.c",
                object_status="agree/agree" if ok else "code-diff", evidence="kbuild" if ok else "")


def trial(*passed):
    return scout.builtin(row(i, "linked-verified" if i in passed else "open") for i in range(5))


class Preview(unittest.TestCase):
    def test_reconcile(self):
        base = trial(0, 1)
        base[2]["status"] = "object-verified"
        previous = deepcopy(base)
        stats, changes = scout.compare(base, trial(0), {"a": trial(0, 1, 3), "b": trial(2, 3, 4)})
        self.assertEqual(stats["distinct_new"], 2)
        self.assertEqual(stats["overlap"], {"a|b": 1, "b": 1})
        self.assertEqual(stats["trials"]["b"], dict(verified=3, parent_gains=3, parent_losses=1, new=2))
        self.assertEqual([r["change"] for r in changes], ["parent loss", "already covered", "upgrade", "new", "new"])
        self.assertEqual(changes[0]["missing"], "b")
        self.assertEqual(base, previous)

    def test_rejects_stale_or_incomplete_evidence(self):
        with self.assertRaises(ConfigError):
            scout.compare(trial(), trial(1), {"a": trial(1)})
        with self.assertRaises(ConfigError):
            scout.builtin([row(1, "open"), row(1, "open")])
        for field, value in (("symbol", "other"), ("size", 12), ("evidence", ""), ("source", "")):
            bad = trial(1)
            bad[1][field] = value
            with self.assertRaises(ConfigError):
                scout.compare(trial(), trial(), {"a": bad})

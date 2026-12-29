"""The follow-up may use established labels and witnessed branches only."""
from pathlib import Path
import os
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import flash_recheck as probe


class Flash(unittest.TestCase):
    def test_only_proven_base(self):
        key = (".data", 0, 0)
        refs = {(0, 43): (key,), (4, 44): (key,), (8, 2): (key,),
                (12, 43): ((".data", 0, 4),), (16, 43): (key, key)}
        bound = probe.bind((bytes(20), refs), {key: "array"})[1]
        self.assertEqual(bound[0, 43], (("external", "array", 0),))
        self.assertEqual(bound[0, 43], bound[4, 44])
        for pos in ((8, 2), (12, 43), (16, 43)):
            self.assertEqual(bound[pos], refs[pos])

    def test_retains_original_words_and_references(self):
        refs = {(4, 43): (("external", "pointer", 0),)}
        split = {**refs, (0, 28): (("function", "callee", -8),)}
        calls = [dict(offset=0, relocation=28)]
        before = (bytes(8), refs)
        after = (b"call"+bytes(4), split)
        self.assertTrue(probe.same_except_calls(before, after, calls))
        for bad in ((b"callmore", split), (after[0], refs), (after[0], {(0, 28): split[0, 28]}),
                    (after[0], {**split, (4, 43): (("external", "other", 0),)})):
            self.assertFalse(probe.same_except_calls(before, bad, calls))

    @unittest.skipUnless(os.environ.get("KR_RM330_FLASH"), "optional paired source builds")
    def test_rm330(self):
        dev = probe.Device(os.environ["KR_RM330_FLASH"])
        self.assertEqual(probe.run(dev, "ft_spi", check=True), ["fts_fw_resume", "fts_fwupg_exit", "fts_fwupg_work"])

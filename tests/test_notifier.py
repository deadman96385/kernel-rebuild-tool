"""Independent synthetic A32 callback registration and byte-width controls."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import byte_state, calibration, notifier, source_trial
from krlib.config import ConfigError


def arm(*words):
    return struct.pack(f"<{len(words)}I", *words)


class Notifier(unittest.TestCase):
    def test_preindexed_store_and_tail_call(self):
        body = arm(0xe3001040, 0xe3401000, 0xe5201010, 0xea000003)
        trace = notifier.trace(body, 12)
        self.assertEqual((trace["address"], trace["displacement"], trace["tail"]), (64, -16, True))
        table = [(0, "t", "work"), (16, "t", "next"), (32, "T", "api"),
                 (48, "t", "notify"), (64, "T", "notify"), (80, "T", "end")]
        args = (0, table, {"api": {32}}, dict(offset=0, size=16), "api", "notify")
        evidence, span = notifier.stock_trace(body+bytes(80), *args, "T")
        self.assertEqual(span["offset"], 64)
        self.assertEqual(evidence, trace)
        with self.assertRaises(ConfigError):
            notifier.stock_trace(body+bytes(80), *args, "t")
        for offset in (0, 4, 12):
            corrupt = bytearray(body+bytes(80))
            corrupt[offset] ^= 1
            with self.assertRaises(ConfigError):
                notifier.stock_trace(corrupt, *args, "T")

    def test_reject_unproven_store_or_branch_entry(self):
        words = [0xe3000040, 0xe3400000, 0xe5a90014, 0xe1a00009, 0xeb000003]
        self.assertEqual(notifier.trace(arm(*words), 16)["displacement"], 20)
        for index, wrong in [(0, 0xe3001040), (1, 0xe3401000), (2, 0xe5890014), (2, 0xe5a91014),
                             (3, 0xe1a00008), (3, 0x11a00009), (4, 0x1b000003)]:
            changed = words.copy()
            changed[index] = wrong
            with self.assertRaises(ConfigError):
                notifier.trace(arm(*changed), 16)
        with self.assertRaises(ConfigError):
            notifier.trace(arm(0xea000000, *words), 20)

    def test_exact_byte_access(self):
        low, high, store = 0xe3001058, 0xe3401000, 0xe5c10000
        sample = arm(low, high, 0xe2400072, 0xe16f0f10, 0xe1a002a0, store)
        self.assertEqual(byte_state.traces(sample, 88),
                         [dict(low=0, high=4, access=20, action="write", width=1)])
        for wrong in (0xe5810000, 0xe5c10001, 0xe5e10000, 0x15c10000, 0xe7c10002):
            self.assertFalse(byte_state.traces(arm(low, high, wrong), 88))
        self.assertFalse(byte_state.traces(arm(low, high, 0xe3a01000, store), 88))
        self.assertFalse(byte_state.traces(arm(low, high, 0xeb000030, store), 88))
        self.assertFalse(byte_state.traces(arm(0xea000000, low, high, store), 88))

    def test_taken_byte_store(self):
        words = [0xe3008000, 0xe3408000, 0xe5d80000, 0xe3500000, 0x1a000001,
                 0xe3a08000, 0xe3a05001, 0xe5c85000]
        code = arm(*words)
        reads = byte_state.traces(code, 0)
        self.assertEqual(byte_state.branch_writes(code, reads),
                         [dict(low=0, high=4, access=28, action="write", width=1, branch=16)])
        self.assertFalse(byte_state.branch_writes(code, reads, {(16, 29): ()}))
        for i, replacement in ((2, 0xe5d88000), (3, 0xe3510000), (4, 0x1a000002),
                               (4, 0x0a000001), (7, 0xe5c75000), (7, 0xe5885000)):
            bad = words.copy()
            bad[i] = replacement
            raw = arm(*bad)
            self.assertFalse(byte_state.branch_writes(raw, byte_state.traces(raw, 0)))

    def test_relocated_call_live_range(self):
        code = arm(0xe3007000, 0xe3407000, 0xeb000000, 0xe1a02003, 0xe5d70000)
        key = (".bss", 0, 12)
        refs = {(0, 43): (key,), (4, 44): (key,), (8, 28): (("external", "run", -8),)}
        self.assertEqual(byte_state.traces(code, 0, refs, key)[0]["access"], 16)
        for k in refs:
            self.assertFalse(byte_state.traces(code, 0, {p: v for p, v in refs.items() if p != k}, key))
        refs[4, 44] = ((".bss", 0, 16),)
        self.assertFalse(byte_state.traces(code, 0, refs, key))

    def test_disagreeing_width_inputs(self):
        a = dict(low=4, high=8, access=12, action="read", width=1)
        b = dict(a, access=16)
        with self.assertRaises(ConfigError):
            byte_state.paired([a], [a], [b], "read")
        with self.assertRaises(ConfigError):
            byte_state.paired([a], [a], [a], "write")
        with self.assertRaises(ConfigError):
            byte_state.paired([a, b], [a, b], [a, b], "read")

    def test_distinct_ordered_byte_traces(self):
        traces = [dict(low=x, high=x+4, access=x+8, action="read", width=1) for x in (8, 52, 92)]
        self.assertEqual(byte_state.paired(traces, traces, traces, "read"),
                         dict(stock=traces, compiled=traces))
        for bad in (traces[:2], traces[::-1], traces+[traces[0]], traces[:2]+[dict(traces[2], width=2)]):
            with self.assertRaises(ConfigError):
                byte_state.paired(traces, bad, bad, "read")
        for bad in (traces[::-1], traces+[traces[0]], traces[:2]+[dict(traces[2], width=2)]):
            with self.assertRaises(ConfigError):
                byte_state.paired(bad, bad, bad, "read")

    def test_independent_loop_profiles(self):
        ok, diff = dict(status="agree"), dict(status="code-diff")
        before = dict(init=ok, read=diff, write=ok)
        after = dict(init=ok, read=ok, write=diff)
        self.assertEqual(calibration.loop_changes(before, after),
                         dict(compared=3, original=2, alternate=2, gained=["read"], lost=["write"]))
        with self.assertRaises(ConfigError):
            calibration.loop_changes(before, dict(read=ok, init=ok))
        with self.assertRaisesRegex(ConfigError, "alternate compiler"):
            source_trial.preserve(dict(loop_control=dict(additional={"read": {}})), dict(functions=before))

    def test_compiler_profiles_require_every_control(self):
        settings = {"kernel_c_semantics": True}
        for option, _, flags in calibration.STAGES:
            settings[option] = True
            self.assertEqual(calibration.stages(settings)[-1][2], flags)
            for needed in settings.keys()-{option}:
                with self.assertRaises(ConfigError):
                    calibration.stages(dict(settings, **{needed: False}))
        self.assertEqual(calibration.stages({}), [])

    def test_generated_driver_loss_cannot_be_offset_by_gains(self):
        match, other = dict(status="agree"), dict(status="size-diff")
        before = dict(functions={"up": match, "read": other}, tables={"ops": match})
        after = dict(functions={"up": match, "read": match}, tables={"ops": match})
        self.assertEqual(calibration.generated_guard(before, after)["functions"]["gained"], ["read"])
        for bad in (dict(after, functions={"up": other, "read": match}),
                    dict(after, tables={"ops": other}), dict(after, tables={"different": match})):
            with self.assertRaises(ConfigError):
                calibration.generated_guard(before, bad)

    def test_replay_guards(self):
        for key, _, _ in calibration.STAGES:
            with self.assertRaises(ConfigError):
                calibration.profile_compiler({}, key)
        row = dict(kernel=dict(status="agree"), phi=dict(status="size-diff"), symbol="boot")
        with self.assertRaises(ConfigError):
            calibration.semantics_summary([row], "kernel", "phi")
        with self.assertRaises(ConfigError):
            source_trial.preserve(dict(notifier={"stock": {"address": 1}}), {})
        with self.assertRaises(ConfigError):
            source_trial.preserve(dict(state_link={"byte_flags": {"ready": {"read": {}}}}), {})

"""Opt-in integration tests. Supply private device.toml paths and disposable build roots."""
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import builtins, recipes, release, stock
from krlib.build import digest
from krlib.config import Device, norm
from krlib.plan import Plan
from krlib.workspace import catalog


@unittest.skipUnless(os.getenv("KR_RM330"), "set KR_RM330 to the imported 01.03.2500 device.toml")
class Controller(unittest.TestCase):
    @unittest.skipUnless(os.getenv("KR_RM330_TOUCH"), "set KR_RM330_TOUCH to exercise the A32 compiler")
    def test_store_order_compiler(self):
        import struct
        import subprocess
        import tempfile
        from krlib import arm_differences, calibration
        from krlib.elfmod import Module
        dev = Device(os.environ["KR_RM330"])
        cc, _ = calibration.profile_compiler(dev.raw["recovery"]["calibration"], "store_order")
        with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as base:
            src = Path(base)/"stores.c"
            src.write_text("""
struct rec { int drive; unsigned long long sector; int flag; };
void release(struct rec *p) {
    p->drive = -1;
    p->sector = ~0ULL;
    p->flag = 0;
}
void observed(volatile struct rec *p) {
    p->sector = ~0ULL;
    p->flag = 0;
    p->drive = -1;
}
void publish(struct rec *p) {
    p->sector = ~0ULL;
    p->flag = 0;
    __atomic_store_n(&p->drive, -1, __ATOMIC_RELEASE);
}
void distinct(struct rec *a, struct rec *b) {
    a->sector = ~0ULL;
    a->flag = 0;
    b->drive = -1;
}
""")
            def compile_stores(extra):
                obj = src.with_suffix(".o")
                subprocess.run([cc, "-target", "armv7a-linux-gnueabi", "-marm", "-msoft-float", "-O2",
                                "-fno-strict-aliasing", "-mllvm", "-verify-machineinstrs", *extra,
                                "-c", str(src), "-o", str(obj)], check=True)
                return Module(obj).bodies()
            before = compile_stores([])
            after = compile_stores(calibration.STORE_FLAGS)
            for label in ("observed", "publish", "distinct"):
                self.assertTrue(before[".text", label])
                self.assertEqual(before[".text", label], after[".text", label])
            def words(group):
                code, refs = group[".text", "release"]
                self.assertFalse(refs)
                return [w for w, in struct.iter_unpack("<I", code) if w & 0xfff00000 == 0xe5800000]
            self.assertEqual(arm_differences.stores(words(before), words(after)),
                             dict(base=0, stock=[8, 12, 16, 0], candidate=[0, 8, 12, 16]))

    @unittest.skipUnless(os.getenv("KR_RM330_TOUCH"), "set KR_RM330_TOUCH to exercise the A32 compiler")
    def test_frame_store_compiler(self):
        import struct
        import subprocess
        import tempfile
        from krlib import arm_differences, calibration
        from krlib.elfmod import Module
        dev = Device(os.environ["KR_RM330"])
        cc, _ = calibration.profile_compiler(dev.raw["recovery"]["calibration"], "frame_stores")
        with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as base:
            src = Path(base)/"frame.c"
            src.write_text("""
struct msg { void *tx; void *rx; unsigned count; int more[10]; void *next; void *prev; };
extern void submit(struct msg *);
extern void submit_array(unsigned *);
void send(void *tx, void *rx, unsigned count) {
    struct msg m = { .tx = tx, .rx = rx, .count = count };
    submit(&m);
}
void observed(void *tx, void *rx, unsigned count) {
    volatile struct msg m;
    m.count = count;
    m.rx = rx;
    m.tx = tx;
    submit((struct msg *)&m);
}
void cleared(void) {
    struct msg m;
    m.count = 0;
    m.rx = 0;
    m.tx = 0;
    submit(&m);
}
void array(unsigned a, unsigned b, unsigned c) {
    unsigned data[3] = { a, b, c };
    submit_array(data);
}
void publish(unsigned a, unsigned b) {
    struct msg m;
    __atomic_store_n(&m.more[0], a, __ATOMIC_RELAXED);
    __atomic_store_n(&m.count, b, __ATOMIC_RELAXED);
    submit(&m);
}
struct list { struct list *next, *prev; };
struct pair { unsigned long long first, second; };
extern void use_list(struct list *);
extern void use_pair(struct pair *);
void self_link(void) {
    struct list node = { &node, &node };
    use_list(&node);
}
void wide(unsigned long long value) {
    struct pair p = { value, value };
    use_pair(&p);
}
""")
            def compile_frame(extra):
                obj = src.with_suffix(".o")
                subprocess.run([cc, "-target", "armv7a-linux-gnueabi", "-marm", "-msoft-float", "-O2",
                                "-fno-strict-aliasing", "-mllvm", "-verify-machineinstrs", *extra,
                                "-c", str(src), "-o", str(obj)], check=True)
                return Module(obj).bodies()
            before = compile_frame([])
            after = compile_frame(calibration.FRAME_FLAGS)
            for label in ("observed", "publish", "cleared", "array", "self_link", "wide"):
                self.assertEqual(before[".text", label], after[".text", label])
            def words(group):
                code, _ = group[".text", "send"]
                return [w for w, in struct.iter_unpack("<I", code) if w & 0xffff0000 == 0xe58d0000]
            self.assertEqual(arm_differences.stores(words(before), words(after)),
                             dict(base=13, stock=[12, 8, 4], candidate=[4, 8, 12]))

    @unittest.skipUnless(os.getenv("KR_RM330_TOUCH"), "set KR_RM330_TOUCH to exercise the A32 compiler")
    def test_shared_add_compiler(self):
        import re
        import subprocess
        import tempfile
        from krlib import calibration
        dev = Device(os.environ["KR_RM330"])
        cc, _ = calibration.profile_compiler(dev.raw["recovery"]["calibration"], "shared_adds")
        with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as base:
            src = Path(base)/"cmp.c"
            src.write_text("""
int advance(int a, int b, int *out) {
    int next = a + 2;
    *out = next;
    return next < b + 8;
}
int limit(int a, int b, int *out) {
    int stop = b + 2;
    *out = stop;
    return a + 8 < stop;
}
int single(int a, int b) { return a + 1 < b + 8; }
int equal(int a, int b, int *out) {
    int next = a + 2;
    *out = next;
    return next < b + 2;
}
""")
            def offsets(extra):
                cmd = [cc, "-target", "armv7a-linux-gnueabi", "-marm", "-msoft-float", "-O2", *extra]
                subprocess.run([*cmd, "-mllvm", "-verify-machineinstrs", "-c", src, "-o", src.with_suffix(".o")],
                               check=True)
                ir = subprocess.check_output([*cmd, "-S", "-emit-llvm", src, "-o", "-"], text=True)
                return {n: re.findall(r"add nsw i32 %\d+, (\d+)", block)
                        for n, block in re.findall(r"^define .*?@(\w+)\([^\n]*\{([^}]+)\}", ir, re.M)}
            before, after = offsets([]), offsets(calibration.SHARED_FLAGS)
            for name in ("advance", "limit"):
                self.assertEqual(before[name], ["2", "6"])
                self.assertEqual(after[name], ["2", "8"])
            for name in ("single", "equal"):
                self.assertEqual(before[name], after[name])

    @unittest.skipUnless(os.getenv("KR_RM330_TOUCH"), "set KR_RM330_TOUCH to check compiler controls")
    def test_calibration_evidence(self):
        import json
        dev = Device(os.environ["KR_RM330"])
        d = json.loads((dev.reports/"recovery/arm-calibration.json").read_text())
        self.assertEqual(d["stock_sha256"], digest(dev.stock_kernel))
        self.assertEqual(d["loop_base"], "shared")
        self.assertEqual(len(d["files"]), 21)
        for unit in d["files"].values():
            hashes = unit["objects"]
            for before, disabled in (("kernel", "phi_off"), ("phi", "iv_off"), ("iv", "asm_off"),
                                     ("asm", "live_off"), ("live", "store_off"), ("store", "frame_off"),
                                     ("frame", "shared_off")):
                self.assertEqual(hashes[before], hashes[disabled])
            for row in unit["functions"].values():
                if row["live"]["status"] == "agree":
                    self.assertEqual(row["store"]["status"], "agree")
                if row["store"]["status"] == "agree":
                    self.assertEqual(row["frame"]["status"], "agree")
                if row["frame"]["status"] == "agree":
                    self.assertEqual(row["shared"]["status"], "agree")
        self.assertGreaterEqual(d["asm_counts"]["holdout"]["asm"], 179)
        self.assertGreaterEqual(d["asm_counts"]["sources"]["asm"], 246)
        for name, n, tables in (("s1", 10, 3), ("sgm3804", 4, 3), ("sgm37604", 5, 3),
                                ("sdcard", 4, 2), ("battery", 19, 15)):
            row = d["generated"][name]
            self.assertEqual(row["profile"], "shared")
            self.assertEqual(row["source_sha256"], digest(dev.reports/"recovery"/(name+".kernel.c")))
            for key, minimum in (("functions", n), ("tables", tables)):
                self.assertFalse(row["changes"][key]["lost"])
                self.assertGreaterEqual(row["changes"][key]["alternate"], minimum)

    @unittest.skipUnless(os.getenv("KR_RM330_CORPUS") == "exfat-05", "set KR_RM330_CORPUS=exfat-05")
    def test_policy_replay(self):
        from krlib import policy_replay
        dev = Device(os.environ["KR_RM330"])
        cases = policy_replay.run(dev, "policy-byte", check=True)["traces"]
        self.assertEqual(len(cases), 28)
        self.assertEqual(sum(row["parse"] is None for row in cases), 4)
        for row in cases:
            calls = [e for e in row["effects"] if e[0] == "sscanf"]
            writes = [e for e in row["effects"] if e[0] == "write"]
            self.assertEqual(bool(calls), row["governor"] and row["parse"] is not None)
            self.assertEqual(bool(writes), row["governor"] and row["parse"] == 1)

    @unittest.skipUnless(os.getenv("KR_RM330_CORPUS") == "exfat-05", "set KR_RM330_CORPUS=exfat-05")
    def test_policy_recovery(self):
        from krlib import policy_attr, unit_recovery
        dev = Device(os.environ["KR_RM330"])
        scan = policy_attr.scan(dev, check=True)
        self.assertEqual(set(scan["candidates"]), {"disable_cpucooling"})
        self.assertEqual(len(scan["pending"]), 121)
        result = policy_attr.run(dev, "policy-byte", check=True)
        trial = result["kernel_trial"]
        bindings = trial["bindings"]
        self.assertEqual((bindings["guard"], bindings["flag"], bindings["allocated"]), (64, 252, 256))
        self.assertEqual(bindings["before"]["size"], 252)
        self.assertEqual(bindings["after"]["size"], 256)
        self.assertEqual(bindings["field_type"], "bool")
        self.assertEqual(bindings["exports"]["matched"], {"control": 16, "u8": 16, "bool": 35})
        self.assertEqual(len(result["preserved_direct"]), 17)
        self.assertEqual({n: t["size"] for n, t in trial["tables"].items()},
                         {"disable_cpucooling": 16, "default_attrs": 52})
        for prefix, size in (("show_", 20), ("store_", 136)):
            f = trial["functions"][prefix+"disable_cpucooling"]
            self.assertEqual((f["status"], f["size"]), ("agree", size))
        for name, callback, count, pending in (
                ("usb-extcon", "usb_extcon_shutdown", 8, "usb_extcon_detect_cable"),
                ("usb-typec", "dfp_detect_handler", 13, "qpnp_typec_probe"),
                ("usb-cdev", "cdev_device_release", 13, "cser_set_inst_name")):
            result = unit_recovery.run(dev, name, check=True)
            trial = result["kernel_trial"]
            self.assertIn(callback, trial["bindings"]["gained"])
            self.assertGreaterEqual(len(trial["bindings"]["gained"]), count)
            self.assertNotEqual(trial["functions"][pending]["status"], "agree")
            if name == "usb-typec":
                self.assertEqual(trial["tables"]["dev_attr_cc_state"]["checked_targets"],
                                 ["b'cc_state'", "show_cc_state"])
                self.assertEqual(trial["functions"]["qpnp_typec_masked_write"]["size"], 312)
                self.assertEqual(trial["functions"]["qpnp_typec_force_mode"]["size"], 308)
                mode = trial["tables"]["mode_text"]
                self.assertEqual((mode["anchor"], mode["address"] - mode["anchor_address"]),
                                 ("qpnp_typec_match_table", 392))
                self.assertEqual(mode["checked_targets"], ["b'ufp'", "b'dfp'", "b'none'"])
            if name == "usb-cdev":
                proof = trial["sections"]
                self.assertEqual(len(proof["control"]), 4)
                self.assertTrue(proof["control"].keys() <= proof["agreements"].keys())
                self.assertIn("usb_cser_notify_complete", proof["added"])
                caller = proof["agreements"]["usb_cser_notify_complete"]
                self.assertEqual(caller["size"], 112)
                call, = caller["calls"]
                self.assertEqual((call["offset"], call["target"], call["link"], call["condition"]),
                                 (92, "port_notify_serial_state", True, 14))

    @unittest.skipUnless(os.getenv("KR_RM330_CORPUS") == "exfat-05", "requires the ADC donor")
    def test_adc_recovery(self):
        from copy import deepcopy
        from krlib import adc_recovery as adc, paired_recovery
        from krlib.config import ConfigError
        dev = Device(os.environ["KR_RM330"])
        trial = adc.run(dev, "adc-therm", check=True)["kernel_trial"]
        cfg = dev.raw["adc_trial"]["adc-therm"]
        self.assertEqual(len(trial["gained"]), 25)
        self.assertEqual(len(trial["preserved"]), 16)
        self.assertEqual(trial["functions"][cfg["to_fn"]]["size"], 536)
        self.assertEqual(trial["bindings"]["offset"], 108)
        self.assertEqual(len(trial["registration"]["tables"]["vadc_scale_fn"]["checked_targets"]), 26)
        for report, count in ((trial, 44), (trial["registration"], 10)):
            self.assertEqual(len(report["exports"]["stock"]), count)
            self.assertEqual(report["exports"]["differences"], [])
        root, _, _, _, _, data, origin, symbols, _ = paired_recovery.inputs(dev, cfg)
        names = (cfg["header"], cfg["implementation"]["source"], cfg["registration"]["source"])
        sources = {n: (root/"tree"/n).read_text() for n in names}
        mutated = bytearray(data)
        m = adc.NamedData(mutated, origin, symbols)
        def reject(message, src=sources, config=cfg):
            with self.assertRaisesRegex(ConfigError, message):
                adc.generate(m, src, config)
        def change(sym, delta, text, bit=1):
            i = m.offset(sym, "rtTR") + delta
            mutated[i] ^= bit
            reject(text)
            mutated[i] ^= bit
        change('vadc_scale_fn', 14*4, 'registration mismatch')
        change('vadc_scale_fn', cfg['slot']*4, 'registration mismatch')
        change('__ksymtab_'+cfg['to_fn'],0,'missing export')
        change('__kstrtab_'+cfg['to_fn'],0,'missing export')
        change(cfg['to_fn'],min(map(int, cfg['call_sites'])),'wrong call')
        change(cfg['to_fn'],cfg['references'][0][1],'wrong low reference')
        change(cfg['to_fn'],cfg['references'][1][2],'wrong high reference')
        change(cfg['to_fn'],cfg['references'][1][0],'wrong value reference')
        change(cfg['to_fn'],0,'non-sibling opcode')
        change(cfg['to_maps'][0],4,'invalid point')
        change(cfg['to_maps'][1],3,'invalid point',0x80)
        cfg2=deepcopy(cfg)
        cfg2['axis'][-1]-=1
        reject('bad extent',config=cfg2)
        bad_sources=dict(sources)
        bad_sources[names[1]]+=cfg['to_fn']
        reject('duplicate source',src=bad_sources)
        idx=m.by_name[cfg['to_maps'][1]][0]
        m.by_name[cfg['to_maps'][1]].append(idx)
        reject('missing or ambiguous')
        m.by_name[cfg['to_maps'][1]].pop()
        m.by_offset[m.offset(cfg['to_maps'][1],'rR')].append(idx)
        reject('aliased')

    @unittest.skipUnless(os.getenv("KR_RM330_CORPUS") == "exfat-05", "set KR_RM330_CORPUS=exfat-05")
    def test_register_probes(self):
        from krlib import corpus_registers
        dev = Device(os.environ["KR_RM330"])
        result = corpus_registers.run(dev, "exfat-05", "exfat-07", check=True)
        self.assertEqual(result["repeated_builds"], 2)
        self.assertGreaterEqual(result["candidates"], result["reproduced"])
        self.assertGreaterEqual(list(result["confirmed_by_linked"].values()).count("exfat-08"), 95)
        for row in result["trials"]:
            self.assertEqual(set(row["matches"]), set(row["gained"]) & row["hypotheses"].keys())
            self.assertEqual(row["after"]-row["before"], len(row["gained"])-len(row["lost"]))

    @unittest.skipUnless(os.getenv("KR_RM330_CORPUS") == "exfat-05", "set KR_RM330_CORPUS=exfat-05")
    def test_module_order(self):
        import csv
        from krlib import module_order
        dev = Device(os.environ["KR_RM330"])
        result = module_order.run(dev, "exfat-05", check=True)
        self.assertEqual(result["findings"], sum(result["groups"].values()))
        folder = dev.reports/"corpus"/"exfat-05"
        with (folder/"module-order.tsv").open() as stream:
            rows = list(csv.DictReader(stream, delimiter="\t"))
        keys = {(r["image"], r["section"], r["location"]) for r in rows}
        self.assertEqual(len(keys), result["findings"])
        self.assertEqual(len(rows), len(keys))
        with (folder/"functions.tsv").open() as stream:
            opened = {(r["image"], r["section"], r["offset"]) for r in csv.DictReader(stream, delimiter="\t")
                      if r["status"] == "open" and r["scope"] == "module"}
        self.assertTrue(keys <= opened)
        for row in rows:
            self.assertCountEqual(row["stock"].split(), row["compiled"].split())
            self.assertNotEqual(row["stock"], row["compiled"])
        self.assertNotIn("limProcessRMCMessages", [r["symbol"] for r in rows])

    @unittest.skipUnless(os.getenv("KR_RM330_CORPUS") == "exfat-05", "set KR_RM330_CORPUS=exfat-05")
    def test_instruction_order(self):
        import csv
        from krlib import corpus_order
        dev = Device(os.environ["KR_RM330"])
        result = corpus_order.run(dev, "exfat-05", check=True)
        self.assertEqual(sum(result["groups"].values()), result["findings"])
        folder = dev.reports/"corpus"/"exfat-05"
        with (folder/"instruction-order.tsv").open() as stream:
            leads = list(csv.DictReader(stream, delimiter="\t"))
        with (folder/"functions.tsv").open() as stream:
            eligible = {row["symbol"] for row in csv.DictReader(stream, delimiter="\t")
                        if row["scope"] == "builtin" and row["status"] == "open"
                        and row["object_status"] == "code-diff/agree"}
        self.assertEqual(len(eligible), result["candidates"])
        self.assertEqual(len(leads), result["findings"])
        for row in leads:
            self.assertIn(row["symbol"], eligible)
            self.assertEqual(row["status"], "open")
            self.assertEqual(row["first_compiled"].split(" / "), row["first_stock"].split(" / ")[::-1])
            self.assertEqual(int(row["pairs"]), len(row["pair_offsets"].split(",")))

    @unittest.skipUnless(os.getenv("KR_RM330_CORPUS") == "exfat-05", "set KR_RM330_CORPUS=exfat-05")
    def test_filename_controls(self):
        from krlib import corpus_diagnostics
        dev = Device(os.environ["KR_RM330"])
        result = corpus_diagnostics.run(dev, "exfat-05", "exfat-07", check=True)
        ipa = result["sources"]["drivers/platform/msm/ipa/ipa_api.c"]
        self.assertTrue(ipa["reproduces_alternate_unit"])
        self.assertEqual((ipa["emitted"], ipa["explained"]), (187, 169))
        self.assertEqual(ipa["gains"]["ipa_connect"]["mapped"]["locals"], ["ipa_api_ctrl", "ipa_api_hw_type"])
        self.assertGreaterEqual(result["explained"], 239)
        net = result["sources"]["net/core/dev.c"]
        for name, header, callee in (("net_inc_ingress_queue", "jump_label.h", "static_key_slow_inc"),
                                     ("__netdev_printk", "netdevice.h", "netdev_reg_state")):
            gain = net["gains"][name]
            self.assertTrue(gain["explained"])
            self.assertEqual(gain["mapped_input"], "include/linux/"+header)
            self.assertIn(gain["mapped_input"], net["headers"])
            self.assertIn(callee, {site["callee"] for site in gain["inline_sites"]})
        for record in result["sources"].values():
            for gain in record["gains"].values():
                if gain["explained"]:
                    self.assertTrue(gain["reproduces_alternate"])
                    self.assertEqual(gain["original"]["stock"], "target-diff")
                    self.assertEqual(gain["original"]["linked"], "agree")
                    self.assertEqual(gain["mapped"]["stock"], "agree")
                    self.assertEqual(gain["mapped"]["linked"], "agree")

    @unittest.skipUnless(os.getenv("KR_RM330_CORPUS") == "exfat-05", "set KR_RM330_CORPUS=exfat-05")
    def test_module_owner_controls(self):
        """Hide the known source labels and score the inferred owner against the original."""
        from collections import Counter
        from dataclasses import replace
        import json
        from krlib import module_bodies, module_locals
        dev = Device(os.environ["KR_RM330"])
        folder = dev.reports/"corpus/exfat-05"
        manifest = folder/"module-trials.json"
        summary = json.loads((folder/"summary.json").read_bytes())
        self.assertEqual(digest(manifest), summary["reports"][manifest.name])
        trials = json.loads(manifest.read_bytes())
        for hidden, visible, minimum in [("prima", "prima_pta_lines", 18),
                                         ("prima_pta_lines", "prima", 18),
                                         ("audio", "audio_lines", 210)]:
            correct = Counter()
            for image, result in trials[hidden]["comparisons"].items():
                stem = result["stem"]
                indexes = []
                for trial in (hidden, visible):
                    info = trials[trial]
                    path = Path(info["archive"])/(stem+".ko")
                    self.assertEqual(digest(path), info["comparisons"][image]["trial_sha256"])
                    indexes.append(module_bodies.Index(path, stem))
                a, b = indexes
                original = {(r.section, r.start, r.name, r.size): r.unit for r in a.locals.rows}
                a.locals.files.clear()
                a.locals.rows = [replace(r, unit="") for r in a.locals.rows]
                for record in module_locals.bind(a, b).values():
                    key = record["section"], record["stock"], record["stock_symbol"], record["stock_size"]
                    self.assertEqual(original[key], record["source"], (hidden, visible, key))
                    correct[record["kind"]] += 1
            print(hidden, visible, dict(correct))
            self.assertGreaterEqual(sum(correct.values()), minimum)

    @unittest.skipUnless(os.getenv("KR_RM330_CORPUS"), "set KR_RM330_CORPUS for the linked census")
    def test_r8152_and_corpus(self):
        import csv
        import json
        from krlib import corpus_profile, corpus_view, source_trial
        dev = Device(os.environ["KR_RM330"])
        run = os.environ["KR_RM330_CORPUS"]
        trial = source_trial.run(dev, "r8152", check=True)
        self.assertEqual(len(trial["backport"]["errors"]), 6)
        self.assertGreaterEqual(trial["counts"]["agree"], 30)
        self.assertEqual(len(trial["functions"]), 106)
        report = corpus_profile.run(dev, run, check=True)
        folder = dev.reports/"corpus"/run
        corpus_view.write(folder, dev.name, run, check=True)
        self.assertEqual(report["builtin"]["total"], 48216)
        self.assertEqual(report["module"]["total"], 8168)
        self.assertEqual(report["module_count"], 22)
        self.assertEqual(report["paired_modules"], 22)
        self.assertGreaterEqual(report["builtin"]["verified"], 24319)
        self.assertGreaterEqual(report["module"]["verified"], 4796)
        self.assertGreaterEqual(report["overall"]["verified"], 29115)
        self.assertGreater(report["adjacent_callers"], 0)
        self.assertGreater(report["constant_callers"], 0)
        self.assertGreater(report["module_table_callers"], 0)
        self.assertGreaterEqual(report["covered_units"], 237)
        self.assertGreaterEqual(report["local_matches"], 6319)
        self.assertLessEqual(report["unresolved_remaining"], 3439)
        trials = json.loads((folder/"module-trials.json").read_bytes())
        self.assertEqual(trials["audio"]["comparisons"]["vendor/lib/modules/audio_stub.ko"]["module"]["status"],
                         "match")
        self.assertGreaterEqual(sum(r["added"] for r in report["alternate_modules"]
                                    if r["image"].endswith("/pronto_wlan.ko")), 3434)
        for trial in trials.values():
            self.assertEqual(trial["repeated_builds"], 2)
            self.assertGreaterEqual(len(trial["diagnostics"]), 2)
        wlan = "vendor/lib/modules/pronto_wlan.ko"
        comparison = trials["prima_pta"]["comparisons"][wlan]
        debug, = [r for r in comparison["functions"] if r["symbol"] == "hdd_debugfs_init"]
        self.assertIn("fops_wowenable", debug["tables"])
        operations = comparison["tables"]["fops_wowenable"]
        self.assertEqual(operations["size"], 120)
        self.assertTrue(any("callback" in p for p in operations["pointers"]))
        for name, expected in (("prima_pta", "missing-source"), ("prima_pta_emit", "agree")):
            record, = [r for r in trials[name]["comparisons"][wlan]["functions"]
                       if r["symbol"] == "ibss_peer_find"]
            self.assertEqual(record["status"], expected)
        self.assertEqual(record["size"], 84)
        self.assertIn([52, 28, "vos_mem_compare"], record["relocations"])
        self.assertLessEqual(report["absent_candidates"], 109)
        probes = json.loads((folder/"inline.json").read_bytes())["results"]
        for symbol in ("tun_queue_purge", "ion_system_heap_create_pools", "flow_entry_valid"):
            self.assertFalse(probes[symbol]["original_emitted"])
            self.assertTrue(probes[symbol]["inline_sites"])
            self.assertEqual(probes[symbol]["comparison"]["status"], "agree")
        sections = json.loads((folder/"sections.json").read_bytes())
        self.assertIn("get_basic_threshold", sections["ft_spi"]["agreements"])
        registration = sections["hx_pair"]["agreements"]["himax_inspection_init"]
        self.assertEqual(registration["size"], 24)
        callback, = registration["callbacks"]
        self.assertEqual((callback["target"], callback["low"], callback["high"]),
                         ("himax_chip_self_test", 4, 12))
        self.assertEqual((callback["object_size"], callback["stock_size"]), (3520, 4504))
        self.assertNotIn("himax_chip_self_test", sections["hx_pair"]["agreements"])
        self.assertNotIn("himax_inspection_init", sections["hx_spi"]["agreements"])
        self.assertIn("rtl8153b_runtime_enable", sections["r8152"]["agreements"])
        with (folder/"functions.tsv").open() as f:
            rows = list(csv.DictReader(f, delimiter="\t"))
        self.assertEqual(len({(r["image"], r["section"], r["offset"]) for r in rows}), len(rows))
        if run == "exfat-05":
            proven = {}
            by_offset = {int(r["offset"]): r for r in rows if r["scope"] == "builtin"}
            for kind, minimum in (("repeated", 477), ("nested", 60)):
                proofs = json.loads((folder/(kind+".json")).read_bytes())
                self.assertGreaterEqual(len(proofs), minimum)
                self.assertEqual(len({p["stock"]["offset"] for p in proofs}), len(proofs))
                for proof in proofs:
                    row = by_offset[proof["stock"]["offset"]]
                    self.assertEqual((row["status"], row["symbol"], row["source"]),
                                     ("linked-verified", proof["symbol"], proof["source"]))
                    self.assertIn("kbuild-"+kind, row["evidence"].split("|"))
            current = trials["audio_group"]
            self.assertEqual(current["files"], trials["audio"]["files"])
            self.assertEqual(len(current["compiler_units"]), 14)
            for image, control in trials["audio"]["comparisons"].items():
                candidate = current["comparisons"][image]
                if candidate["stem"] != "native_dlkm":
                    self.assertEqual(candidate["trial_sha256"], control["trial_sha256"])
                    continue
                self.assertEqual({r["section_offset"] for r in candidate["functions"]
                                  if r["symbol"] == "audio_open" and r["status"] == "agree"},
                                 {28708, 31920, 33180, 35428, 36964, 47532})
                self.assertEqual(candidate["counts"]["agree"], 103)
            self.assertGreaterEqual(report["overall"]["verified"], 37231)
            if "prima_inputs_all" in trials:
                from krlib import scout_reconcile
                replay = scout_reconcile.run(dev, run, "verified-37231", check=True)
                self.assertEqual(replay["counts"]["builtin"], 144)
                self.assertEqual(replay["counts"]["module"], 344)
                self.assertEqual(replay["counts"].get("held", 0)+replay["counts"].get("independent", 0), 42)
                self.assertGreaterEqual(report["overall"]["verified"], 37231+488)
            self.assertGreaterEqual(report["module"]["verified"], 5709)
            self.assertGreaterEqual(report["builtin"]["status"]["linked-verified"], 29794)
            leads = folder/"scouts/verified-35967/exfat-10/exfat-11+exfat-12.tsv"
            with leads.open() as stream:
                sites = [r for r in csv.DictReader(stream, delimiter="\t") if r["change"] == "new"]
            self.assertEqual(len({int(r["offset"]) for r in sites}), 1212)
            for site in sites:
                row = by_offset[int(site["offset"])]
                self.assertEqual((row["symbol"], str(row["size"]), row["status"]),
                                 (site["symbol"], site["size"], "linked-verified"))
            for name in ("qpnp_typec_probe", "fts_fw_resume", "fts_fwupg_exit",
                         "fts_fwupg_work", "rb_head_page_deactivate"):
                row, = [row for row in by_offset.values() if row["symbol"] == name]
                self.assertIn(row["status"], ("object-verified", "linked-verified"))
            signed = next(c for c in report["linked_controls"] if c["run"] == "exfat-10")
            self.assertEqual(signed["matching_exports"], 9656)
            self.assertEqual(signed["flags"][-2:], ["-mllvm", "-arm-byte-sign-branch"])
            handlers = [row for row in by_offset.values()
                        if row["symbol"].startswith("trace_event_raw_event_")
                        and row.get("linked_gain") == "exfat-10"]
            self.assertGreaterEqual(len(handlers), 450)
            self.assertIn("trace_event_raw_event_ipi_handler", {row["symbol"] for row in handlers})
            self.assertTrue(all(row["status"] == "linked-verified" for row in handlers))
            repeated = json.loads((folder/"repeated.json").read_bytes())
            prior = {p["stock"]["offset"]: p for p in repeated}
            self.assertGreaterEqual(sum(p["round"] > 0 for p in repeated), 12)
            for p in repeated:
                if not p["round"]:
                    continue
                refs = [r["proof"] for r in p["locals"]
                        if (r["proof"] or {}).get("method") == "previous verified callback"]
                self.assertTrue(refs)
                for ref in refs:
                    target = prior[ref["stock"]]
                    self.assertLess(target["round"], p["round"])
                    self.assertEqual(target["source"], p["source"])
                    self.assertEqual(target["linked"]["offset"], ref["linked"])
            mapped = json.loads((folder/"inline-control-exfat-07.json").read_bytes())["inet6_ifa_notify"]
            self.assertEqual(mapped["comparison"]["status"], "agree")
            self.assertEqual(mapped["stock"]["size"], 208)
            self.assertIn("inline-filename/exfat-07", by_offset[mapped["stock"]["offset"]]["evidence"])
            for candidate, parent, count in (("prima_select", "prima_pta", 105),
                                              ("prima_release", "prima_select", 63)):
                from krlib.module_probe import accepted
                before = accepted(trials[parent]["comparisons"][wlan]["functions"])
                after = accepted(trials[candidate]["comparisons"][wlan]["functions"])
                self.assertEqual(trials[candidate]["files"], trials[parent]["files"])
                self.assertTrue(before.keys() <= after.keys())
                self.assertTrue(all(after[k] == v for k, v in before.items()))
                gained = after.keys() - before.keys()
                self.assertGreaterEqual(len(gained), count)
                self.assertEqual({tuple(after[k]) for k in gained},
                                 {("CORE/SYS/legacy/src/utils/src/dot11f.c",)})
            keyboard = probes["atkbd_set_repeat_rate"]
            self.assertEqual(keyboard["size"], 492)
            self.assertEqual(sorted(c["size"] for c in keyboard["constants"]), [8, 64])
            self.assertEqual(keyboard["comparison"]["status"], "agree")
            vbus = probes["dwc3_msm_gadget_vbus_draw"]
            self.assertEqual(vbus["comparison"]["status"], "agree")
            self.assertEqual(vbus["adaptation"]["macro"], "dev_info")
            for trial, count in report["branch_trials"].items():
                branch = json.loads((folder/("branches-"+trial+".json")).read_bytes())
                self.assertEqual(branch["repeated_builds"], 2)
                self.assertEqual(len(branch["agreements"]), count)
                for symbol, proof in branch["agreements"].items():
                    self.assertNotIn(symbol, proven)
                    self.assertEqual(proof["stock"]["size"], proof["linked"]["size"])
                    self.assertTrue(proof["calls"])
                    self.assertTrue(all(c["relocation"] in (28, 29) for c in proof["calls"]))
                    proven[symbol] = proof
            current_branches = set(proven)
            if "exfat-16" in report["branch_trials"]:
                # A direct linked match removes a caller from the split-build queue.
                # Retain and check the actual earlier branch proofs for every upgrade.
                from krlib import corpus_delta, scout_reconcile
                checkpoint = "verified-37879"
                replay = scout_reconcile.run(dev, run, checkpoint, check=True)
                self.assertEqual(replay["counts"]["builtin"], 10900)
                self.assertEqual(replay["counts"]["module"], 1762)
                self.assertGreaterEqual(report["overall"]["verified"], 37879+12662)
                _, old, _ = corpus_delta.read(corpus_delta.basis(dev, run, checkpoint)[0])
                historical = {}
                for trial, count in old["branch_trials"].items():
                    archived = corpus_delta.attachment(dev, run, checkpoint, old, "branches-"+trial+".json", True)
                    prior = json.loads(archived.read_bytes())
                    self.assertEqual(prior["repeated_builds"], 2)
                    self.assertEqual(len(prior["agreements"]), count)
                    for symbol, proof in prior["agreements"].items():
                        self.assertNotIn(symbol, historical)
                        historical[symbol] = proof
                        row = by_offset[proof["stock"]["offset"]]
                        self.assertEqual((row["symbol"], int(row["size"])), (symbol, proof["stock"]["size"]))
                        if symbol in current_branches:
                            self.assertEqual(proven[symbol], proof)
                        else:
                            self.assertEqual(row["status"], "linked-verified")
                self.assertEqual(len(historical), 1327)
                proven.update(historical)
            self.assertEqual(proven["pinctrl_put"]["calls"][0]["target"], "pinctrl_free")
            conditional = {n for n, proof in proven.items()
                           if any(c["condition"] != 14 for c in proof["calls"])}
            self.assertGreaterEqual(len(conditional), 44)
            self.assertIn("l2cap_rx", conditional)
            self.assertEqual([(c["offset"], c["condition"], c["target"]) for c in proven["l2cap_rx"]["calls"]
                              if c["condition"] != 14],
                             [(836, 1, "__set_retrans_timer"), (1060, 1, "__set_retrans_timer")])
            self.assertTrue(all(0 <= c["condition"] <= 14 and isinstance(c["link"], bool)
                                for proof in proven.values() for c in proof["calls"]))
            for filename, names in (
                ("audio_platform.ko", ["msm_pcm_dtmf_probe", "msm_pcm_loopback_probe", "msm_ec_ref_rate_put"]),
                ("audio_wcd9335.ko", ["tasha_micbias_control", "tasha_codec_enable_spline_src"]),
            ):
                audio = trials["audio"]["comparisons"]["vendor/lib/modules/"+filename]
                evidence = {f["symbol"]: f for f in audio["functions"]}
                for n in names:
                    self.assertEqual(evidence[n]["status"], "agree", n)
                    self.assertTrue(evidence[n]["tables"])
                if "msm_pcm_loopback_probe" in names:
                    self.assertEqual(evidence["msm_routing_probe"]["status"], "agree")
                    prefix = ".compoundliteral@.rodata:"
                    zero = audio["tables"][prefix+"channel_mixer_controls+812"]
                    self.assertTrue(zero["identity"]["zero_filled"])
                    child = audio["tables"][prefix+"msm_routing_be_dai_name_table_mixer_controls+44"]
                    self.assertEqual(child["identity"]["nested_slot"], 40)
                    self.assertEqual(child["identity"]["nested_callback"], "msm_routing_be_dai_name_table_tlv_get")
                    for parent in ("msm_loopback_controls", "msm_dtmf_controls"):
                        leaf = audio["tables"][".compoundliteral@.data:"+parent+"+44"]
                        self.assertEqual(leaf["identity"], dict(parent=parent, parent_section=".data", slot=44))
                        self.assertFalse(leaf["pointers"])
                else:
                    self.assertTrue(any(tab.startswith(".Lswitch.table.tasha_micbias_control@")
                                        for tab in evidence["tasha_micbias_control"]["tables"]))
            self.assertIn("pm_runtime_work", proven)
            self.assertIn("__mdss_fb_sync_buf_done_callback", proven)
            self.assertEqual(current_branches, {r["symbol"] for r in rows
                                         if r["status"] == "object-verified" and "branch-sections/" in r["evidence"]})
            self.assertGreaterEqual(report["module_jump_callers"], 154)
            self.assertGreaterEqual(report["module_private_bodies"], 68)
            self.assertGreaterEqual(report["module"]["verified"], 5480)
            self.assertGreaterEqual(report["overall"]["verified"], 32763)
            for name, path, caller, table in [
                ("audio_lines", "audio_q6.ko", "q6lsm_client_free", "session_lock@q6lsm.c"),
                ("prima_pta_lines", "pronto_wlan.ko", "hdd_reconnect_all_adapters",
                 "init_completion.__key@wlan_hdd_main.c"),
            ]:
                unit = trials[name]["comparisons"]["vendor/lib/modules/"+path]
                body, = [r for r in unit["functions"] if r["symbol"] == caller]
                self.assertEqual(body["status"], "agree")
                self.assertIn(table, body["tables"])
                local = unit["private_symbols"][table]
                self.assertGreater(local["siblings"], 1)
                self.assertEqual(local["interval"][0][0], local["before"])
                self.assertEqual(local["interval"][-1][0], local["after"])
            platform = trials["audio"]["comparisons"]["vendor/lib/modules/audio_platform.ko"]
            remove = [r for r in platform["functions"] if r["symbol"] == "msm_pcm_remove"
                      and r["status"] == "agree"]
            self.assertGreaterEqual(len({r["private"] for r in remove}), 2)
            for row in remove:
                record = platform["private_symbols"][row["private"]]
                self.assertEqual(row["section_offset"], record["stock"])
                self.assertEqual(Path(row["sources"][0]).name, record["source"])
            for name, source, shift in [
                ("prima_pta_lines", "CORE/HDD/src/wlan_hdd_main.c", 16),
                ("prima_pta_lines", "CORE/MAC/src/pe/lim/limAssocUtils.c", -2),
                ("prima_pta_lines", "CORE/MAC/src/pe/lim/limUtils.c", 2),
                ("audio_lines", "dsp/q6lsm.c", -1),
            ]:
                trial = trials[name]
                probe = trial["line_probes"][source]
                self.assertEqual(probe["delta"], shift)
                self.assertGreaterEqual(len(probe["witnesses"]), 2)
                original = trials[trial["line_offsets_from"]]
                self.assertEqual(original["files"][source], probe["control_sha256"])
                before = (Path(original["archive"])/source).read_bytes()
                after = (Path(trial["archive"])/source).read_bytes()
                directive = f"#line {probe['line']+shift}\n".encode()
                self.assertEqual(after.replace(directive, b"", 1), before)
                self.assertNotEqual(before, after)
            dispatch, = [r for r in comparison["functions"] if r["symbol"] == "__iw_set_auth"]
            case, = [m for m in dispatch["moved"] if m["offset"] == 176]
            self.assertEqual(case["landing"], dict(offset=428, instruction="movw"))
            self.assertTrue(any(p == 428 and kind == 43 and t.startswith("string:")
                                for p, kind, t in dispatch["relocations"]))
            config = comparison["tables"][".Lnl_srv_init.cfg"]
            self.assertEqual(config["identity"]["trial_label"], ".L__const.nl_srv_init.cfg")
            audio = trials["audio"]["comparisons"]
            cpe = next(r for r in audio.values() if r["stem"] == "cpe_lsm_dlkm")
            registered = {r["symbol"]: r["registration"]["slot"] for r in cpe["functions"]
                          if r["status"] == "agree" and r.get("registration")}
            self.assertEqual(registered, {"init_module": 220, "cleanup_module": 500})
            loader = audio["vendor/lib/modules/audio_adsp_loader.ko"]["tables"]
            alias = loader["__mod_of__adsp_loader_dt_match_device_table"]
            self.assertEqual(alias["identity"]["local"], "adsp_loader_dt_match")
            native = audio["vendor/lib/modules/audio_native.ko"]["tables"]
            self.assertTrue(any(t.get("identity", {}).get("callback") == "aac_in_open"
                                for t in native.values()))
            alt = next(r for r in report["linked_controls"] if r["run"] == "exfat-07")
            self.assertEqual(alt["matching_exports"], 9656)
            self.assertEqual(alt["diagnostic_paths"], 926)
            self.assertGreaterEqual(alt["added"], 1265)
            self.assertGreaterEqual(alt["added_units"], 26)
            self.assertGreaterEqual(report["builtin"]["verified"], 26177)
            self.assertGreaterEqual(report["module"]["verified"], 5335)
            self.assertGreaterEqual(report["overall"]["verified"], 31301)
            self.assertGreaterEqual(report["covered_units"], 272)
            self.assertGreaterEqual(report["terminal_callers"], 402)
            self.assertGreaterEqual(report["repeated_callers"], 157)
            self.assertGreaterEqual(report["local_matches"], 7504)
            self.assertGreaterEqual(report["overall"]["verified"], 32618)
            self.assertGreaterEqual(report["covered_units"], 302)
            self.assertGreaterEqual(report["owner_callers"], 262)
            self.assertGreaterEqual(report["entry_callers"], 136)
            with (folder/"callbacks.tsv").open() as stream:
                callback_rows = list(csv.DictReader(stream, delimiter="\t"))
            self.assertEqual(report["callback_targets"], len({r["target_offset"] for r in callback_rows}))
            self.assertGreaterEqual(report["callback_targets"], 1305)
            stats = [r for r in callback_rows if r["caller"] == "icnss_stats_open" and
                     r["target"] == "icnss_stats_show"]
            self.assertTrue(stats)
            self.assertEqual({r["target_size"] for r in stats}, {"2404"})
            old_runs = {"exfat-"+n for n in ("01", "02", "03", "04", "05", "07", "08", "09",
                                               "10", "11", "12", "14")}
            self.assertEqual({r["proof"] for r in stats if r["run"] in old_runs}, {"callback entry only"})
            if "exfat-16" in report["branch_trials"]:
                exact, = [r for r in stats if r["run"] == "exfat-16"]
                self.assertEqual(exact["proof"], "function entry and size")
                self.assertEqual(exact["target_status"], by_offset[int(exact["target_offset"])]["status"])
                self.assertEqual({r["target_offset"] for r in stats}, {"6469364"})
            with (folder/"locals.tsv").open() as stream:
                locals_table = list(csv.DictReader(stream, delimiter="\t"))
            example = next(r for r in locals_table if r["symbol"] == "enable_read" and r["target"] == "buf")
            ownership = json.loads(example["owner_interval"])
            self.assertEqual(ownership["owner"], "devfreq_spdm_debugfs.c")
            self.assertEqual(ownership["sequence"], ["spdm_ipc_log_ctxt", "buf", "extcon_class"])
            for field, count in (("next_distance", "terminal_callers"), ("neighbor_pair", "repeated_callers")):
                self.assertEqual(len({r["symbol"] for r in locals_table if r[field]}), report[count])
            pairs = {}
            for row in locals_table:
                if row["target"] == "penv" and row["neighbor_pair"]:
                    pair = json.loads(row["neighbor_pair"])
                    self.assertTrue(pair["anchors"])
                    pairs.setdefault(row["source"], set()).add((pair["stock"], pair["linked"]))
            wireless = ["drivers/soc/qcom/wcnss/wcnss_wlan.c", "drivers/soc/qcom/icnss.c"]
            for source in wireless:
                self.assertEqual(len(pairs[source]), 1)
            for i in (0, 1):
                self.assertEqual(len({next(iter(pairs[s]))[i] for s in wireless}), 2)
            limit, = [r for r in locals_table if r["symbol"] == "rx_packets_show" and r["target"] == "fmt_u64"]
            self.assertEqual((limit["size"], limit["next_distance"], limit["next_object"]),
                             ("6", "8", "dev_seq_fops"))
            gains = [r for r in rows if r["linked_gain"] == alt["run"]]
            self.assertEqual(len(gains), alt["added"])
            self.assertGreaterEqual(sum(r["source"] == "drivers/platform/msm/ipa/ipa_api.c" for r in gains), 169)
            with (folder/"functions-exfat-07.tsv").open() as f:
                control = {r["offset"]: r for r in csv.DictReader(f, delimiter="\t")}
            for gain in gains:
                self.assertEqual(gain["scope"], "builtin")
                self.assertEqual(gain["status"], "linked-verified")
                self.assertNotEqual(gain["object_status"], "agree/agree")
                self.assertIn("exfat-07/kbuild", gain["evidence"])
                other = control[gain["offset"]]
                self.assertEqual(other["object_status"], "agree/agree")
                for key in ("symbol", "size", "source"):
                    self.assertEqual(gain[key], other[key])
        for name in ("rtl8152_driver_init", "intr_callback"):
            self.assertEqual([r["status"] for r in rows if r["symbol"] == name], ["linked-verified"])

    @unittest.skipUnless(os.getenv("KR_RM330_TOUCH"), "set KR_RM330_TOUCH to replay the SPI source trials")
    def test_touchscreen_sources(self):
        from krlib import source_trial
        dev = Device(os.environ["KR_RM330"])
        for name, total, minimum, src, record in (
                ("ft_spi", 158, 123, "focaltech_core.c", "fts_ts_driver"),
                ("hx_spi", 148, 29, "himax_platform_QCT_SPI.c", "himax_common_driver"),
                ("hx_pair", 148, 112, "himax_platform.c", "himax_common_driver")):
            report = source_trial.run(dev, name, check=True)
            self.assertEqual(len(report["functions"]), total)
            loops = report["loop_control"]
            expected = {"hx_spi": set(), "ft_spi": {"fts_release_all_finger", "fts_test_read", "fts_tpbuf_show"},
                        "hx_pair": {"himax_mcu_idle_mode", "himax_mcu_return_event_stack", "hx_turn_on_mp_func"}}
            self.assertEqual(loops["compared"], total)
            self.assertEqual(set(report["iv_control"]["gained"]), expected[name])
            self.assertFalse(loops["additional"])
            self.assertFalse(loops["gained"])
            self.assertIn("-lsr-keep-simple-iv", report["toolchain"]["flags"])
            self.assertNotIn("-lsr-keep-simple-iv", report["iv_control"]["toolchain"]["flags"])
            self.assertIn("-sched-asm-inputs", report["toolchain"]["flags"])
            self.assertNotIn("-sched-asm-inputs", report["asm_control"]["toolchain"]["flags"])
            self.assertIn("-cse-live-phi", report["toolchain"]["flags"])
            self.assertIn("-arm-order-store-runs", report["toolchain"]["flags"])
            self.assertNotIn("-arm-order-store-runs", report["store_control"]["toolchain"]["flags"])
            self.assertFalse(report["store_control"]["gained"])
            self.assertIn("-arm-order-frame-stores", report["toolchain"]["flags"])
            self.assertNotIn("-arm-order-frame-stores", report["frame_control"]["toolchain"]["flags"])
            self.assertEqual(report["frame_control"]["gained"], ["fts_spi_transfer_direct"] if name == "ft_spi" else [])
            self.assertIn("-keep-shared-icmp-adds", report["toolchain"]["flags"])
            self.assertNotIn("-keep-shared-icmp-adds", report["shared_control"]["toolchain"]["flags"])
            self.assertEqual(report["shared_control"]["gained"], ["himax_mcu_flash_programming"]
                             if name == "hx_pair" else [])
            self.assertNotIn("-cse-live-phi", report["live_control"]["toolchain"]["flags"])
            self.assertEqual(report["live_control"]["gained"], ["himax_vendor_read"] if name == "hx_pair" else [])
            scheduling = {"ft_spi": {"fts_ta_read", "fts_debug_read"},
                          "hx_pair": {"himax_self_test_write"}, "hx_spi": set()}
            self.assertEqual(set(report["asm_control"]["gained"]), scheduling[name])
            self.assertTrue(loops["lost"])
            self.assertIn("-disable-lsr", loops["toolchain"]["flags"])
            self.assertNotIn("-disable-lsr", report["toolchain"]["flags"])
            self.assertNotEqual(report["archive"], loops["archive"])
            for fn in expected[name]:
                row = report["functions"][fn]
                evidence = report["units"][row["sources"][0]]["functions"][fn]
                self.assertEqual(evidence["status"], "agree")
                self.assertEqual(evidence["size"], row["stock"]["size"])
                self.assertEqual(row["status"], "agree")
                self.assertEqual(loops["before"][fn]["status"], "agree")
                self.assertEqual(loops["before"][fn]["stock"], loops["after"][fn]["stock"])
                self.assertEqual(loops["after"][fn]["status"], "agree")
            self.assertGreaterEqual(report["counts"]["agree"], minimum)
            self.assertGreater(report["open"], 0)
            callback = report["functions"]["fb_notifier_callback"]
            self.assertEqual(callback["stock"]["size"], 508 if name == "ft_spi" else 140)
            binding = report["notifier"]
            self.assertEqual(len(binding["original_addresses"]), 2)
            self.assertEqual(binding["stock"]["displacement"], 680 if name == "ft_spi" else -16)
            self.assertEqual(binding["binding"], "t" if name == "ft_spi" else "T")
            self.assertEqual(callback["status"], "agree" if name == "hx_pair" else "size-diff")
            if name != "ft_spi":
                self.assertEqual(report["functions"]["himax_fb_register"]["status"], "agree")
            self.assertIn("-cse-phi-pressure", report["toolchain"]["flags"])
            self.assertNotIn("-cse-phi-pressure", report["phi_control"]["toolchain"]["flags"])
            table = report["units"][src]["tables"][record]
            self.assertEqual((table["status"], table["size"]), ("agree", 80))
            if name == "ft_spi":
                self.assertEqual(report["phi_control"]["counts"]["agree"], 111)
                cross = report["rodata_link"]
                self.assertEqual(cross["tail"]["size"], 1044)
                self.assertEqual(cross["prior_counts"]["agree"]+1, report["counts"]["agree"])
                owner = report["units"][cross["owner"]]
                self.assertEqual(owner["tables"]["fts_procta_fops"]["original"]["status"], "extent-diff")
                consumer = owner["functions"]["fts_create_apk_debug_channel"]
                self.assertEqual((consumer["status"], consumer["size"]), ("agree", 176))
                self.assertIn("fts_procta_fops", consumer["checked_targets"])
                self.assertIn("fts_point_report_check_init", report["phi_control"]["gained"])
                self.assertEqual(report["inferred"]["factory"]["hooks"]["fts_test_exit"]["offset"], 92)
                logs = report["log_control"]
                self.assertEqual(logs["counts"]["agree"], 117)
                name_save = "fts_test_save_test_data"
                mode = report["mode_control"]["edits"][name_save]
                self.assertEqual(mode["control"]["word_offsets"], [156, 284])
                self.assertEqual((mode["flags"], mode["donor"], mode["stock"]), (0x242, 0o666, 0))
                self.assertEqual(logs["edits"][name_save]["control"]["word_offsets"], [284])
                self.assertEqual(report["functions"][name_save]["stock"]["size"], 336)
                self.assertEqual({n: edit["control"]["source_line_lead"]["stock"]
                                  for n, edit in logs["edits"].items()},
                                 dict(fts_ts_init=2190, fts_ts_remove=1997, fts_test_init=2291,
                                      fts_test_exit=2302, fts_test_save_test_data=1235))
                self.assertEqual(logs["edits"]["fts_ts_remove"]["control"]["word_offsets"], [316])
                for fn in logs["edits"]:
                    self.assertEqual(report["functions"][fn]["status"], "agree")
                self.check_inferred_touch(dev, report)
                self.assertIn("wait_state_update", report["semantics_control"]["gained"])
                self.assertIn("fts_esdcheck_data", report["units"]["focaltech_esdcheck.c"]["bss_bases"])
                self.assertFalse(report["missing_imports"])
                self.assertEqual(report["functions"]["fts_fwupg_init"]["sources"], ["focaltech_flash.c"])
                self.assertEqual(report["functions"]["fts_fwupg_init"]["status"], "size-diff")
                control = report["control"]
                self.assertEqual([len(c["functions"]) for c in control["line_clusters"] if c["delta"] == 52], [6])
                self.assertFalse(report["line_clusters"])
                self.assertTrue(set(control["line_clusters"][0]["functions"]) <= set(control["gained"]))
                self.assertEqual({item["delta"] for item in control["offset_clusters"]}, {-4, -16})
                self.assertEqual([s["count"] for s in report["layout"]["count_stores"]], [29, 22, 55])
                self.assertIn("fts_test_malloc_free_thr", control["gained"])
                link = report["state_link"]
                self.assertEqual(link["records"]["fts_gesture_data"]["size"], 26)
                self.assertEqual(link["accesses"]["fts_gesture_data"][0]["size"], 26)
                for n in ("fts_tprwreg_show", "fts_tprwreg_store", "fts_gesture_init", "fts_gesture_readdata"):
                    self.assertEqual(link["functions"][n], link["separate"][n])
                    self.assertEqual(report["functions"][n]["status"], "agree")
                self.assertEqual(report["units"]["focaltech_gesture.c"]["tables"]["fts_gesture_data"]["status"],
                                 "extent-diff")
                self.assertEqual(sum(site["callee"] == "fts_ex_mode_switch" and site["enclosing_status"] == "agree"
                                     for site in report["inline_sites"]), 9)
            elif name == "hx_pair":
                self.assertEqual(report["control"]["counts"]["agree"], 29)
                self.assertGreaterEqual(len(report["control"]["gained"]), 62)
                self.assertEqual(report["phi_control"]["counts"]["agree"], 100)
                self.check_donor_functions(dev, report)
                self.assertIn("fb_notifier_callback", report["phi_control"]["gained"])
                for func in ("himax_mcu_diag_parse_raw_data", "hx_find_crtra_id"):
                    self.assertIn(func, report["semantics_control"]["gained"])
                for func in ("himax_chip_common_probe", "hx_0f_op_file_dirly",
                             "himax_mcu_firmware_update_0f", "himax_sram_write_crc_check"):
                    self.assertEqual(report["functions"][func]["status"], "agree")
                link = report["state_link"]
                self.assertEqual(len(link["records"]), 45)
                self.assertEqual(link["open_gaps"], [])
                self.assertEqual(len(link["byte_flags"]), 5)
                self.assertEqual(report["inferred"]["version"]["value"], "2.0.0.81_RM330_01")
                self.assertEqual(report["inferred"]["version"]["call"], 516)
                self.assertIn("himax_vendor_read", report["inference_control"]["gained"])
                init = "himax_mcu_touch_information"
                self.assertIn(init, report["inference_control"]["gained"])
                self.assertEqual(report["inferred"]["defaults"]["caller"], init)
                defaults = report["inferred"]["defaults"]["stores"]
                self.assertEqual([(s["field"], s["width"], s["offset"], s["value"]) for s in defaults],
                                 [("HX_RX_NUM", 4, 64, 30), ("HX_TX_NUM", 4, 68, 18),
                                  ("HX_BT_NUM", 4, 72, 0), ("HX_MAX_PT", 4, 84, 10),
                                  ("HX_INT_IS_EDGE", 1, 88, 1), ("HX_STYLUS_FUNC", 1, 89, 0)])
                initializer = report["units"]["himax_ic_incell_core.c"]["functions"][init]
                self.assertEqual((initializer["status"], initializer["size"]), ("agree", 148))
                self.assertEqual(initializer["checked_targets"], ["ic_data", "private_ts"])
                self.assertEqual(report["functions"]["himax_vendor_read"]["status"], "agree")
                for flag, actions in link["byte_flags"].items():
                    self.assertEqual(set(actions), {"read", "write"})
                    for action, item in actions.items():
                        if flag == "HX_PROC_SEND_FLAG" and action == "write":
                            self.assertEqual(item["stock"]["branch"], 32)
                            self.assertEqual(item["stock"]["access"], 636)
                            self.assertEqual(item["compiled"], item["stock"])
                        else:
                            self.assertEqual(item["stock"], item["compiled"], flag)
                        self.assertEqual(item["stock"]["width"], 1)
                for func in ("himax_boot_upgrade", "himax_self_test_seq_read", "fb_notifier_callback",
                             "himax_self_test_write", "himax_vendor_read"):
                    row = link["byte_functions"][func]
                    self.assertEqual(row["linked"], row["separate"])
                    self.assertEqual(report["functions"][func]["status"], "agree")
                self.assertNotIn("himax_self_test_write", link["pending"])
                self.assertEqual(link["byte_functions"]["himax_self_test_write"]["linked"]["comparison"]["size"], 240)
                self.assertEqual(link["byte_functions"]["himax_vendor_read"]["linked"]["comparison"]["size"], 652)
                self.assertEqual(link["neighbor"], "sensor_kobject")
                key = "himax_chip_common_probe.__key"
                self.assertEqual(link["records"][key]["alignment_gap"], 3)
                self.assertEqual(link["opaque"][key]["overwritten_at"], 4)
                self.assertEqual(link["opaque"][key]["callee_span"]["size"], 40)
                table = report["units"][src]["tables"]["himax_match_table"]
                self.assertEqual((table["status"], table["size"]), ("agree", 392))
                self.assertEqual(tuple(table["original"]["image"]), ("r", 400))
                self.assertEqual(link["rodata"]["size"], 1168)
                self.assertEqual(len(link["rodata"]["tables"]), 7)
                self.check_adjacent_readonly(dev, report)
                for func in link["pending"]:
                    self.assertNotEqual(report["functions"][func]["status"], "agree")
                self.assertFalse(report["missing_imports"])
                self.assertEqual(sum(sum(c.values()) for c in report["converted_calls"].values()), 206)
                self.assertEqual(sum(len(r["witnesses"]) for r in report["records"].values()), 22)
                slots = report["bindings"]["himax_core_fp"]["slots"]
                self.assertEqual(len(slots), 80)
                self.assertGreaterEqual(sum(s["body_status"] == "agree" for s in slots.values()), 68)
                self.assertEqual(slots["fp_ic_reset"]["offset"], 340)
                self.assertEqual(slots["fp_ic_reset"]["target"], "himax_mcu_ic_reset")
                self.assertEqual(slots["fp_tp_info_check"]["target"], "himax_mcu_tp_info_check")
                self.assertEqual(report["functions"]["himax_ts_work"]["status"], "agree")
                self.assertEqual(report["partial_link"]["tables"], {"g_core_fp": 400})
                self.assertEqual(report["partial_link"]["strong_imports"], report["imports"])
                self.assertGreaterEqual(report["partial_link"]["functions"], 148)
            else:
                self.assertEqual(report["functions"]["himax_hx83112f_sense_on"]["status"], "size-diff")

    def check_donor_functions(self, dev, report):
        import tempfile
        from krlib import link_audit, source_trial
        control = report["function_control"]
        self.assertEqual(control["counts"]["agree"], 100)
        self.assertEqual(control["attempted"], 20)
        expected = {"himax_dev_set": 120, "himax_mcu_calculateChecksum": 132,
                    "himax_mcu_check_sorting_mode": 100, "himax_mcu_power_on_init": 292,
                    "hx_ap_notify_fw_sus": 336, "himax_parse_assign_cmd": 80}
        readbacks = {"himax_mcu_set_HSEN_enable": 332, "himax_mcu_set_SMWP_enable": 332,
                     "himax_mcu_usb_detect_set": 328}
        expected.update(readbacks)
        retry = "himax_hx83112f_reload_to_active"
        callbacks = {"himax_hx83112f_resume_ic_action": 196, "himax_hx83112f_sense_on": 604}
        self.assertEqual(set(control["gained"]), set(expected) | {retry} | set(callbacks))
        chip = "himax_ic_HX83112.c"
        sample = control["trials"][chip][retry]["variants"]["read_first"]
        self.assertEqual(sample["object_sha256"], report["artifacts"]["himax_ic_HX83112.o"])
        self.assertEqual(sample["comparison"]["size"], 196)
        self.assertEqual(set(sample["inline_callers"]), set(callbacks))
        for name, size in callbacks.items():
            self.assertEqual(sample["inline_callers"][name], report["units"][chip]["functions"][name])
            self.assertEqual(sample["inline_callers"][name]["size"], size)
            self.assertTrue(any(s["callee"] == retry and s["caller"] == name and s["enclosing_status"] == "agree"
                                for s in report["inline_sites"]))
        self.assertEqual(report["functions"]["_hx83112_init"]["status"], "unresolved")
        for name, size in expected.items():
            src, = report["functions"][name]["sources"]
            variants = control["trials"][src][name]["variants"]
            variant = "direct"
            if name == "himax_parse_assign_cmd":
                variant = "ordered_bytes"
            if name in readbacks:
                variant = "retry_readback"
                self.assertEqual(len(variants[variant]["comparison"]["checked_targets"]), 7)
            if name == "himax_mcu_power_on_init":
                variant = "after_break"
                self.assertEqual(variants["direct"]["comparison"]["different_words"], 17)
            body = variants[variant]["comparison"]
            self.assertEqual((body["status"], body["size"]), ("agree", size))
            self.assertEqual(body, report["units"][src]["functions"][name])
        platform = report["units"]["himax_platform.c"]["functions"]["himax_dev_set"]
        self.assertEqual(platform["checked_targets"].count("input_allocate_device"), 2)
        self.assertIn("input_free_device", platform["checked_targets"])
        self.assertIn("b'himax-stylus'", platform["checked_targets"])
        for layout, field, offset in (("himax_ts_data", "hx_pen_dev", 292),
                                      ("himax_ic_data", "HX_STYLUS_FUNC", 89),
                                      ("himax_core_fp", "fp_register_read", 4)):
            self.assertEqual(report["records"][layout]["witnesses"][field]["displacement"], offset)
        core = report["units"]["himax_ic_incell_core.c"]["functions"]
        for name, size in (("himax_mcu_diag_check_sum", 88), ("himax_mcu_ic_excp_recovery", 84),
                           ("himax_mcu_register_read", 244)):
            self.assertEqual((core[name]["status"], core[name]["size"]), ("agree", size))
        program = core["himax_mcu_flash_programming"]
        self.assertEqual((program["status"], program["size"]), ("agree", 1044))
        self.assertEqual(program["checked_targets"].count("himax_bus_write"), 6)
        data = stock.kernel_bytes(dev.stock_kernel)
        origin, table = builtins.symbol_table(data)
        addresses = {}
        for pos, _, symbol in table:
            addresses.setdefault(symbol, set()).add(pos+origin)
        src = "himax_ic_incell_core.c"
        old = report["shared_control"]
        archive = Path(report["archive"])
        subset = {s: (archive/s).read_bytes() for s in report["artifacts"] if s.endswith(".h") or s == src}
        with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as temp:
            objs, _, _ = source_trial.compile_sources(Path(temp), subset, old["toolchain"])
            self.assertEqual(digest(objs[src]), old["artifacts"]["himax_ic_incell_core.o"])
            previous = link_audit.imported_functions(data, origin, addresses, table, objs, check_bss=True)
            diff = previous[src]["functions"]["himax_mcu_flash_programming"]
            self.assertEqual(diff["word_offsets"], [740, 768])
            self.assertEqual(diff["checked_targets"], program["checked_targets"])

    def check_inferred_touch(self, dev, report):
        from copy import deepcopy
        from krlib import arm_differences, focaltech, source_infer
        from krlib.config import ConfigError
        from krlib.elfmod import Module
        self.assertEqual(report["inference_control"]["counts"]["agree"], 107)
        gate = report["inferred"]["short_read"]
        self.assertEqual((gate["minimum"], gate["capacity"]), (64, 256))
        self.assertEqual(gate["control"]["word_offsets"], [448])
        self.assertEqual((gate["branch"], gate["cleanup"], gate["stock_target"]), (448, 656, 680))
        self.assertIn(gate["caller"], report["inference_control"]["gained"])
        self.assertEqual(report["functions"][gate["caller"]]["status"], "agree")
        self.assertEqual(report["inferred"]["test"]["ids"], [21, 24, 35])
        self.assertEqual(report["inferred"]["selector"]["results"], [1, 0])
        self.assertEqual(report["inferred"]["flash"]["external_arrays"], {"fw_file": 180224, "fw_file2": 180224})
        self.assertEqual(report["functions"]["start_test_ft7131"]["status"], "size-diff")
        self.assertNotIn("missing-source", report["counts"])
        selection = report["inferred"]["tests"]
        self.assertEqual(selection["selected"], "ft8756")
        self.assertEqual(selection["candidates"]["ft8756"]["shared"], 90)
        self.assertEqual(selection["stock_literals"], 94)
        self.assertEqual(len(selection["diagnostic_changes"]), 2)
        self.assertEqual(report["functions"]["fts_ts_probe"]["status"], "size-diff")
        for name in ("get_panel_type", "param_init_ft7131", "fts_test_show", "fts_fw_recovery",
                     "fts_enter_test_environment", "fts_upgrade_bin", "fts_check_bootid", "fts_fw_download"):
            self.assertIn(name, report["inference_control"]["gained"])
        chip = report["state_link"]["chip"]
        self.assertEqual(chip["size"], 408)
        self.assertEqual(chip["alignments"], [8, 4])
        self.assertEqual(len(chip["compiled_copies"]), 2)
        match = report["units"]["focaltech_core.c"]["tables"]["fts_dt_match"]
        self.assertEqual((match["size"], match["original"]["image"][1]), (392, 408))
        link = report["state_link"]["firmware"]
        self.assertEqual(link["linked"], link["separate"])
        self.assertEqual(link["linked"]["functions"]["fts_fw_download"]["local_calls"], ["fts_fw_write_start"])
        self.assertEqual(link["unresolved_alias"], "ic_types")
        self.assertEqual(report["units"][focaltech.FLASH]["tables"]["fwupgrade"]["status"], "missing")
        root = Path(report["archive"])
        data = bytearray(stock.kernel_bytes(dev.stock_kernel))
        origin, table = builtins.symbol_table(bytes(data))
        addresses = {}
        for pos, _, symbol in table:
            addresses.setdefault(symbol, set()).add(pos+origin)
        args = report["recipe"]
        spec = args["infer"]["focaltech"]
        objects = {s: (root/s).with_suffix(".o") for s in report["units"]}
        units = deepcopy(report["units"])
        spans = builtins.text_spans(data, None, table)
        ini = "focaltech_test/focaltech_test_ini.c"
        direct = "focaltech_spi.c"
        branch = arm_differences.analyze(objects[ini], units[ini], data, spans)["get_basic_threshold"]
        self.assertEqual((branch["target"], branch["delta"]), ("ini_get_string_value", -76))
        self.assertEqual([c["contribution"] for c in branch["changes"]], [-204, 128])
        self.assertEqual(report["functions"]["get_basic_threshold"]["status"], "code-diff")
        import tempfile
        from krlib import driver, source_trial
        key = "fts_spi_transfer_direct"
        self.assertEqual(report["functions"][key]["status"], "agree")
        self.assertEqual(units[direct]["functions"][key]["size"], 676)
        self.assertEqual(len(units[direct]["functions"][key]["checked_targets"]), 37)
        self.assertIn("fts_spi_transfer", [site["callee"] for site in report["inline_sites"]
                                           if site["caller"] == key and site["enclosing_status"] == "agree"])
        with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as temp:
            files = {s: (root/s).read_bytes() for s in report["artifacts"] if s.endswith(".h") or s == direct}
            control = report["frame_control"]
            previous, _, _ = source_trial.compile_sources(Path(temp), files, control["toolchain"])
            self.assertEqual(digest(previous[direct]), control["artifacts"]["focaltech_spi.o"])
            body = Module(previous[direct], named_arm_calls=True).bodies()[".text", key]
            row = driver.compare_body(data, origin, spans[key], body, addresses)
            self.assertEqual(row["status"], "code-diff")
            writes = arm_differences.analyze(previous[direct], {"functions": {key: row}}, data, spans)[key]
            self.assertEqual([group["instructions"] for group in writes["groups"]], [[296, 308], [340, 348]])
        units["focaltech_core.c"]["tables"]["fts_dt_match"] = match["original"]
        for offset in (0, 392, 396, 406, 408):
            pos = chip["start"] + offset
            data[pos] ^= 1
            with self.assertRaises(ConfigError):
                source_infer.verify_chip(args["state_link"], spec, objects, units, data, origin, table, addresses)
            data[pos] ^= 1
        bodies = Module(objects[focaltech.FLASH], named_arm_calls=True).bodies()
        for name, offset in (("fts_fwupg_init", 116), ("fts_fwupg_exit", 88), ("fts_fwupg_exit", 96)):
            pos = report["functions"][name]["stock"]["offset"] + offset
            data[pos] ^= 1
            with self.assertRaises(ConfigError):
                focaltech.lifecycle(data, origin, table, link["address"], bodies, (".bss", 0, 0), "get_panel_type")
            data[pos] ^= 1

    def check_adjacent_readonly(self, dev, report):
        from collections import defaultdict
        import subprocess
        import tempfile
        from krlib import state_anchor
        from krlib.config import ConfigError
        cfg = report["recipe"]["state_link"]
        inputs = {s: (Path(report["archive"])/s).with_suffix(".o") for s in cfg["units"]}
        neighbor = cfg["neighbor"]["object"]
        inputs[neighbor] = dev.out/neighbor
        data = stock.kernel_bytes(dev.stock_kernel)
        origin, table = builtins.symbol_table(data)
        addresses = defaultdict(set)
        for offset, _, name in table:
            addresses[name].add(origin+offset)
        with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as folder:
            linked = Path(folder)/"adjacent.o"
            subprocess.run([cfg["linker"], "-r", "-o", linked, *inputs.values()], check=True)
            def verify(blob, symbols):
                return state_anchor.rodata_proof(inputs, linked, blob, origin, symbols, addresses)
            self.assertEqual(verify(data, table), report["state_link"]["rodata"])
            pos = next(iter(addresses["himax_match_table"]))-origin
            # Last table byte, adjacent string pointer, then its terminating null entry.
            for delta in (391, 392, 396):
                changed = bytearray(data)
                changed[pos+delta] ^= 1
                with self.assertRaises(ConfigError):
                    verify(changed, table)
            with self.assertRaises(ConfigError):
                verify(data, sorted(table+[(pos+392, "r", "unexpected")]))

    def test_automatic_recovery(self):
        import tempfile
        from krlib import recover
        dev = Device(os.environ["KR_RM330"])
        with tempfile.TemporaryDirectory(dir=dev.work) as folder:
            dev.work = Path(folder)
            dev.reports = dev.work/"reports"
            group = recover.recover(dev, "battery")
            self.assertEqual(group["functions"]["dji_bat_charge_type_show"]["format"], "status %d\n")
            self.assertEqual(group["functions"]["dji_bat_capacity_show"]["field_offset"], 0x88)
            self.assertEqual(group["functions"]["dji_bat_capacity_show"]["status"], "agree")
            writes = {n: r for n, r in group["functions"].items() if n.endswith("_store")}
            self.assertEqual(len(writes), 6)
            for name, row in writes.items():
                self.assertEqual(row["field_offset"], group["functions"][name[:-5]+"show"]["field_offset"])
                self.assertEqual(row["flag_offset"], 0xa8)
                if dev.raw["recovery"].get("replay_stores"):
                    self.assertEqual(row["replay"]["status"], "sampled-equal")
                    self.assertEqual(row["replay"]["passed"], 29)
            self.assertEqual(writes["dji_bat_voltage_store"]["multiplier"], 1000)
            self.assertEqual(writes["dji_bat_status_store"]["update"], "map-0-1")
            self.assertEqual(writes["dji_bat_charge_type_store"]["update"], "map-1-2-3")
            self.assertGreater(group["open"], 0)
            if dev.raw["drivers"]["battery"].get("kernel_trial"):
                kt = group["kernel_trial"]
                tuned = "-arm-csr-order=7,8,10" in kt["flags"]
                self.assertEqual(len(kt["functions"]), 21)
                self.assertEqual(sum(r["status"] == "agree" for r in kt["functions"].values()), 19 if tuned else 6)
                self.assertEqual(sum(r["status"] == "agree" for r in kt["tables"].values()), 15)
                self.assertEqual(kt["bindings"]["parameter"]["module"], "dji_primary_battery")
                self.assertEqual(kt["bindings"]["parameter"]["mode"], 0o644)
                self.assertEqual(kt["tables"]["__param_dbg_level"]["checked_targets"],
                                 ["__param_str_dbg_level", "param_ops_int", "dbg_enable"])
                self.assertEqual(kt["tables"]["dji_dt_ids"], dict(status="size-diff", stock=196, trial=392))
                ac = kt["functions"]["dji_ac_get_property"]
                if tuned:
                    self.assertEqual(ac["status"], "agree")
                    self.assertEqual(kt["open"], 3)
                    for field, size in (("status", 172), ("charge_type", 200)):
                        writer = f"dji_bat_{field}_store"
                        self.assertEqual(writes[writer]["status"], "agree")
                        self.assertEqual(kt["functions"][writer]["status"], "agree")
                        self.assertEqual(kt["functions"][writer]["size"], size)
                        self.assertIn("g_dji_bat", kt["functions"][writer]["checked_targets"])
                    self.assertEqual(kt["functions"]["dji_battery_get_property"]["status"], "agree")
                    self.assertEqual(len(kt["functions"]["dji_battery_get_property"]["checked_targets"]), 70)
                    getter = group["functions"]["dji_battery_get_property"]
                    self.assertEqual({c["output_store"] for c in getter["cases"]}, {364, 424})
                else:
                    self.assertEqual(ac["saved_register_difference"], dict(stock="r7", trial="r11", save=0, restores=[116]))
                self.assertEqual(len(ac["checked_targets"]), 10)
                for field in ("capacity", "voltage", "current", "temperature"):
                    verdict = kt["functions"][f"dji_bat_{field}_store"]
                    self.assertEqual(verdict["status"], "agree" if tuned else "code-diff")
                    if not tuned:
                        self.assertEqual(verdict["saved_register_difference"]["stock"], "r7")
                    self.assertIn("g_dji_bat", verdict["checked_targets"])
                source = (dev.reports/"recovery/battery.kernel.c").read_text().splitlines()
                for name, row in kt["functions"].items():
                    self.assertIn(" "+name+"(", source[row["source_line"]-1])
                for name, owner, count in (("dji_battery_get_property", "dji_bat_desc", 10),
                                           ("dji_ac_get_property", "dji_ac_desc", 5)):
                    desc = group["functions"][name]["descriptor"]
                    self.assertEqual(desc["owner"], owner)
                    self.assertEqual(len(desc["properties"]), count)
                if dev.raw["recovery"].get("replay_stores"):
                    results = kt["replay"]["functions"]
                    self.assertEqual(results.keys(), kt["functions"].keys())
                    self.assertEqual(group["replay_open"], 0)
                    self.assertEqual(sum(r["passed"] for r in results.values()), 448)
                    for name in ("dji_bat_probe", "dji_battery_init"):
                        self.assertEqual(results[name]["passed"], 9)
            replay = recover.recover(dev, "battery", check=True)
            self.assertEqual(group, replay)
            s1 = recover.recover(dev, "s1")
            self.assertEqual(s1["functions"]["dji_s1_driver_init"]["status"], "agree")
            for name in ("s1_power_show", "s1_power_store", "dji_s1_shutdown"):
                self.assertEqual(s1["functions"][name]["status"], "agree")
            probe = s1["functions"]["dji_s1_probe"]
            self.assertEqual(probe["helper"], "dji_s1_init")
            self.assertEqual([f["offset"] for f in probe["fields"]], list(range(0, 40, 4)))
            self.assertEqual(probe["fields"][1]["name"], "s1pwr_en")
            self.assertEqual(probe["checked_regulator"], "vdd11")
            up = s1["functions"]["dji_s1_power_up"]
            down = s1["functions"]["dji_s1_power_down"]
            self.assertEqual(up["status"], "agree")
            self.assertEqual([op["delay_ms"] for op in up["operations"] if "delay_ms" in op],
                             [50, 2, 2, 2, 70, 20, 50, 2, 6, 16])
            self.assertEqual([op["field"] for op in down["operations"] if op.get("call") == "regulator_disable"],
                             ["vdd11"])
            if len(dev.raw["recovery"].get("alternates", [])) >= 2:
                self.assertEqual(probe["status"], "agree")
                self.assertIn("dji_s1_power_up", probe["alternate_comparisons"][1]["checked_targets"])
            self.assertIn("dji_s1_power_down", s1["functions"]["s1_power_store"]["comparison"]["checked_targets"])
            if dev.raw["drivers"]["s1"].get("kernel_trial"):
                kt = s1["kernel_trial"]
                if "-arm-csr-order=7,8,10" in kt["flags"]:
                    self.assertEqual(s1["open"], 0)
                    self.assertEqual(kt["open"], 0)
                    self.assertEqual(len(kt["functions"]), 10)
                    self.assertEqual(len(kt["functions"]["dji_s1_probe"]["checked_targets"]), 36)
                    self.assertEqual(down["alternate_comparisons"][1]["saved_register_difference"]["stock"], "r8")
                    self.assertEqual(down["matched_alternate"], 2)
                self.assertEqual(kt["bindings"]["compatible"], "dji,s1")
                self.assertEqual(kt["bindings"]["mode"], 0o644)
                self.assertEqual(kt["functions"]["dji_s1_power_up"]["status"], "agree")
                self.assertEqual(kt["functions"]["dji_s1_driver_init"]["source_line"],
                                 kt["functions"]["dji_s1_driver_exit"]["source_line"])
                self.assertEqual(kt["tables"]["dji_s1_driver"]["checked_targets"][:4],
                                 ["dji_s1_probe", "dji_s1_shutdown", "dji_s1_suspend", "dji_s1_resume"])
                self.assertEqual([t["status"] for t in kt["tables"].values()], ["agree"]*3)
                self.assertEqual(recover.recover(dev, "s1", check=True), s1)
                trial = dev.reports/"recovery/s1.kernel.c"
                trial.write_text(trial.read_text().replace("dji,s1", "dji,s2"))
                with self.assertRaisesRegex(recover.ConfigError, "replay source differs"):
                    recover.recover(dev, "s1", check=True)
            for name, off in (("dji_s1_suspend", 12), ("dji_s1_resume", 16)):
                row = s1["functions"][name]
                self.assertEqual(row["owner"], dict(symbol="dji_s1_driver", offset=off))
                if dev.raw["recovery"].get("alternates"):
                    self.assertEqual(row["status"], "agree")
                    self.assertIn("__stack_chk_fail", row["alternate_comparisons"][0]["checked_targets"])

    def test_i2c_drivers(self):
        import capstone
        import tempfile
        from krlib import arm_i2c, arm_supply, recover
        dev = Device(os.environ["KR_RM330"])
        data = stock.kernel_bytes(dev.stock_kernel)
        origin, table = builtins.symbol_table(data)
        image = arm_supply.Image(bytearray(data), origin, table)
        cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        cs.detail = True
        with tempfile.TemporaryDirectory(dir=dev.work) as folder:
            dev.work = Path(folder)
            dev.reports = dev.work/"reports"
            for name, cases, writes, count in (("sgm3804", 32, [(0, 18), (1, 18), (3, 7)], 57),
                                               ("sgm37604", 36, [(1, 0), (16, 15), (17, 37)], 71)):
                group = recover.recover(dev, name)
                trial, rows = group["kernel_trial"], group["functions"]
                meta = trial["bindings"]
                self.assertEqual((group["open"], trial["open"], group["replay_open"]), (0, 0, 0))
                self.assertEqual(set(meta["functions"].values()), set(rows))
                self.assertEqual(len(trial["tables"]), 3)
                self.assertEqual(len(trial["functions"][meta["probe"]]["checked_targets"]), count)
                self.assertEqual([(x["register"], x["value"]) for x in meta["writes"]], writes)
                self.assertEqual(trial["tables"][meta["driver"]]["checked_targets"][:2],
                                 [meta["probe"], meta["remove"]])
                if name == "sgm37604":
                    self.assertEqual(meta["irq"]["delay_ms"], 20)
                    self.assertEqual(meta["irq"]["callback"], "irq_callback")
                if dev.raw["recovery"].get("inspect_i2c_trees"):
                    trees = group["device_tree"]
                    self.assertEqual(len(trees["inputs"]), 50)
                    node, = trees["matches"]["dtbo/003.dtbo"]
                    self.assertEqual(node["properties"]["reg"]["cells"], [0x36 if name == "sgm37604" else 0x3e])
                    self.assertEqual(node["missing"], ["vcc_i2c-supply"])
                    for pin in ("pin0", "pin1"):
                        self.assertEqual(node["properties"][meta["strings"][pin]]["fixups"], ["tlmm"])
                if dev.raw["recovery"].get("replay_i2c"):
                    results = trial["replay"]["functions"]
                    self.assertEqual(set(results), set(rows))
                    self.assertEqual(sum(v["passed"] for v in results.values()), cases)
                self.assertEqual(recover.recover(dev, name, check=True), group)
                for symbol, off in ((meta["driver"], 8), (meta["ids"], 24), (meta["match"], 260),
                                    (meta["probe"], meta["writes"][1]["offset"]-20),
                                    (meta["probe"], meta["writes"][0]["offset"]+8)):
                    at = image.symbols[symbol][0]+off
                    image.data[at] ^= 1
                    self.assertFalse(arm_i2c.candidates(cs, image, rows, stock.config_bytes(dev)), (symbol, off))
                    image.data[at] ^= 1

    def test_i2c_rejects_wrong_commands_and_delays(self):
        import tempfile
        from unittest.mock import patch
        from krlib import recover
        dev = Device(os.environ["KR_RM330"])
        if not dev.raw["recovery"].get("replay_i2c"):
            self.skipTest("enable I2C replay")
        compile_pair = recover.compile_twice

        def faulty(root, compiler, source, flags):
            source = source.replace("client, 0x10, 0x0f", "client, 0x10, 0x0e")
            source = source.replace("i < 20;", "i < 19;")
            return compile_pair(root, compiler, source, flags)

        with tempfile.TemporaryDirectory(dir=dev.work) as folder, patch.object(recover, "compile_twice", faulty):
            dev.work = Path(folder)
            dev.reports = dev.work/"reports"
            result = recover.recover(dev, "sgm37604")
            trial = result["kernel_trial"]
            self.assertEqual(result["replay_open"], 2)
            for name in ("sgm37604_probe", "irq_callback"):
                self.assertNotEqual(trial["functions"][name]["status"], "agree")
                trace = trial["replay"]["functions"][name]
                self.assertEqual(trace["status"], "different")
                self.assertNotEqual(trace["stock"], trace["trial"])

    def test_parameter_rejects_mutations(self):
        from krlib.arm_supply import Image
        dev = Device(os.environ["KR_RM330"])
        data = stock.kernel_bytes(dev.stock_kernel)
        origin, table = builtins.symbol_table(data)
        image = Image(bytearray(data), origin, table)
        self.assertEqual(image.integer_parameter("dbg_enable")["name"], "dbg_level")
        base = image.symbols["__param_dbg_level"][0]
        for at in [base+x for x in (0, 4, 8, 12, 14, 15, 16)]+[image.symbols["__param_str_dbg_level"][0]+20]:
            image.data[at] ^= 1
            self.assertIsNone(image.integer_parameter("dbg_enable"))
            image.data[at] ^= 1
        image.data[base+36:base+40] = data[base+16:base+20]
        self.assertIsNone(image.integer_parameter("dbg_enable"))

    def test_proc_driver(self):
        import capstone
        import tempfile
        from krlib import arm_proc, arm_supply, recover
        dev = Device(os.environ["KR_RM330"])
        with tempfile.TemporaryDirectory(dir=dev.work) as folder:
            dev.work = Path(folder)
            dev.reports = dev.work/"reports"
            result = recover.recover(dev, "sdcard")
            self.assertEqual(recover.recover(dev, "sdcard", check=True), result)
            trial = result["kernel_trial"]
            self.assertEqual(trial["open"], 0)
            self.assertEqual(len(trial["functions"]), 4)
            self.assertEqual(trial["bindings"]["initial"], 2)
            self.assertEqual(trial["tables"]["sdcard_speed_type_ops"]["checked_targets"],
                             ["seq_read", "sdcard_speed_type_open"])
            self.assertEqual(trial["tables"]["sdcard_speed_type"]["size"], 4)
            data = stock.kernel_bytes(dev.stock_kernel)
            origin, table = builtins.symbol_table(data)
            image = arm_supply.Image(bytearray(data), origin, table)
            cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
            cs.detail = True
            rows = result["functions"]
            self.assertEqual(arm_proc.candidates(cs, image, rows), [trial["bindings"]])
            for name, offset in (("sdcard_speed_type_func_exit", 0), ("sdcard_speed_type_ops", 8),
                                 ("sdcard_speed_type_ops", 56), ("__initcall_sdcard_speed_type_func_init6", 0)):
                at = image.symbols[name][0]+offset
                image.data[at] ^= 1
                self.assertEqual(arm_proc.candidates(cs, image, rows), [], name)
                image.data[at] ^= 1

    @unittest.skipUnless(os.getenv("KR_RM330_LINKED"), "set KR_RM330_LINKED to a verified private run")
    def test_linked_drivers(self):
        import json
        from krlib import linked, link_audit
        dev = Device(os.environ["KR_RM330"])
        run = os.environ["KR_RM330_LINKED"]
        for name, count, record, off, error in (("s1", 10, "dev_attr_s1_power", 4, "data-diff"),
                                               ("sdcard", 4, "sdcard_speed_type_ops", 8, "target-diff")):
            result = linked.verify(dev, run, name, check=True)
            self.assertEqual(result["issues"], [])
            self.assertEqual(len(result["images"]["stock"]["comparisons"]["kbuild"]["functions"]), count)
            trial = json.loads((dev.reports/"recovery"/(name+".json")).read_text())["kernel_trial"]
            data = bytearray(stock.kernel_bytes(dev.stock_kernel))
            data[result["images"]["stock"]["symbols"][record]["offset"]+off] ^= 1
            objs = dict(recovery=Path(trial["directory"])/"candidate.o")
            changed = linked.inspect(bytes(data), objs, dev.raw["drivers"][name]["symbols"], trial, result["lifecycle"])
            self.assertEqual(changed["comparisons"]["recovery"]["tables"][record]["status"], error)
        report = link_audit.audit(dev, run, check=True)
        if "fs/exfat" in report["inputs"].get("imports", {}):
            self.assertEqual(report["registration_changes"]["changed"]["fts_ts_init"],
                             dict(stock=["__spi_register_driver"], linked=["i2c_register_driver"]))
            self.assertIn("himax_common_init", report["registration_changes"]["stock_only"])
            for name, ordinal in (("sgm37604", 133), ("sgm3804", 156)):
                result = linked.verify(dev, run, name, check=True)
                self.assertEqual(result["issues"], [])
                self.assertIn("prepared_recovery_sha256", result)
                self.assertEqual(result["images"]["linked"]["initcall"]["index"], ordinal)
            delta = report["initcall_comparison"]
            self.assertEqual(delta["stock_count"], 553)
            self.assertFalse(report["stock"]["device_initcalls"]["unresolved"])
            self.assertFalse(report["linked"]["device_initcalls"]["unresolved"])
            for change in delta["changes"]:
                self.assertEqual(change, dict(stock_index=314, linked_index=314, stock=["__initcall_dji_bat_init6"],
                                              linked=[]))
            imports = report["import_comparison"]
            self.assertGreaterEqual(imports["functions"]["total"], 234)
            self.assertGreaterEqual(imports["functions"]["counts"]["agree/agree"], 113)
            if run in ("exfat-03", "exfat-04", "exfat-05", "exfat-07"):
                self.assertGreaterEqual(imports["functions"]["counts"]["agree/agree"], 126)
                for side in ("stock", "linked"):
                    unit = report[side]["controls"]["lib/kobject_uevent.c"]
                    self.assertEqual(unit["functions"]["kobject_action_type"]["status"], "agree")
                old = dev.reports/"linked"/"exfat-02"/"audit.json"
                if old.is_file():
                    changes = linked.import_delta(json.loads(old.read_text()), report)
                    for row in changes.values():
                        self.assertFalse(row["lost"] or row["dropped"])
                    self.assertEqual(changes["functions"]["retained"], 113)
                    self.assertGreaterEqual(len(changes["functions"]["gained"]), 13)
                    self.assertEqual(changes["tables"]["retained"], 3)
                if run in ("exfat-04", "exfat-05", "exfat-07"):
                    from krlib import control_audit
                    matched = {row["symbol"] for row in imports["functions"]["matches"]}
                    self.assertGreaterEqual(len(matched), 132)
                    self.assertTrue({"FAT_modify", "bdev_read", "bdev_write", "buf_lock", "buf_modify",
                                     "buf_unlock"} <= matched)
                    filenames = report["inputs"]["diagnostic_paths"]
                    self.assertEqual(len(filenames), 926 if run == "exfat-07" else 4)
                    if run == "exfat-07":
                        from krlib import corpus_profile
                        base = linked.location(dev, "exfat-05")
                        current = linked.location(dev, run)
                        original = json.loads((base/"linked.json").read_bytes())
                        self.assertEqual(corpus_profile.check_control(base/"out/kernel", current/"out/kernel",
                                                                      original, report["inputs"]), 9656)
                        self.assertEqual(sum("blob" in r for r in filenames.values()), 920)
                    cache = report["stock"]["imported"]["fs/exfat/exfat_cache.c"]["functions"]["FAT_getblk"]
                    if run == "exfat-04":
                        self.assertEqual(cache["word_offsets"], [224, 228, 232])
                    else:
                        from krlib import arm_differences
                        self.assertGreaterEqual(len(matched), 135)
                        stores = {"FAT_getblk", "FAT_release_all", "buf_release_all"}
                        self.assertTrue(stores <= matched)
                        path = dev.reports/"linked"/"exfat-04"/"audit.json"
                        if path.is_file():
                            delta = linked.import_delta(json.loads(path.read_text()), report)
                            for row in delta.values():
                                self.assertFalse(row["lost"] or row["dropped"])
                            old = arm_differences.explain(dev, "exfat-04", check=True)
                            self.assertEqual(set(old["units"]["fs/exfat/exfat_cache.c"]), stores)
                        leads = arm_differences.explain(dev, run, check=True)
                        self.assertNotIn("fs/exfat/exfat_cache.c", leads["units"])
                        self.assertEqual(leads["affected_callers"]["fs/exfat/exfat_super.c/exfat_build_inode"],
                                         ["_exfat_truncate", "exfat_setattr", "exfat_write_end"])
                        self.assertEqual(leads["units"]["fs/exfat/exfat_super.c"]["exfat_lookup"]["delta"], 120)
                    self.assertIn(repr(filenames["fs/exfat/exfat_cache.c"]["filename"].encode()),
                                  cache["checked_targets"])
                    trial = control_audit.audit(dev, run, check=True)
                    self.assertEqual(trial["functions"]["total"], 27)
                    self.assertGreaterEqual(trial["functions"]["counts"]["agree/agree"], 20)
                    for side in ("stock", "linked"):
                        unit = trial[side]["lib/kobject_uevent.c"]
                        self.assertEqual(unit["lists"]["uevent_sock_mutex"]["offsets"], [8])
                        self.assertEqual(unit["constant_tail"]["extent"], 60)
                        for fn in ("uevent_net_init", "uevent_net_exit", "add_uevent_var"):
                            self.assertEqual(unit["functions"][fn]["status"], "agree")
            self.assertTrue({"exfat_fs_func", "fat_fs_func", "exfat_fs_type"} <=
                            {v["symbol"] for v in imports["tables"]["matches"]})
        self.assertEqual(report["trial"]["counts"].get("other.mismatch", 0), 0)
        self.assertEqual({r["matched"] for r in report["trial"]["resolved_base_versions"]},
                         {"0x2ed51a43", "0xdfff8346"})
        for side in ("stock", "linked"):
            refs = report[side]["globals"]["sdcard_speed_type"]["references"]
            self.assertEqual([(r["owner"], r["kind"]) for r in refs],
                             [("mmc_add_card", "write")]*2+[("sdcard_speed_type_show", "read")])

    def test_usb_switch(self):
        import tempfile
        from unittest.mock import patch
        from krlib import arm_boolean
        from krlib.config import ConfigError
        dev = Device(os.environ["KR_RM330"])
        if "usb-switch" not in dev.raw["drivers"]:
            self.skipTest("configure the USB switch")
        report = arm_boolean.run(dev, "usb-switch", check=True)
        trial = report["kernel_trial"]
        self.assertEqual(trial["storage_extent"], "unverified")
        self.assertEqual(trial["open"], 1)
        self.assertEqual(trial["bindings"]["state"], "switch_crtl")
        self.assertEqual(trial["tables"]["dev_attr_switch_ctrl"]["checked_targets"],
                         ["b'switch_ctrl'", "switch_ctrl_show", "switch_ctrl_store"])
        self.assertEqual(trial["tables"]["__ksymtab_get_usb_switch_state"]["checked_targets"],
                         ["get_usb_switch_state", "__kstrtab_get_usb_switch_state"])
        self.assertEqual(trial["tables"]["__kstrtab_get_usb_switch_state"]["size"], 21)
        self.assertEqual({k: v["size"] for k, v in trial["functions"].items()},
                         dict(get_usb_switch_state=16, switch_ctrl_show=32, switch_ctrl_store=72))
        original = arm_boolean.render
        def changed(meta):
            return original(meta).replace("switch_ctrl_store %d", "switch_ctrl_store %u")
        with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as folder:
            dev.work = Path(folder)
            dev.reports = dev.work/"reports"
            with patch.object(arm_boolean, "render", changed), self.assertRaisesRegex(ConfigError, "differs"):
                arm_boolean.run(dev, "usb-switch")
            self.assertFalse((dev.reports/"recovery/usb-switch.json").exists())

    def test_supply_join(self):
        import json
        import tempfile
        from collections import defaultdict
        from krlib import kernel_trial, recover, supply_join
        dev = Device(os.environ["KR_RM330"])
        if not dev.raw["recovery"].get("calibration", {}).get("join_scheduling"):
            self.skipTest("pin an A32 join compiler")
        report = supply_join.run(dev, "battery", check=True)
        trial = report["kernel_trial"]
        self.assertEqual((report["open"], trial["open"]), (0, 1))
        self.assertEqual(trial["tables"]["dji_dt_ids"], dict(status="size-diff", stock=196, trial=392))
        self.assertEqual(sum(r["passed"] for r in trial["replay"]["functions"].values()), 448)
        self.assertEqual(report["reference_object_sha256"], report["experiments"]["disabled"]["object_sha256"])
        for n in ("dji_bat_probe", "dji_battery_init"):
            for mode in ("join", "schedule", "disabled"):
                self.assertNotEqual(report["experiments"][mode]["functions"][n]["status"], "agree")
            row = trial["functions"][n]
            self.assertEqual((row["status"], row["size"], len(row["checked_targets"])), ("agree", 768, 41))
            self.assertEqual(trial["replay"]["functions"][n]["passed"], 9)
        controls = json.loads((dev.reports/"recovery/join-controls.json").read_bytes())
        self.assertEqual(controls["compiler_sha256"], trial["compiler_sha256"])
        for part, count, matches in (("sources", 478, 246), ("holdout", 405, 179)):
            for result in controls["counts"][part].values():
                self.assertEqual((result["compared"], result["original"], result["lost"]), (count, matches, []))
        data = stock.kernel_bytes(dev.stock_kernel)
        origin, table = builtins.symbol_table(data)
        addresses = defaultdict(set)
        for pos, _, name in table:
            addresses[name].add(origin+pos)
        spans = builtins.text_spans(data, list(trial["functions"]), table)
        src = (dev.reports/"recovery/battery-join.kernel.c").read_text()
        for before, after in (("data->capacity = 60;", "data->capacity = 61;"),
                              ("&state->bat_work, dji_bat_work", "&state->bat_work, dji_ac_work")):
            self.assertEqual(src.count(before), 2)
            with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as tmp:
                obj = recover.compile_twice(Path(tmp), trial["compiler"], src.replace(before, after), trial["flags"])
                result = kernel_trial.compare(obj, trial["bindings"], data, origin, addresses, spans)
                for n in trial["bindings"]["initializers"]:
                    self.assertNotEqual(result["functions"][n]["status"], "agree")

    def test_dual_supply_rejects_mutations(self):
        import tempfile
        import struct
        from unittest.mock import patch
        from krlib import recover, arm_supply
        dev = Device(os.environ["KR_RM330"])
        if not (dev.raw["drivers"]["battery"].get("kernel_trial") and dev.raw["recovery"].get("replay_stores")):
            self.skipTest("enable the battery kernel trial and replay")
        compile_pair = recover.compile_twice

        def faulty(root, compiler, source, flags):
            if "struct supply_readings {" in source:
                source = source.replace("* 1000u", "* 1001u").replace("data->capacity == 100", "data->capacity == 99")
                source = source.replace("WRITE_ONCE(data->capacity, 60);\n    WRITE_ONCE(data->voltage_now, 0);",
                                        "WRITE_ONCE(data->voltage_now, 0);\n    WRITE_ONCE(data->capacity, 60);")
                source = source.replace("POWER_SUPPLY_PROP_CAPACITY,\n", "POWER_SUPPLY_PROP_STATUS,\n", 1)
                source = source.replace("DEVICE_ATTR(temp, 0644", "DEVICE_ATTR(temp, 0600")
                source = source.replace("dbg_enable, int, 0644", "dbg_enable, int, 0600")
                source = source.replace("if (value == 0)", "if (value == 4)")
                source = source.replace("value == 2 || value == 3", "value == 2 || value == 4")
            return compile_pair(root, compiler, source, flags)

        with tempfile.TemporaryDirectory(dir=dev.work) as folder, patch.object(recover, "compile_twice", faulty):
            dev.work = Path(folder)
            dev.reports = dev.work/"reports"
            result = recover.recover(dev, "battery")
            trial = result["kernel_trial"]
            for table in ("dji_battery_properties", "dev_attr_temp", "__param_dbg_level"):
                self.assertEqual(trial["tables"][table]["status"], "data-diff")
            for name in ("dji_bat_probe", "dji_battery_init", "dji_bat_work",
                         "dji_battery_get_property", "dji_bat_voltage_store", "dji_bat_status_store",
                         "dji_bat_charge_type_store"):
                self.assertEqual(trial["replay"]["functions"][name]["status"], "different", name)
            self.assertGreaterEqual(result["replay_open"], 7)

            import capstone
            cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
            data = bytearray(stock.kernel_bytes(dev.stock_kernel))
            origin, table = builtins.symbol_table(data)
            image = arm_supply.Image(data, origin, table)
            row = result["functions"]["dji_ac_get_property"]
            args = cs, image, row["stock"], row["descriptor"]
            self.assertIsNotNone(arm_supply.decode_switch(*args))
            offset = row["stock"]["offset"] + row["table_offset"]
            # Route the unsupported property 6 to the handler for property 0.
            struct.pack_into("<I", data, offset+3*4, struct.unpack_from("<I", data, offset)[0])
            self.assertIsNone(arm_supply.decode_switch(*args))

    def test_store_replay_detects_mutations(self):
        import tempfile
        from unittest.mock import patch
        from krlib import recover
        dev = Device(os.environ["KR_RM330"])
        if not dev.raw["recovery"].get("replay_stores"):
            self.skipTest("enable recovery.replay_stores for ARM emulation")
        dev.raw["drivers"]["mutation"] = dict(symbols=["dji_bat_*_store"])
        compile_pair = recover.compile_twice

        def faulty(root, compiler, source, flags):
            source = source.replace("1000u", "1001u")
            source = source.replace("if (value == 0)", "if (value == 4)")
            source = source.replace("value == 3", "value == 4")
            source = source.replace("*dirty = 1;\n        *(volatile int *)field = value;",
                                    "*(volatile int *)field = value;\n        *dirty = 1;")
            return compile_pair(root, compiler, source, flags)

        with tempfile.TemporaryDirectory(dir=dev.work) as folder, patch.object(recover, "compile_twice", faulty):
            dev.work = Path(folder)
            dev.reports = dev.work/"reports"
            result = recover.recover(dev, "mutation")
            self.assertEqual(result["open"], 6)
            for row in result["functions"].values():
                self.assertEqual(row["replay"]["status"], "different")
                self.assertNotEqual(row["replay"]["stock"], row["replay"]["trial"])

    def test_imported_stock(self):
        import json
        from krlib.plan import inventory
        dev = Device(os.environ["KR_RM330"])
        capture = json.loads((dev.stock_kernel.parent/"inventory.json").read_text())
        self.assertEqual(capture["sha256"], dev.raw["firmware"]["sha256"])
        self.assertEqual(digest(dev.stock_kernel), "ed3f647298123766ed7c8bd276d9cf0f440b15d567d947ce719c043f925afd22")
        self.assertEqual((len(capture["dtbs"]), len(capture["overlays"])), (33, 17))
        for row in capture["dtbs"]+capture["overlays"]:
            self.assertEqual(digest(dev.stock_kernel.parent/row["file"]), row["sha256"])
        facts, config = stock.kernel_facts(dev.stock_kernel)
        self.assertEqual((facts["arch"], facts["release"], facts["compiler"]),
                         ("arm", "4.9.227-perf+", "clang version 8.0.12"))
        self.assertIn(b"CONFIG_BATTERY_DJI_PRIMARY=y", config)
        rows, parsed, _ = stock.inventory(dev)
        self.assertEqual(len(rows), 22)
        self.assertEqual({m.versions["module_layout"] for m in parsed.values()}, {0x0d856903})
        modules = inventory(dev)
        self.assertEqual(set(modules), {r["stem"] for r in rows})
        self.assertEqual(modules["q6_dlkm"]["files"], ["vendor/lib/modules/audio_q6.ko"])
        self.assertFalse(set().union(*(m["depends"] for m in modules.values()))-modules.keys())
        spans = builtins.spans(dev.stock_kernel, ["dji_*"])
        self.assertEqual(len(spans), 29)
        self.assertEqual(spans["dji_bat_probe"]["size"], 768)
        self.assertEqual(spans["dji_s1_probe"]["size"], 512)
        import tempfile
        from krlib import driver
        with tempfile.TemporaryDirectory() as tmp:
            dev.reports = Path(tmp)
            driver.collect(dev, "battery")
            details = json.loads((dev.reports/"drivers/battery.json").read_text())
            show = details["symbols"]["dji_bat_capacity_show"]
            self.assertIn("sprintf", show["direct_targets"])
            self.assertIn("g_dji_bat", show["references"])
            self.assertIn(json.dumps("capacity %d\n"), show["references"])
            self.assertIn(dict(symbol="dev_attr_capacity", offset=8), show["pointer_hints"])

    def test_battery_reader_trial(self):
        import json
        import subprocess
        import tempfile
        from krlib import driver
        dev = Device(os.environ["KR_RM330"])
        source = dev.root/"trials/battery-read.c"
        if not source.is_file():
            self.skipTest("no private battery source trial")
        with tempfile.TemporaryDirectory() as tmp:
            dev.reports = Path(tmp)
            obj = dev.reports/"trial.o"
            for before, after, status in (("", "", "agree"), ("0x88", "0x8c", "code-diff"),
                                          ('"capacity"', '"wrong"', "target-diff"),
                                          ("g_dji_bat", "unknown_bat", "unresolved")):
                text = source.read_text().replace(before, after)
                subprocess.run(["clang", "--target=armv7a-linux-gnueabi", "-marm", "-O2", "-ffreestanding",
                                "-fno-pic", "-c", "-xc", "-", "-o", obj], input=text.encode(), check=True)
                if status == "agree":
                    driver.collect(dev, "battery", obj, ["dji_bat_*_show"])
                else:
                    with self.assertRaises(SystemExit):
                        driver.collect(dev, "battery", obj, ["dji_bat_capacity_show"])
                result = json.loads((dev.reports/"drivers/battery-trial.json").read_text())
                self.assertEqual(result["counts"], {status: 6 if status == "agree" else 1})


@unittest.skipUnless(os.getenv("KR_SN515AR"), "set KR_SN515AR to a local SN515AR device.toml")
class SplitKleaf(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dev = Device(os.environ["KR_SN515AR"])
        cls.plan = Plan(cls.dev)

    def test_native_packages(self):
        self.plan.require()
        projects = catalog(self.dev)
        self.assertEqual({p["role"] for p in projects}, {"base", "device_modules", "vendor_modules"})
        self.assertEqual(self.plan.owners["pri_uhf"][1], "drivers/misc/mediatek/pri/uhf")
        self.assertEqual(self.plan.owners["mtk_em"][1], "sched_cus")
        self.assertEqual(len(self.plan.stock), 502)
        self.assertEqual(len(self.plan.owners), 505)
        vendor = next(d for d in self.dev.donors if d.role == "vendor_modules")
        assets = next(item["shipped"] for item in projects if item["donor"] == vendor.name)
        self.assertEqual(len(assets), 12)
        wanted = {p.stem for p in self.dev.stock.rglob("*.ko")}
        found = recipes.kbuild(self.dev, vendor, {}, wanted, set())
        linked = {str(Path(r.directory)/s) for entries in found.values() for r in entries
                  for s in r.sources if s.endswith(".o_shipped")}
        self.assertEqual(linked, set(assets))

    @unittest.skipUnless(os.getenv("KR_SN515AR_BUILD"), "set KR_SN515AR_BUILD for artifact checks")
    def test_dist(self):
        root = Path(os.environ["KR_SN515AR_BUILD"])
        dist = "out/sn515ar/dist/"
        dt = {"mt6858-sn515ar.dtb": "base", "sn515ar.dtbo": "board", "mt6858-sn515ar-merged.dtb": "merged"}
        checks = {dist+"Image": "present"}
        for name, part in dt.items():
            for slot in ("a", "b"):
                expected = self.dev.stock/(part+"-"+slot+Path(name).suffix)
                self.assertEqual(digest(root/dist/name), digest(expected), expected.name)
                checks[dist+name] = digest(expected)
        cfg = dict(outputs=[dist], symvers=[dist+"mt6858_Module.symvers"], artifacts=checks)
        result = release.inspect(self.plan, root, cfg)
        self.assertEqual(result["issues"], [])
        print("SN515AR comparisons", result["binary"])


@unittest.skipUnless(os.getenv("KR_MID7021"), "set KR_MID7021 to a local MID7021 device.toml")
class LegacyKbuild(unittest.TestCase):
    def test_arm_kernel(self):
        dev = Device(os.environ["KR_MID7021"])
        base = next(d for d in dev.donors if d.role == "base")
        base.check()
        self.assertEqual(base.mount, "kernel-4.19")
        self.assertTrue((base.path/"arch/arm/configs/mid7021_mq_32_defconfig").is_file())
        self.assertEqual(dev.arch, "arm")
        self.assertTrue(Plan(dev).errors, "the base by itself must leave external drivers unplaced")

    @unittest.skipUnless(os.getenv("KR_MID7021_BUILD"), "set KR_MID7021_BUILD for artifact checks")
    def test_external_modules(self):
        dev = Device(os.environ["KR_MID7021"])
        plan = Plan(dev)
        # Test artifact completeness independently of the base-only placement test.
        expected = {norm(p.stem) for p in dev.stock.rglob("*.ko")}
        plan.owners = dict.fromkeys(expected)
        result = release.inspect(plan, Path(os.environ["KR_MID7021_BUILD"]), dict(
            outputs=["vendor/mediatek/kernel_modules/connectivity"],
            symvers=["out/kernel/Module.symvers"],
            artifacts={"out/kernel/arch/arm/boot/zImage": "present"}))
        self.assertEqual(result["built_modules"], 8)
        self.assertEqual(result["issues"], ["missing built module fpsgo", "missing built module hcnstub"])
        print("MID7021 comparisons", result["binary"])


if __name__ == "__main__":
    unittest.main()

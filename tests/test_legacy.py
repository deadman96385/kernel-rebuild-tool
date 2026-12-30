"""Synthetic legacy ARM kernel, block OTA, and pinned source edit round trips."""
import gzip
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import builtins, image, ota, plan, recover, stock
from krlib.config import ConfigError, Device, git
from krlib.elfmod import compare

CONFIG = b"CONFIG_ARM=y\nCONFIG_SENSOR=y\n# CONFIG_MODULES is not set\n"
BANNER = b"Linux version 4.9.1-perf+ (test) (gcc version 4.9.4) #1\n"
PAYLOAD = BANNER+b"IKCFG_ST"+gzip.compress(CONFIG)+b"IKCFG_ED"


def zimage(payload=PAYLOAD):
    raw = bytearray(64)+gzip.compress(payload)
    struct.pack_into("<4sII", raw, 36, image.ZIMAGE, 0, len(raw))
    return raw


def boot(kernel):
    data = bytearray(2048)
    struct.pack_into("<8sI", data, 0, b"ANDROID!", len(kernel))
    struct.pack_into("<II", data, 36, 2048, 1)
    return data+kernel+b"Linux version 3.1.0 decoy in ramdisk\n"


def symbol_image(relative=True, alignment=16, registration=False):
    """Small 32-bit scripts/kallsyms.c layout, with an eight byte driver span."""
    data = bytearray(64)+PAYLOAD
    origin = 0xc0008000
    labels = ["T_text", "tsensor_read", "tsensor_alias", "tduplicate", "tduplicate", "Rlinux_banner"]
    offsets = [0, 8, 8, 16, 24, 64]
    if registration:
        labels = ["T_text", "twidget_exit", "tother", "Tplatform_driver_unregister", "Dwidget_driver", "Rlinux_banner"]
        offsets = [0, 8, 20, 24, 32, 64]
        struct.pack_into("<III", data, 8, 0xe3080020, 0xe34c0000, 0xea000000)
    for i in range(260):
        labels.append(f"Rdata{i}")
        offsets.append(len(data)+i)
    data += bytes(260)

    def emit(blob):
        data.extend(bytes(-len(data) % alignment))
        data.extend(blob)

    emit(b"".join(struct.pack("<I", off if relative else origin+off) for off in offsets))
    if relative:
        emit(struct.pack("<I", origin))
    emit(struct.pack("<I", len(labels)))
    names, markers = bytearray(), bytearray()
    for i, label in enumerate(labels):
        if i % 256 == 0:
            markers.extend(struct.pack("<I", len(names)))
        names.append(len(label))
        names.extend(label.encode())
    emit(names)
    emit(markers)
    emit(b"".join(bytes([i or 65, 0]) for i in range(256)))
    emit(struct.pack("<256H", *range(0, 512, 2)))
    return bytes(data)


class Legacy(unittest.TestCase):
    def test_historical_link_source(self):
        from krlib.linked import group_source
        cfg = dict(alternate=2, source_locations={"first": {"display": "pwm/unit.c"}})
        group = dict(link_source="video/unit.c", kernel_alternate=2)
        manifest = dict(edits={"pwm/unit.c": "a"}, artifacts={"pwm/unit.o": "b"})
        self.assertEqual(group_source(cfg, group, "first", "display", manifest), "pwm/unit.c")
        for run, name in (("next", "display"), ("first", "other")):
            with self.assertRaisesRegex(ConfigError, "missing source or object"):
                group_source(cfg, group, run, name, manifest)
        manifest["artifacts"].clear()
        with self.assertRaisesRegex(ConfigError, "missing source or object"):
            group_source(cfg, group, "first", "display", manifest)

    def test_arm_open_mode(self):
        from krlib.source_trial import open_mode
        call = struct.pack("<III", 0xe3001242, 0xe3a02000, 0xebfffffc)
        self.assertEqual(open_mode(call, 4, 0x1000, 0x1000), (0x242, 0))
        self.assertIsNone(open_mode(call, 4, 0x1000, 0x1004))
        self.assertIsNone(open_mode(call, 0, 0x1000, 0x1000))
        self.assertIsNone(open_mode(call[:-1], 4, 0x1000, 0x1000))
        for arg in (0xe3a01000, 0xe30121b6, 0xe3a02200, 0x13a02000, 0xe3002200):
            mutated = call[:4]+struct.pack("<I", arg)+call[8:]
            self.assertIsNone(open_mode(mutated, 4, 0x1000, 0x1000))
        mode = call[:4]+struct.pack("<I", 0xe30021b6)+call[8:]
        self.assertEqual(open_mode(mode, 4, 0x1000, 0x1000), (0x242, 0o666))

    def test_interleaved_log_call(self):
        from krlib.source_trial import log_call
        data = bytearray(256)
        target = 0xc0000000
        struct.pack_into("<10I", data, 0, 0xe3001080, 0xe7cc0014, 0xe34c1000, 0xe300202b, 0xe5807000,
                         0xe3000040, 0xf57ff047, 0xe34c0000, 0xf57ff06f, 0xebfffff5)
        data[64:71] = b"%s:%d\n\0"
        data[128:133] = b"save\0"
        span = dict(offset=0, size=40)
        self.assertEqual(log_call(data, target, span, 12, target), (b"%s:%d\n", b"save", 43))
        for pos in (4, 16, 24, 32, 36):
            mutated = data.copy()
            struct.pack_into("<I", mutated, pos, 0xe3a02000)
            self.assertIsNone(log_call(mutated, target, span, 12, target))
        self.assertIsNone(log_call(data, target, dict(offset=0, size=36), 12, target))

    def test_store_order_leads(self):
        from krlib.arm_differences import stores, store_groups
        seq = (0xe5810010, 0xe5813018, 0xe581201c)
        ordered = stores(seq, seq[1:]+seq[:1])
        self.assertEqual(ordered, dict(base=1, stock=[16, 24, 28], candidate=[24, 28, 16]))
        self.assertIsNone(stores(seq, seq))
        self.assertIsNone(stores(seq, seq[1:]+(0xe5814010,)))
        def pair(middle, reverse=False):
            a, b = seq[:2]
            return struct.pack("<III", b if reverse else a, middle, a if reverse else b)
        for mid in (0xe1a00007, 0xe5812014):
            self.assertEqual(store_groups(pair(mid), pair(mid, True), [0, 8], {})[0]["instructions"], [0, 8])
            self.assertIsNone(store_groups(pair(mid), pair(mid, True), [0, 8], {(4, 28): ()}))
        for mid in (0xe1a01007, 0xeb000000, 0xe5913010, 0xe5813011):
            self.assertIsNone(store_groups(pair(mid), pair(mid, True), [0, 8], {}))
        for changed in (0xe5820010, 0xe581301c, 0xe5810011, 0xe5a10010, 0xe5910010, 0x15810010,
                        0xe581f010, 0xe5c10010):
            self.assertIsNone(stores((changed,)+seq[1:], seq[1:]+(changed,)))

    def test_local_branch_distance(self):
        from krlib.arm_differences import distance
        obj = dict(first=(0, 12), mid=(12, 16), last=(28, 12))
        spans = dict(first=dict(offset=100, size=12), mid=dict(offset=112, size=12),
                     last=dict(offset=124, size=12))
        def forward(s=spans, op=0xeb000004):
            return distance("first", 4, 0xeb000003, op, obj, s)
        self.assertEqual(forward()["changes"], [dict(symbol="mid", stock=12, candidate=16, contribution=4)])
        back = distance("last", 0, 0xeafffff8, 0xeafffff7, obj, spans)
        self.assertEqual((back["operation"], back["delta"], back["target"]), ("b", -4, "first"))
        for op in (0x1b000004, 0xea000004, 0xeb000005, 0xeb000003):
            self.assertIsNone(forward(op=op))
        self.assertIsNone(forward(dict(spans, last=dict(offset=128, size=12))))
        self.assertIsNone(forward(dict(spans, mid=dict(reason="ambiguous"))))
        self.assertIsNone(forward(dict(spans, mid=dict(offset=112, size=8))))
        obj["mid"] = (12, 8)
        self.assertIsNone(forward())

    def test_control_list_and_hidden_constant(self):
        from krlib import control_audit
        refs = {(pos, 2): ((".data", 0, 8),) for pos in (8, 12)}
        module = SimpleNamespace(sections={".data": (bytes(16), refs)})
        entries = {(".data", 0, 0): ("lock", 16)}
        stock_data = struct.pack("<IIII", 0, 0, 0x1008, 0x1008)
        for pos in (None, 0, 8, 12):
            data = bytearray(stock_data)
            if pos is not None:
                data[pos] ^= 1
            tables = dict(lock=dict(status="unresolved"))
            proof = control_audit.check_lists(module, entries, tables, data, 0x1000, {"lock": {0x1000}}, {"lock"})
            self.assertEqual(proof["lock"]["offsets"], [8])
            self.assertEqual(tables["lock"]["status"], "agree" if pos is None else "unresolved")
        refs[12, 2] = ((".data", 0, 12),)
        self.assertFalse(list(control_audit.embedded_heads(".data", 0, 16, refs)))
        buf = bytes(range(16))
        module = SimpleNamespace(sections={".rodata": (buf, {})})
        entries = {(".rodata", 0, 0): ("actions", 4), (".rodata", 0, 8): (".L__const.init", 8)}
        for pos in (None, 0, 6, 15):
            data = bytearray(buf)
            if pos is not None:
                data[pos] ^= 1
            tables = dict(actions=dict(status="extent-diff", image=("r", 16)))
            labels = {"actions": {0x1000}}
            result = control_audit.constant_tail(module, entries, tables, data, 0x1000, labels, {"actions"})
            if pos is None:
                self.assertEqual(result["offset"], 8)
                self.assertEqual(labels[".L__const.init"], {0x1008})
            else:
                self.assertIsNone(result)
                self.assertNotIn(".L__const.init", labels)

    def test_linked_stock_filenames(self):
        from krlib import build, linked
        paths = ["a.c", "sub/b.c"]
        data = b"\0/build/a.c\0/build/sub/b.c\0"
        self.assertEqual(linked.stock_filenames(data, paths), {n: "/build/"+n for n in paths})
        for bad in (data[:-1], data+b"/other/a.c\0", data.replace(b"/build/a", b"/other/a"),
                    data.replace(b"/build/", b"/../"), data.replace(b"/build/", b'/x"/')):
            with self.assertRaises(ConfigError):
                linked.stock_filenames(bad, paths)
        self.root.joinpath("sub").mkdir()
        raw = b"const char *source = __FILE__;\nint pos = __LINE__;\n"
        for name in paths:
            (self.root/name).write_bytes(raw)
        hashes = {name: build.digest(self.root/name) for name in paths}
        originals = hashes.copy()
        args = SimpleNamespace(stock_kernel=None), dict(diagnostic_paths=dict(new=paths)), "new", self.root, hashes
        with patch.object(linked.stock, "kernel_bytes", return_value=data):
            mapping = linked.diagnostic_paths(*args)
            for name in paths:
                self.assertEqual(mapping[name]["original_sha256"], originals[name])
                self.assertEqual((self.root/name).read_bytes(), f'#line 1 "/build/{name}"\n'.encode()+raw)
            self.assertEqual(linked.diagnostic_paths(*args, check=True), mapping)
            (self.root/"a.c").write_bytes(raw)
            with self.assertRaisesRegex(ConfigError, "missing diagnostic"):
                linked.diagnostic_paths(*args, check=True)

    def test_diagnostic_marker_keeps_c_identity_for_symbol_versions(self):
        from krlib import linked
        import shutil
        cc = shutil.which("cc") or shutil.which("clang")
        if not cc:
            self.skipTest("needs a C preprocessor")
        path = self.root/"small.c"
        name = "/original/small.c"
        mode = "preserve-genksyms"
        path.write_bytes(linked.diagnostic_marker("small.c", name, mode)+b'__FILE__ __LINE__\n')
        for flags, filename in (([], name), (["-D__GENKSYMS__"], str(path))):
            output = subprocess.check_output([cc, "-E", "-P", *flags, str(path)], text=True)
            self.assertEqual(output.strip(), f'"{filename}" 1')
        header = linked.diagnostic_marker("small.h", "/original/small.h", mode)
        self.assertEqual(header, b'#line 1 "/original/small.h"\n')

    def test_linked_tree_diagnostics_require_pinned_blobs_or_recorded_edits(self):
        from krlib import build, linked
        import hashlib
        raw = b"int line = __LINE__;\n"
        oid = hashlib.sha1(b"blob %d\0" % len(raw)+raw).hexdigest()
        files = ["a.c", "b.c", "version.h", "custom.c"]
        data = b"\0"+b"\0".join(b"/build/"+s.encode() for s in files)+b"\0/other/new.c\0/build/unknown.h\0"
        for src in files:
            (self.root/src).write_bytes(raw)
        git_output = "\n".join("100644 blob "+oid+"\t"+src for src in files+["new.c"])
        (self.root/"custom.c").write_bytes(b"int custom;\n")
        hashes = {src: build.digest(self.root/src) for src in ("a.c", "b.c", "custom.c")}
        config = dict(diagnostic_paths={"trial": ["a.c", "b.c"]}, diagnostic_tree={"trial": True})
        args = SimpleNamespace(stock_kernel=None), config, "trial", self.root, hashes
        with patch.object(linked.stock, "kernel_bytes", return_value=data), patch.object(linked, "git", return_value=git_output):
            result = linked.diagnostic_paths(*args)
            self.assertEqual(set(result), set(files))
            self.assertEqual(result["version.h"]["blob"], oid)
            self.assertTrue(result["custom.c"]["overlay"])
            self.assertEqual(result, linked.diagnostic_paths(*args, check=True))
            for src in files:
                (self.root/src).write_bytes(raw)
            (self.root/"version.h").write_bytes(b"int changed;\n")
            for src in files[:2]:
                hashes[src] = build.digest(self.root/src)
            hashes["custom.c"] = build.digest(self.root/"custom.c")
            del hashes["version.h"]
            with self.assertRaisesRegex(ConfigError, "pinned blob"):
                linked.diagnostic_paths(*args)

    def test_stock_log_arguments(self):
        from krlib.source_trial import log_call, recover_log_lines
        data = bytearray(256)
        origin = 0xc0000000
        target = origin+8
        struct.pack_into("<6I", data, 0, 0xe3000040, 0xe3001080, 0xe34c0000,
                         0xe34c1000, 0xe300202b, 0xebfffffb)
        data[64:71] = b"%s:%d\n\0"
        data[128:133] = b"init\0"
        span = dict(offset=0, size=24)
        self.assertEqual(log_call(data, origin, span, 16, target), (b"%s:%d\n", b"init", 43))
        self.assertIsNone(log_call(data, origin, span, 16, target+4))
        for offset in (5, 17, 20, 68):
            changed = bytearray(data)
            changed[offset] ^= 0x10
            self.assertIsNone(log_call(changed, origin, span, 16, target))
        hint = dict(stock=43, trial=2, macro="TRACE")
        row = dict(source_line_lead=hint, word_offsets=[16])
        info = dict(status="code-diff", sources=["x.c"], stock=span)
        control = dict(functions=dict(init=info), units={"x.c": dict(functions=dict(init=row))})
        files = {"x.h": b'#define TRACE() do { printk("%s:%d\\n", __func__, __LINE__); } while (0)\n',
                 "x.c": b"void init(void) {\n    TRACE();\n}\n"}
        args = control, data, origin, [(8, "T", "printk")]
        with self.assertRaisesRegex(ConfigError, "no supported"):
            recover_log_lines({**files, "x.h": files["x.h"].replace(b"__LINE__", b"status")}, *args)
        self.assertEqual(set(recover_log_lines(files, *args)), {"init"})
        self.assertIn(b'printk("%s:%d\\n", __func__, 43);', files["x.c"])

    def test_linked_import_regression(self):
        from krlib.linked import import_delta

        def report(symbol, size, extra):
            unit = dict(functions={symbol: {}, extra: {}}, tables={"ops": {}})
            matches = dict(functions=dict(matches=[dict(source="a.c", symbol=symbol, size=24)]),
                           tables=dict(matches=[dict(source="a.c", symbol="ops", size=size)]))
            return dict(stock=dict(imported={"a.c": unit}), import_comparison=matches,
                        inputs=dict(stock_sha256="original"))

        old = report("probe", 8, "open")
        new = report("remove", 12, "probe")
        delta = import_delta(old, new)
        self.assertEqual(delta["functions"], dict(retained=0, gained=[("a.c", "remove", 24)],
                                                 lost=[("a.c", "probe", 24)], dropped=[("a.c", "open")],
                                                 added=[("a.c", "remove")]))
        self.assertEqual(delta["tables"]["lost"], [("a.c", "ops", 8)])
        self.assertEqual(import_delta(old, old)["functions"]["retained"], 1)
        new["inputs"]["stock_sha256"] = "changed"
        with self.assertRaisesRegex(ConfigError, "same stock"):
            import_delta(old, new)
        old["stock"]["imported"].clear()
        with self.assertRaisesRegex(ConfigError, "no imported"):
            import_delta(old, old)

    def test_linked_compiler_stages(self):
        from hashlib import sha256
        from krlib import calibration, linked
        compiler = self.root.resolve()/"clang"
        compiler.write_bytes(b"test compiler")
        controls = dict(candidate=2, kernel_c_semantics=True)
        for key, _, _ in calibration.STAGES:
            controls[key] = dict(compiler=str(compiler), sha256=sha256(compiler.read_bytes()).hexdigest())
        dev = SimpleNamespace(raw=dict(recovery=dict(calibration=controls)))
        cfg = dict(alternate=2, compiler_stages=dict(new="store_order", early="simple_iv", invalid="missing"))
        flags = ["-mllvm", "-arm-csr-order=7,8,10"]

        def select(run):
            return linked.compiler_for_run(dev, cfg, run, self.root/"base", flags)

        self.assertEqual(select("old"), (self.root/"base", flags))
        controls["indexed_loads"] = controls["shared_adds"]
        cfg["compiler_stages"].update(shared="shared_adds", indexed="indexed_loads",
                                      loads="load_results", table="table_index")
        base = select("shared")[1]
        self.assertEqual(select("table")[1], base + list(linked.INDEX_FLAGS))
        self.assertEqual(select("loads")[1], base + list(linked.LOAD_FLAGS))
        self.assertEqual(select("indexed")[1], base + list(linked.INDEX_FLAGS + linked.LOAD_FLAGS))
        controls["sibling_phi"] = controls["shared_adds"]
        cfg["compiler_stages"]["sibling"] = "sibling_phi"
        self.assertEqual(select("sibling")[1], select("indexed")[1] + list(linked.SIBLING_FLAGS))
        controls["group_init"] = controls["shared_adds"]
        cfg["compiler_stages"]["group"] = "group_init"
        self.assertEqual(select("group")[1], base + list(linked.GROUP_FLAGS))
        controls["power_select"] = controls["shared_adds"]
        cfg["compiler_stages"]["select"] = "power_select"
        self.assertEqual(select("select")[1], base + list(linked.SELECT_FLAGS))
        cfg["compiler_stages"]["byte"] = "byte_sign"
        with self.assertRaisesRegex(ConfigError, "pin the byte_sign compiler"):
            select("byte")
        controls["byte_sign"] = controls["shared_adds"]
        self.assertEqual(select("byte")[1], select("indexed")[1] + list(linked.BYTE_FLAGS))
        controls["remat_cost"] = controls["shared_adds"]
        cfg["compiler_stages"]["remat"] = "remat_cost"
        for value in (None, False, 0, 101, "52"):
            cfg["remat_cost_percent"] = {"remat": value}
            with self.assertRaisesRegex(ConfigError, "remat_cost_percent"):
                select("remat")
        cfg["remat_cost_percent"] = {"remat": 52}
        self.assertEqual(select("remat")[1], select("byte")[1] + ["-mllvm", "-remat-cost-percent=52"])
        cfg["compiler_stages"]["stores"] = "store_inputs"
        with self.assertRaisesRegex(ConfigError, "pin the field_init compiler"):
            select("stores")
        controls["field_init"] = controls["shared_adds"]
        self.assertEqual(select("stores")[1], select("byte")[1] + ["-mllvm", "-sched-store-inputs"])
        cfg["compiler_stages"]["read"] = "read_test"
        controls["read_test"] = controls["shared_adds"]
        self.assertEqual(select("read")[1], select("stores")[1] + ["-mllvm", "-sched-keep-read-test"])
        cfg["compiler_stages"]["fields"] = "field_init"
        self.assertEqual(select("fields")[1], base + list(linked.FIELD_FLAGS))
        controls["store_release"] = controls["shared_adds"]
        cfg["compiler_stages"]["pack"] = "store_release"
        self.assertEqual(select("pack")[1], select("select")[1] + list(linked.RELEASE_FLAGS))
        cfg["compiler_stages"]["call"] = "call_phi"
        controls["call_phi"] = controls["shared_adds"]
        self.assertEqual(select("call")[1], select("pack")[1] + list(linked.CALL_PHI_FLAGS))
        self.assertEqual(select("call")[1][-2:], ["-mllvm", "-remat-cost-percent=80"])
        self.assertEqual(select("early"), (compiler, [*flags, *calibration.PHI_FLAGS, *calibration.IV_FLAGS]))
        self.assertEqual(select("new"), (compiler, [*flags, *calibration.PHI_FLAGS, *calibration.IV_FLAGS,
                                                    *calibration.ASM_FLAGS, *calibration.LIVE_FLAGS,
                                                    *calibration.STORE_FLAGS]))
        self.assertEqual(flags, ["-mllvm", "-arm-csr-order=7,8,10"])
        cfg["register_order"] = {"new": [7, 8, 9]}
        self.assertEqual(select("new")[1][:2], ["-mllvm", "-arm-csr-order=7,8,9"])
        self.assertEqual(select("early")[1][:2], flags)
        self.assertEqual(select("old")[1], flags)
        cfg["register_order"]["old"] = [7, 8, 9]
        with self.assertRaisesRegex(ConfigError, "calibrated compiler stage"):
            select("old")
        cfg["register_order"]["new"] = [7, 7, 9]
        with self.assertRaisesRegex(ConfigError, "distinct"):
            select("new")
        del cfg["register_order"]
        with self.assertRaisesRegex(ConfigError, "unknown linked compiler"):
            select("invalid")
        cfg["alternate"] = 1
        with self.assertRaisesRegex(ConfigError, "calibrated register profile"):
            select("new")
        cfg["alternate"] = 2
        compiler.write_bytes(b"changed")
        with self.assertRaisesRegex(ConfigError, "digest"):
            select("new")
        del controls["simple_iv"]
        with self.assertRaisesRegex(ConfigError, "preceding stage"):
            select("new")
        self.assertEqual(select("old"), (self.root/"base", flags))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.device = self.root/"device.toml"
        self.device.write_text('''name="sensor"
work="work"
[stock]
modules="stock/modules"
kernel="stock/zImage"
[base]
src="donor"
arch="arm"
out="out"
[release]
kernel_only=true
''')
        self.dev = Device(self.device)
        self.dev.work.mkdir()

    def cli(self, *args, code=0):
        p = subprocess.run([sys.executable, Path(__file__).resolve().parents[1]/"kr.py", "-d",
                            self.device, *args], capture_output=True, text=True)
        self.assertEqual(p.returncode, code, p.stdout+p.stderr)
        return p

    def test_boot_and_kernel_comparison(self):
        a, b = self.root/"a", self.root/"b"
        a.write_bytes(boot(zimage()))
        b.write_bytes(PAYLOAD)
        facts, config = stock.kernel_facts(a)
        self.assertEqual(config, CONFIG)
        self.assertEqual(facts["compiler"], "gcc version 4.9.4")
        self.assertEqual(facts["arch"], "arm")
        self.assertTrue(image.compare(a, b)["image_match"])
        self.assertFalse(image.compare(a, b)["kernel_bytes_match"])
        b.write_bytes(PAYLOAD+b"change")
        self.cli("compare-kernel", a, b, code=1)
        with self.assertRaises(ConfigError):
            image.boot(boot(zimage())[:2048])
        with self.assertRaises(ConfigError):
            image.split(zimage()[:-1])
        with self.assertRaises(ConfigError):
            image.unpack(gzip.compress(PAYLOAD)[:-4])

    def test_tables(self):
        for relative, align in ((False, 4), (True, 16), (True, 8)):
            data = symbol_image(relative, align)
            self.assertEqual(builtins.symbols(data)[1], (8, "t", "sensor_read"))
            with self.assertRaises(ConfigError):
                builtins.symbols(data[:-2])
            with self.assertRaises(ConfigError):
                builtins.symbols(data.replace(BANNER, b"?"*len(BANNER)))

    def test_unmounted_workspace(self):
        self.device.write_text(f'work_mount="{self.root}"\n'+self.device.read_text())
        with self.assertRaisesRegex(ConfigError, "mounted filesystem"):
            Device(self.device)

    def test_ambiguity_aliases_and_change(self):
        self.dev.stock_kernel.parent.mkdir()
        self.dev.stock_kernel.write_bytes(zimage(symbol_image()))
        spans = builtins.spans(self.dev.stock_kernel, [])
        self.assertEqual(spans["sensor_read"]["size"], 8)
        self.assertEqual(spans["sensor_alias"], spans["sensor_read"])
        self.assertEqual(spans["duplicate"]["reason"], "ambiguous")
        trial = self.root/"Image"
        data = bytearray(symbol_image())
        trial.write_bytes(data)
        self.cli("builtins", "--trial", trial, "--only", "sensor_*")
        data[8] ^= 1
        trial.write_bytes(data)
        self.cli("builtins", "--trial", trial, "--only", "sensor_*", code=1)
        rows = stock.read(self.dev.reports/"builtins.tsv")
        self.assertEqual([r["status"] for r in rows], ["different"]*2)
        self.assertEqual([r["first_difference"] for r in rows], ["0", "0"])

    def test_invalid_block_data(self):
        for command in ("move 2,0,1", "new 4,0,2,1,3", "new 2,0,0", "new 4,0,1", "new 2,1,3"):
            with self.assertRaises(ConfigError):
                ota.ranges("4\n1\n0\n0\n"+command)
        for size in (4095, 4097):
            with zipfile.ZipFile(io.BytesIO(), "w") as z:
                z.writestr("x.transfer.list", "4\n1\n0\n0\nnew 2,0,1")
                z.writestr("x.new.dat", bytes(size))
                with self.assertRaises(ConfigError):
                    ota.partition(z, "x", self.root/str(size))

    def test_arm_object_relocations(self):
        # An ordinary A32 tail call to an existing text symbol. A changed
        # destination must fail even when the non-relocated bytes agree.
        self.device.write_text(self.device.read_text()+'\n[drivers.sensor]\nsymbols=["sensor_read"]\n')
        self.dev.stock_kernel.parent.mkdir()
        data = bytearray(symbol_image())
        struct.pack_into("<II", data, 8, 0xe3a00001, 0xeafffffb)  # mov r0, #1 and b _text
        self.dev.stock_kernel.write_bytes(zimage(data))
        obj = self.root/"sensor.o"
        for value, dest, expected in [(1, "_text", "agree"), (2, "_text", "code-diff"),
                                      (1, "linux_banner", "target-diff"), (1, "unknown", "unresolved")]:
            source = f""".arm
.global sensor_read
.type sensor_read,%function
sensor_read:
 mov r0, #{value}
 b {dest}
.size sensor_read, .-sensor_read
"""
            subprocess.run(["clang", "--target=armv7-none-eabi", "-xassembler", "-c", "-",
                            "-o", obj], input=source.encode(), check=True)
            self.cli("driver", "sensor", "--object", obj, code=int(expected != "agree"))
            result = json.loads((self.dev.reports/"drivers/sensor-trial.json").read_text())
            self.assertEqual(result["functions"]["sensor_read"]["status"], expected)

    def test_local_call_requires_unique_target(self):
        from krlib import driver
        from krlib.elfmod import Module
        source = """
extern int report(int);
__attribute__((noinline)) int update(int level) { return report(level + 1); }
int caller(int level) { return update(level) + 1; }
"""
        obj = self.root/"local.o"
        subprocess.run(["clang", "--target=armv7a-linux-gnueabi", "-marm", "-O2", "-fno-pic", "-xc", "-",
                        "-c", "-o", obj], input=source.encode(), check=True)
        body = Module(obj, named_arm_calls=True).bodies()[".text", "caller"]
        code, refs = body
        (pos, kind), targets = next(iter(refs.items()))
        self.assertEqual((kind, targets), (28, (("function", "update", -8),)))
        data = bytearray(code)
        # The linked instruction points to PC+8 with the zero displacement in the normalized body.
        span = dict(offset=0, size=len(code))
        target = 0x1000+pos+8
        for addresses, status in (({target}, "agree"), ({target+4}, "target-diff"),
                                  ({target, target+4}, "unresolved")):
            row = driver.compare_body(data, 0x1000, span, body, {"update": addresses})
            self.assertEqual(row["status"], status)

    def test_arm_register_profile_validation(self):
        from krlib.kernel_trial import register_flags
        self.assertEqual(register_flags({}), [])
        self.assertEqual(register_flags(dict(arm_csr_order=[7, 10])), ["-mllvm", "-arm-csr-order=7,10"])
        for order in ([], 7, [7, 7], ["7"], [True], [3], [12], [7, 9.0]):
            with self.assertRaises(ConfigError):
                register_flags(dict(arm_csr_order=order))

    def test_linked_registration(self):
        from krlib import linked
        buf = bytearray(24)
        label = "__initcall_sensor_init6"
        table = [(0, "t", "sensor_init"), (8, "D", "__initcall6_start"), (8, "d", "__initcall_prev6"),
                 (12, "d", label), (16, "t", "__initcall_next6"), (20, "D", "__initcall7_start")]

        def check(symbols=table):
            return linked.initcall(buf, 0x8000, symbols, dict(symbol=label, target="sensor_init"))

        self.assertEqual(check()["status"], "target-diff")
        struct.pack_into("<I", buf, 12, 0x8000)
        good = check()
        self.assertEqual(good["status"], "agree")
        self.assertEqual(good["index"], 1)
        self.assertEqual(good["following"], ["__initcall_next6"])
        self.assertEqual(check(table[:-1]+[(12, "D", "__initcall7_start")])["status"], "unresolved")
        struct.pack_into("<I", buf, 16, 0x8000)
        self.assertEqual(check()["status"], "ambiguous")
        for key, val in (("index", 2), ("previous", []), ("following", ["__initcall_other6"])):
            images = {side: dict(comparisons={}, initcall=dict(good)) for side in ("stock", "linked")}
            images["linked"]["initcall"][key] = val
            self.assertEqual(linked.differences(images, {}), ["initcall "+key+" differs"])

    def test_shared_initcall_different_bus(self):
        from krlib import link_audit
        table = [(0, "T", "__spi_register_driver"), (4, "T", "i2c_register_driver"),
                 (8, "t", "panel_init"), (12, "D", "__initcall_start"),
                 (12, "d", "__initcall_panel_init6"), (16, "D", "__initcall_end")]

        def run(branch, ptr=0x8008):
            return link_audit.registrations(struct.pack("<4I", 0, 0, branch, ptr), 0x8000, table)

        spi, i2c = run(0xebfffffc), run(0xeafffffd)
        self.assertEqual(link_audit.registration_changes(spi, i2c)["changed"],
                         {"panel_init": dict(stock=["__spi_register_driver"], linked=["i2c_register_driver"])})
        for invalid in (run(0xebfffffc, 0x8004), run(0xe3a00000), run(0xfafffffc)):
            self.assertFalse(invalid["calls"])

    def test_donor_comparison_requires_both_images(self):
        from krlib import link_audit
        a = dict(status="agree", size=8)
        b = dict(status="unresolved")
        source = {"a.c": dict(functions=dict(first=a, second=a, third=b))}
        target = {"a.c": dict(functions=dict(first=a, second=b, third=a))}
        result = link_audit.compare_imports(source, target, "functions")
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["matches"], [dict(source="a.c", symbol="first", size=8)])
        del target["a.c"]["functions"]["third"]
        with self.assertRaises(ConfigError):
            link_audit.compare_imports(source, target, "functions")

    def test_initcall_order_checks_sync_and_target(self):
        from krlib import link_audit
        buf = struct.pack("<4I", 0, 0, 0x8000, 0x8004)
        table = [(0, "t", "start"), (4, "t", "display"), (8, "D", "__initcall6_start"),
                 (8, "d", "__initcall_start6"), (12, "d", "__initcall_display6s"), (16, "D", "__initcall7_start")]
        calls = link_audit.device_initcalls(buf, 0x8000, table)
        self.assertEqual(link_audit.compare_order(calls, calls)["status"], "agree")
        moved = link_audit.device_initcalls(buf, 0x8000, table[:4]+[(12, "d", "__initcall_display6"), table[-1]])
        delta = link_audit.compare_order(calls, moved)
        self.assertEqual(delta["changes"][0]["stock_index"], 1)
        self.assertEqual(delta["changes"][0]["linked"], ["__initcall_display6"])
        broken = link_audit.device_initcalls(buf[:12]+buf[8:12], 0x8000, table)
        self.assertEqual(link_audit.compare_order(calls, broken)["status"], "unresolved")
        self.assertEqual(broken["unresolved"][0]["index"], 1)
        self.assertEqual(link_audit.device_initcalls(buf, 0x8000, table[:-1])["status"], "unresolved")

    def test_imported_tree_is_pinned(self):
        from krlib import linked
        from krlib.config import Donor
        repo = self.root/"extra"
        repo.mkdir()
        git(repo, "init", "-q")
        (repo/"driver.c").write_text("int brightness;\n")
        (repo/"LICENSE").write_text("test fixture\n")
        (repo/"alias.c").symlink_to("driver.c")
        git(repo, "add", ".")
        git(repo, "-c", "user.name=test", "-c", "user.email=test@example.org", "commit", "-qm", "fixture")
        rev = git(repo, "rev-parse", "HEAD")
        self.dev.donors.append(Donor(self.dev, dict(name="extra", rev=rev, path=str(repo))))
        item = dict(donor="extra", destination="drivers/chip", files=["driver.c", "LICENSE"])
        cfg = dict(source_tree=[item])
        meta, files = linked.import_sources(self.dev, cfg, self.dev.work)
        self.assertEqual(meta["drivers/chip"]["revision"], rev)
        self.assertEqual(set(files), {"drivers/chip/driver.c", "drivers/chip/LICENSE"})
        with self.assertRaises(ConfigError):
            linked.import_sources(self.dev, cfg, self.dev.work)
        for name in ("alias.c", "missing.c", "../driver.c"):
            with self.assertRaises(ConfigError):
                linked.import_sources(self.dev, dict(source_tree=[dict(item, files=[name], destination="new")]), self.dev.work)
        (repo/"driver.c").write_text("int changed;\n")
        with self.assertRaises(ConfigError):
            linked.import_sources(self.dev, dict(source_tree=[dict(item, destination="other")]), self.dev.work)

    def test_global_reference_flow(self):
        from krlib import link_audit
        table = [(0, "t", "set"), (16, "d", "record"), (32, "D", "value")]

        def refs(*words):
            buf = bytearray(36)
            struct.pack_into("<%dI" % len(words), buf, 0, *words)
            struct.pack_into("<I", buf, 16, 0x10020)
            result = link_audit.references(buf, 0x10000, table, ["value", "absent"])
            self.assertEqual(result["absent"]["status"], "missing")
            self.assertIn(dict(owner="record", offset=0, kind="pointer"), result["value"]["references"])
            return [r["kind"] for r in result["value"]["references"] if r["owner"] == "set"]

        low, high, write = 0xe3000020, 0xe3400001, 0xe5801000
        self.assertEqual(refs(low, high, write), ["write"])
        self.assertEqual(refs(low, high, 0xe5901000), ["read"])
        self.assertEqual(refs(low, 0xe3400002, write), [])
        for barrier in (0xe3a00000, 0xea000000, 0xeb000000):
            self.assertEqual(refs(low, barrier, high, write), [])
            self.assertEqual(refs(low, high, barrier, write), ["address"])

    def test_arm_calibration_guard(self):
        from krlib import calibration
        a, b = dict(status="agree"), dict(status="unresolved")
        c = dict(status="code-diff", saved_register_difference=dict(stock="r7", trial="r11"))
        ref = dict(symbol="one", baseline=a, candidate=a)
        gain = dict(symbol="two", baseline=c, candidate=a)
        self.assertEqual(calibration.summarize([ref, gain]),
                         {"compared": 2, "baseline": 1, "candidate": 2, "r11->r7": 1})
        self.assertEqual(calibration.semantics_summary([dict(ref, kernel=a), dict(gain, candidate=b, kernel=a)]),
                         {"compared": 2, "candidate": 1, "kernel": 2})
        with self.assertRaises(ConfigError):
            calibration.semantics_summary([dict(ref, kernel=b)])
        with self.assertRaises(ConfigError):
            calibration.semantics_summary([])
        for before, after in ((a, b), (a, c), (b, a)):
            with self.assertRaises(ConfigError):
                calibration.summarize([ref, dict(symbol="test", baseline=before, candidate=after)])
        (self.root/"driver.c").write_text("int sample(void) { return 7; }")
        for holdout in ("driver.c", "../driver.c", "not-present.c"):
            with self.assertRaises(ConfigError):
                list(calibration.inputs(self.root, dict(sources=["driver.c"], holdout=[holdout])))

    def test_save_restore_diagnostic_is_never_an_agreement(self):
        from krlib import driver
        data = struct.pack("<III", 0xe92d4080, 0xe1a00001, 0xe8bd8080)
        for mid, last, expected in ((0xe1a00001, 0xe8bd8800, True), (0xe1a00002, 0xe8bd8800, False),
                                    (0xe1a00001, 0xe8bd8100, False), (0xe1a00001, 0x18bd8800, False)):
            trial = struct.pack("<III", 0xe92d4800, mid, last)
            verdict = driver.compare_body(data, 0, dict(offset=0, size=12), (trial, {}), {})
            self.assertEqual(verdict["status"], "code-diff")
            self.assertEqual("saved_register_difference" in verdict, expected)
            if expected:
                self.assertEqual(verdict["saved_register_difference"],
                                 dict(stock="r7", trial="r11", save=0, restores=[8]))

    def test_absolute_arm_case_targets(self):
        from krlib import driver
        from krlib.elfmod import Module
        obj = self.root/"switch.o"
        source = """
.text
.arm
    bx lr
.type dispatch,%function
dispatch:
    ldr pc, [pc, r0, lsl #2]
    bx lr
    .word .Lfirst, .Lsecond
.Lfirst:
    mov r0, #1
.Lsecond:
    bx lr
.size dispatch, .-dispatch
"""
        subprocess.run(["clang", "--target=armv7-none-eabi", "-xassembler", "-c", "-", "-o", obj],
                       input=source.encode(), check=True)
        body = Module(obj, named_arm_calls=True).bodies()[".text", "dispatch"]
        span = dict(offset=4, size=24)
        data = bytearray(bytes(4)+body[0])
        for dst, status in ((0x1014, "agree"), (0x1018, "target-diff"), (0x1015, "target-diff")):
            struct.pack_into("<II", data, 12, dst, 0x1018)
            self.assertEqual(driver.compare_body(data, 0x1000, span, body, {})["status"], status)
        for offset in (8, 17, 24):
            invalid = body[0], {**body[1], (8, 2): (("in-function", offset),)}
            self.assertEqual(driver.compare_body(data, 0x1000, span, invalid, {})["status"], "unresolved")

    def test_stock_tables_require_exact_data_and_targets(self):
        from types import SimpleNamespace
        from krlib.kernel_trial import compare_tables
        meta = dict(driver="platform", match="of_ids", attribute="enable")
        entries = {(".data", 0, 0): ("platform", 92), (".text", 0, 16): ("probe", 12)}
        refs = {(0, 2): ((".text", 0, 16),)}
        module = SimpleNamespace(sections={".data": (bytes(92), refs)})
        addresses = {"platform": {0x1000}, "probe": {0x3000}}
        for dest, flag, status in ((0x3000, 0, "agree"), (0x3004, 0, "target-diff"), (0x3000, 1, "data-diff")):
            stock_data = struct.pack("<II", dest, flag)+bytes(84)
            result = compare_tables(module, entries, meta, stock_data, 0x1000, addresses)
            self.assertEqual(result["platform"]["status"], status)
            self.assertEqual(result["of_ids"]["status"], "unresolved")

    def test_kernel_replay_coverage_guard(self):
        from krlib import recover
        dest = self.root/"coverage.json"
        row = dict(status="sampled-equal", passed=9)
        report = dict(stock_sha256="stock", selection="group", comparison={}, functions={},
                      kernel_trial=dict(replay=dict(functions=dict(probe=row))))
        dest.write_text(json.dumps(report))
        recover.prevent_regression(dest, report)
        for status, count in (("sampled-equal", 8), ("different", 9), ("inconclusive", 10)):
            row.update(status=status, passed=count)
            with self.assertRaisesRegex(ConfigError, "probe"):
                recover.prevent_regression(dest, report)

    def test_recovery_and_replay(self):
        self.device.write_text(self.device.read_text()+'\n[drivers.widget]\nsymbols=["widget_exit", "other"]\n')
        self.dev.stock_kernel.parent.mkdir()
        self.dev.stock_kernel.write_bytes(zimage(symbol_image(registration=True)))
        self.cli("recover", "widget")
        path = self.dev.reports/"recovery/widget.json"
        result = json.loads(path.read_text())
        self.assertEqual(result["counts"], {"agree": 1, "unsupported": 1})
        self.assertEqual(result["repeated_builds"], 2)
        self.assertIn("platform_driver_unregister(&widget_driver)", path.with_suffix(".c").read_text())
        self.cli("recover", "widget", "--check")
        self.cli("recover", "widget", "--require-all", code=1)
        self.cli("recover", "--missing-from", self.dev.stock_kernel, "--require-all")
        obj = Path(result["directory"])/"candidate.o"
        obj.write_bytes(b"changed")
        self.cli("recover", "widget", "--check", code=1)
        self.assertEqual(obj.read_bytes(), b"changed")
        self.device.write_text(self.device.read_text()+'\n[recovery]\nsha256="bad"\n')
        self.assertIn("digest", self.cli("recover", "widget", code=1).stderr)

    def test_regression_keeps_previous_sources(self):
        self.device.write_text(self.device.read_text()+'\n[drivers.widget]\nsymbols=["widget_exit", "other"]\n')
        self.dev.stock_kernel.parent.mkdir()
        self.dev.stock_kernel.write_bytes(zimage(symbol_image(registration=True)))
        dev = Device(self.device)
        recover.recover(dev, "widget")
        files = list((dev.reports/"recovery").glob("widget.*"))
        original = [f.read_bytes() for f in files]
        with patch.object(recover, "infer", return_value=None), self.assertRaisesRegex(ConfigError, "widget_exit"):
            recover.recover(dev, "widget")
        with patch.object(recover.driver, "compare_body", return_value={"status": "code-diff"}), \
                self.assertRaisesRegex(ConfigError, "widget_exit"):
            recover.recover(dev, "widget")
        self.assertEqual(original, [f.read_bytes() for f in files])

    def test_text_only_anchors(self):
        data = bytearray(8192)
        # Three MOVW/MOVT pairs in the symbol expander point into the same image.
        for i, off in enumerate([0x150, 0x250, 0x350]):
            struct.pack_into("<II", data, 128+8*i, 0xe3000000 | off, 0xe34c0000)
        args = ([0xc0000080], ["tkallsyms_expand_symbol"], 0x150, 0x250, 0x350)
        self.assertEqual(builtins.text_only_origin(data, *args), 0xc0000000)
        data[128] ^= 1
        self.assertIsNone(builtins.text_only_origin(data, *args))

    def test_attribute_record_requires_valid_pointers(self):
        image_data = bytearray(64)
        image_data[32:38] = b"units\0"
        struct.pack_into("<4I", image_data, 0, 0x1020, 0o444, 0x1010, 0)
        symbols = [(16, "t", "sample_show")]
        self.assertIn("sample_show", recover.attributes(image_data, 0x1000, symbols))
        image_data[12] = 3
        self.assertFalse(recover.attributes(image_data, 0x1000, symbols))

    def test_capture_and_dt_table(self):
        blob = subprocess.run(["dtc", "-O", "dtb"], input=b'/dts-v1/; / { model="sensor"; };',
                              check=True, capture_output=True).stdout
        table = struct.pack(">16I", 0xd7b7ab1e, 64+len(blob), 32, 32, 1, 32, 2048, 0,
                            len(blob), 64, 6, 7, 0, 0, 0, 0)+blob
        with self.assertRaises(ConfigError):
            list(image.overlays(table[:-1]))
        with self.assertRaises(ConfigError):
            image.split(zimage()+blob[:-2])
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w") as z:
            z.writestr("boot.img", boot(zimage()+blob+blob))
            z.writestr("dtbo.img", table)
        header = bytearray(224)
        header[:4] = b"IM*H"
        struct.pack_into("<III", header, 16, len(header), 0, len(raw.getvalue()))
        header[156] = 1
        path = self.root/"archive"
        with tarfile.open(path, "w") as tar:
            entry = tarfile.TarInfo("ota.sig")
            entry.size = len(header)+len(raw.getvalue())
            tar.addfile(entry, io.BytesIO(header+raw.getvalue()))
        self.dev.raw["firmware"] = dict(member="ota.sig", partitions=[], sha256="wrong")
        with self.assertRaisesRegex(ConfigError, "SHA-256"):
            ota.capture(self.dev, path)
        del self.dev.raw["firmware"]["sha256"]
        report = json.loads(ota.capture(self.dev, path).read_text())
        self.assertEqual(report["overlays"][0]["rev"], 7)
        self.assertEqual([row["model"] for row in report["dtbs"]], ["sensor", "sensor"])
        self.cli("facts")
        self.assertEqual((self.dev.reports/"stock.config").read_bytes(), CONFIG)
        with self.assertRaisesRegex(ConfigError, "already exists"):
            ota.capture(self.dev, path)

    def test_partition_and_old_module_names(self):
        import brotli
        folder = self.root/"ext/lib/modules"
        folder.mkdir(parents=True)
        module = folder/"packaged.ko"
        source = b"""
        const char mi[] __attribute__((section(".modinfo"))) = "vermagic=4.9";
        struct { int state, next, prev; char name[60]; }
        __this_module __attribute__((section(".gnu.linkonce.this_module"))) = {0,0,0,"original"};
        """
        def compile_arm(src, path):
            subprocess.run(["clang", "--target=armv7-linux-gnueabi", "-xc", "-c", "-", "-o", path],
                           input=src, check=True)
        compile_arm(source, module)
        (folder/"alias.ko").symlink_to(module.name)
        raw = self.root/"ext.img"
        subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-d", self.root/"ext", raw, "8M"], check=True)
        n = raw.stat().st_size//4096
        with zipfile.ZipFile(io.BytesIO(), "w") as z:
            z.writestr("vendor.transfer.list", f"4\n{n+1}\n0\n0\nnew 4,1,{n},0,1\nzero 2,{n},{n+1}")
            data = raw.read_bytes()
            z.writestr("vendor.new.dat.br", brotli.compress(data[4096:]+data[:4096], quality=2))
            ota.partition(z, "vendor", self.root/"out.img")
        result = ota.modules(self.root/"out.img", self.dev.stock/"vendor")
        self.assertEqual(result, dict(filesystem="ext", modules=1, symlinks_skipped=["lib/modules/alias.ko"]))
        rows, _, _ = stock.inventory(self.dev)
        self.assertEqual(rows[0]["stem"], "original")
        self.assertEqual(plan.inventory(self.dev)["original"]["files"], ["vendor/lib/modules/packaged.ko"])
        trial = self.root/"other.ko"
        compile_arm(source.replace(b"original", b"other"), trial)
        self.assertEqual(compare(module, trial)["status"], "meta-diff")

    def test_private_kbuild_round_trip(self):
        # The test Makefile compiles a real ARM function into a small synthetic Image.
        # Only a change to the editable source should recover the reference span.
        donor = self.root/"donor"
        donor.mkdir()
        (donor/"sensor.c").write_text("int sensor_read(void) {return 3;}\n")
        (donor/"template").write_bytes(symbol_image())
        (donor/"Makefile").write_text("""olddefconfig:
\tgrep -q CONFIG_SENSOR=y $(O)/.config
Image:
\tclang --target=armv7-none-eabi -O2 -c sensor.c -o $(O)/sensor.o
\tllvm-objcopy -O binary -j .text $(O)/sensor.o $(O)/sensor.bin
\tcp template $(O)/Image
\tdd if=$(O)/sensor.bin of=$(O)/Image bs=1 seek=8 conv=notrunc
""")
        with patch.dict(os.environ, GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.invalid",
                        GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.invalid"):
            git(donor, "init", "-q", "-b", "main")
            git(donor, "add", ".")
            git(donor, "commit", "-qm", "seed")
        self.device.write_text(self.device.read_text()+f'''
[[workspace]]
name="old"
[[workspace.project]]
name="base"
role="base"
path="{donor}"
rev="{git(donor, 'rev-parse', 'HEAD')}"
[native]
kernel="common"
backend="kbuild"
defconfig="olddefconfig"
stock_config=true
compare_kernel="out/kernel/Image"
goals=["Image", "modules"]
outputs=[]
[builtins]
symbols=["sensor_read"]
''')
        self.dev.stock_kernel.parent.mkdir()
        subprocess.run(["clang", "--target=armv7-none-eabi", "-O2", "-xc", "-c", "-", "-o", self.root/"ref.o"],
                       input=b"int sensor_read(void) {return 7;}", check=True)
        subprocess.run(["llvm-objcopy", "-O", "binary", "-j", ".text", self.root/"ref.o", self.root/"ref"], check=True)
        code = (self.root/"ref").read_bytes()
        self.assertEqual(len(code), 8)
        self.dev.stock_kernel.write_bytes(zimage(symbol_image()[:8]+code+symbol_image()[16:]))
        def trial():
            self.cli("native", "old", "--builtins")
            return json.loads((self.dev.reports/"native.json").read_text())
        self.assertEqual(trial()["builtins"]["counts"], {"different": 1})
        self.cli("builtins", "--only", "sensor_read", "--donor", "base")
        refs = stock.read(self.dev.reports/"builtins.tsv")[0]["source_references"]
        self.assertEqual(refs, "base:sensor.c:1")
        self.cli("builtin-edit", "base", "sensor.c")
        private = self.root/"builtins/base/tree/sensor.c"
        private.write_text("int sensor_read(void) {return 7;}\n")
        result = trial()
        self.assertEqual(result["builtins"]["counts"], {"identical": 1})
        self.assertEqual(result["kernel"]["status"], "match")
        self.assertFalse(any(result["config_delta"].values()))
        self.assertEqual(git(donor, "status", "--porcelain"), "")
        self.device.write_text(self.device.read_text().replace('["Image", "modules"]', '["Image"]')+
                               "integrate=true\n")
        with patch.dict(os.environ, GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.invalid",
                        GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.invalid"):
            self.cli("assemble", "--commit")
            self.cli("manifest", "--commit")
        self.cli("release-check", "--require-match")
        config = self.root/"other.config"
        config.write_bytes(CONFIG+b"CONFIG_CHANGED=y\n")
        self.device.write_text(self.device.read_text().replace("[stock]", f'[stock]\nconfig="{config}"'))
        self.dev.stock_kernel.write_bytes(zimage(symbol_image()))
        result = self.cli("release-check", "--require-match", code=1)
        self.assertIn("kernel comparison differs", result.stderr)
        self.cli("builtin-edit", "base", "../sensor.c", code=1)
        self.cli("builtin-edit", "base", "--new", "drivers/new.c")
        self.assertTrue((private.parent/"drivers/new.c").is_file())
        (private.parent.parent/"revision").write_text("wrong")
        self.cli("native", "old", "--builtins", code=1)

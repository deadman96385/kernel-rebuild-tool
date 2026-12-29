"""Narrow tests for data placement and the residual work list."""
import json
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_delta, corpus_owners, module_incremental, scout_remaining as work, scout_sections as sc
from krlib import scout_assembly
from krlib.config import ConfigError


class SectionTests(unittest.TestCase):
    def test_warning_witness_needs_independent_body_and_matching_flag(self):
        def caller(name, offset, key=0, code=None):
            span = dict(offset=offset, size=8, sha256=code or name)
            return dict(symbol=name, references=[(".data.unlikely", 0, key)], input=span,
                        stock=span, linked=span)
        first = caller("read", 0)
        other = caller("write", 8)
        self.assertEqual([n for n, _ in sc.warning_groups([first, other])], ["read", "write"])
        self.assertFalse(list(sc.warning_groups([first])))
        for wrong in (caller("read", 8), caller("write", 4), caller("write", 8, key=1),
                      caller("write", 8, code="read"), dict(other, linked=first["linked"])):
            self.assertFalse(list(sc.warning_groups([first, wrong])))

    def test_warning_section_is_zero_and_fully_anchored(self):
        section = ".data.unlikely"
        key = section, 0, 0
        label = "helper.__warned"
        claims = corpus_owners.Claims()
        claims.files["a.c"] = 1
        claims[key] = ("a.c", label, 1)
        table = [(0, "d", "start"), (1, "d", label), (2, "d", label), (3, "d", "stop"), (4, "d", "end")]
        images = [sc.cp.Image(bytearray(8), (origin, table)) for origin in (1024, 2048)]
        layout = corpus_owners.Layout()
        layout.files["a.c"] = 1
        layout.owners["a.c", label].append((".data", 2049, 1))
        for (pos, _, n), (end, _, following) in zip(table, table[1:]):
            layout[".data", 2048+pos] = (n, 1, 2048+end, following, 1)
            layout.previous[".data", 2048+end] = 2048+pos
        region = dict(output=".data", linked_type="d", stock=(1024, 1032), linked=(2048, 2056))
        def prove(raw, warnings=True):
            module = SimpleNamespace(sections={section: (raw, {})})
            return sc.placement("a.c", "read", section, module, {key: (label, 1)}, claims,
                                images, {section: region}, layout, {}, warnings=warnings)
        self.assertEqual(prove(bytes(1))["stock"]["offset"], 1)
        self.assertIsNone(prove(bytes(1), False))
        self.assertIsNone(prove(bytes([1])))
        images[1].data[2] = 1
        self.assertIsNone(prove(bytes(1)))

    def test_assembly_name_needs_common_origin(self):
        row = dict(symbol="entry", aliases="", offset="20", size="8", status="open")
        site = ("arch/sample.S", ".text", 12, 8, "STT_FUNC", "hash")
        record = {"entry": [site]}
        hit = scout_assembly.classify(row, [record, record])
        self.assertEqual(hit["classification"], "same-sized assembly function")
        self.assertIsNone(scout_assembly.classify(row, [record, {"entry": [site, site]}]))
        other = {"entry": [(*site[:-1], "different")]}
        self.assertIsNone(scout_assembly.classify(row, [record, other]))
        row["aliases"] = "entry_alias"
        self.assertEqual(scout_assembly.classify(row, [record, record])["classification"], "alias or repeated name")

    def test_callback_and_caller_must_move_together(self):
        def signature(caller, callback, stock=2048):
            details = {"callback_entry": json.dumps(dict(stock=stock, linked=callback, owner="sound.c"))}
            row = dict(linked=dict(offset=caller), sections={}, locals=[((".text", 0, 4), "close", details)])
            return sc.signature(dict(matches={"setup": row}))
        self.assertEqual(signature(100, 1100), signature(220, 1220))
        self.assertNotEqual(signature(100, 1100), signature(220, 1224))
        self.assertNotEqual(signature(100, 1100), signature(220, 1220, 2049))

    def test_composite_order_is_unique_and_local(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp).resolve()
            index = src/".tmp_versions"/"test.mod"
            index.parent.mkdir()
            paths = [src/"second.o", src/"first.o"]
            for obj in paths:
                obj.touch()
                obj.with_suffix(".c").touch()
            def read(items):
                index.write_text(str(src/"test.ko")+"\n"+" ".join(map(str, items))+"\n")
                return module_incremental.objects(src, "test")
            self.assertEqual(read(paths), paths)
            for extra in [paths[0], src.parent/"outside.o", src/"first.c"]:
                with self.assertRaises(ConfigError):
                    read(paths+[extra])

    def test_all_bytes_and_targets(self):
        image = SimpleNamespace(origin=1024, addresses={"target": {1032}})
        raw = bytes(8)+b"abcd"
        refs = {(0, 2): ((".data", 0, 4),), (4, 2): (("external", "target", 0),)}
        data = struct.pack("<II", 1028, 1032)+b"abcd"
        def check(blob):
            return sc.compare_bytes(blob, 1024, raw, refs, {}, ".data", image)
        self.assertEqual(check(data), [(0, 1028), (4, 1032)])
        for i in range(len(data)):
            bad = bytearray(data)
            bad[i] ^= 1
            self.assertIsNone(check(bad))
        image.addresses["target"].add(1056)
        self.assertIsNone(check(data))

    def test_repeated_zero_scalars_require_both_anchors(self):
        layout = corpus_owners.Layout()
        table = [(0, "d", "prior"), (4, "d", "flag"), (8, "d", "flag"), (12, "d", "next"), (13, "d", "end")]
        images = [sc.cp.Image(bytearray(20), (base, table)) for base in (1024, 2048)]
        for (pos, _, n), (end, _, following) in zip(table, table[1:]):
            layout[".data", 2048+pos] = (n, 1, 2048+end, following, 1)
            layout.previous[".data", 2048+end] = 2048+pos
        info = dict(output=".data", stock=(1024, 1040), linked=(2048, 2064))
        records = layout.owners["provider.c", "flag"]
        records.append((".data", 2052, 1))
        def prove():
            return sc.zero_interval([(0, "flag", 1, "provider.c")], images, layout, info, 1)
        self.assertEqual(prove()["stock"], 1028)
        records.append((".data", 2056, 1))
        self.assertIsNone(prove())
        records.pop()
        images[0].data[7] = 1
        self.assertIsNone(prove())
        images[0].data[7] = 0
        images[0].addresses["next"] = {1037}
        self.assertIsNone(prove())

    def test_anonymous_table_rejects_second_occurrence(self):
        raw = bytes(range(24))
        images = [sc.cp.Image(bytearray(4)+raw+bytearray(24), (0, [])) for _ in range(2)]
        keys = {(".rodata", 0, i): (f".Ltable{i}", 12) for i in (0, 12)}
        claims = corpus_owners.Claims()
        claims.files["sample.c"] = 1
        claims.update({k: ("sample.c", *v) for k, v in keys.items()})
        region = dict(output=".rodata", stock=(0, 52), linked=(0, 52), linked_type="r")
        def prove():
            module = SimpleNamespace(sections={".rodata": (raw, {})})
            return sc.placement("sample.c", "caller", ".rodata", module, keys, claims, images,
                                {".rodata": region}, corpus_owners.Layout(), {})
        self.assertEqual(prove()["stock"]["offset"], 4)
        images[1].data[28:] = raw
        self.assertIsNone(prove())

    def test_residual_list_preserves_holds_and_modules(self):
        def item(i, section, scope="builtin"):
            return dict(scope=scope, section=section, offset=str(i), size="4", image="sample",
                        aliases="", status="open", symbol=f"fn{i}", source="file.c", donor="same-size",
                        object_status="code-diff/agree")
        data = [item(0, "likely-init-data"), item(4, "kallsyms"), item(8, "kallsyms"),
                item(4, ".text", "module")]
        rows = {tuple(r[k] for k in corpus_delta.IDENTITY[:4]): r for r in data}
        queue = [dict(data[1], review="candidate", prior="open"),
                 dict(data[2], review="export hold", prior="open")]
        counts, remaining = work.partition(rows, queue, 1)
        self.assertEqual(counts["investigate"], 2)
        self.assertEqual([r["reason"] for r in remaining], ["export hold", "code-diff"])
        with self.assertRaises(ConfigError):
            work.partition(rows, queue+queue, 1)
        queue[0]["symbol"] = "other"
        with self.assertRaises(ConfigError):
            work.partition(rows, queue, 1)

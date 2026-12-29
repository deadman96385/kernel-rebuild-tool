"""The offline explorer must preserve and reconcile the profiler's counts."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import corpus_view
from krlib.config import ConfigError


class Explorer(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.base = Path(work.name)
        self.summary = dict(run="example",
                            overall=dict(total=2, verified=1, remaining=1, status={"open": 1, "object-verified": 1}),
                            builtin=dict(total=1, verified=1, remaining=0, status={"object-verified": 1}),
                            module=dict(total=1, verified=0, remaining=1, status={"open": 1}))
        self.table = self.base/"functions.tsv"
        self.table.write_text("scope\timage\tsection\toffset\tsize\tsymbol\taliases\tstatus\tdonor\tobject_status\tsource\tevidence\tarea\n"
                              "builtin\tImage\t.text\t20\t4\tread\talias\tobject-verified\tidentical\tagree\ta.c\ttest\ta\n"
                              "module\tusb.ko\t.text\t0\t12\t</script>\t\topen\tno-candidate\t\t\t\tmodule/usb.ko\n")
        self.save()

    def save(self):
        (self.base/"summary.json").write_text(json.dumps(self.summary))

    def test_no_markup_from_data_and_exact_replay(self):
        path = corpus_view.write(self.base, "Device", "example")
        html = path.read_text(encoding="utf-8")
        self.assertEqual(html.count("</script>"), 2)
        self.assertIn(r"\u003c/script>", html)
        self.assertEqual(path, corpus_view.write(self.base, "Device", "example", check=True))
        path.write_text("stale")
        with self.assertRaises(ConfigError):
            corpus_view.write(self.base, "Device", "example", check=True)
        self.assertEqual(path.read_text(), "stale")

    def test_scopes_must_reconcile(self):
        self.summary["module"]["verified"] = 1
        self.save()
        with self.assertRaises(ConfigError):
            corpus_view.write(self.base, "Device", "example")

    def test_controls_must_reconcile(self):
        self.summary["linked_controls"] = [dict(run="second", added=1)]
        for key in ("overall", "builtin"):
            counts = self.summary[key]["status"]
            counts["linked-verified"] = counts.pop("object-verified")
        self.save()
        header, kernel, module = self.table.read_text().splitlines()
        kernel = kernel.replace("object-verified", "linked-verified").replace("test", "second/kbuild")
        valid = f"{header}\tlinked_gain\n{kernel}\tsecond\n{module}\t\n"
        self.table.write_text(valid)
        corpus_view.write(self.base, "Device", "example")
        for invalid in (valid.replace("second/kbuild", "another/kbuild"), valid.replace("\tsecond\n", "\t\n"),
                        valid.replace("\tsecond\n", "\t\n").rstrip()+"\tsecond\n"):
            self.table.write_text(invalid)
            with self.assertRaises(ConfigError):
                corpus_view.write(self.base, "Device", "example")

    def test_malformed_rows(self):
        self.table.write_text(self.table.read_text()+"builtin\tImage\n")
        with self.assertRaises(ConfigError):
            corpus_view.write(self.base, "Device", "example")

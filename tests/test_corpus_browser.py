"""Optional browser replay of a local profile. Only needs the generated reports."""
import csv
from collections import Counter
import json
import os
from pathlib import Path
import unittest


@unittest.skipUnless(os.getenv("KR_CORPUS_HTML"), "set KR_CORPUS_HTML to a local index.html")
class Browser(unittest.TestCase):
    def test_ranked_comparisons(self):
        from playwright.sync_api import sync_playwright
        path = Path(os.environ["KR_CORPUS_HTML"]).resolve()
        summary = json.loads((path.parent/"summary.json").read_bytes())
        with (path.parent/"functions.tsv").open(encoding="utf-8", newline="") as stream:
            rows = list(csv.DictReader(stream, delimiter="\t"))
        groups = Counter((r["image"], r["area"], r["source"], r["object_status"]) for r in rows
                         if r["source"] and r["object_status"] and not r["status"].endswith("-verified"))
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=os.getenv("KR_CHROME"), headless=True)
            page = browser.new_page(viewport={"width": 1360, "height": 965})
            errors = []
            page.on("pageerror", lambda err: errors.append(str(err)))
            page.goto(path.as_uri())
            loc = page.locator
            for key in ("total", "verified", "remaining"):
                self.assertEqual(loc("#"+key).inner_text(), f"{summary['overall'][key]:,}")
            metadata = [r for r in rows if r["section"] == "likely-init-data"]
            eligible = len(rows)-len(metadata)
            if eligible and metadata and all(r["scope"] == "builtin" and not r["status"].endswith("-verified")
                                             for r in metadata):
                count = summary["overall"]["verified"]
                estimate = loc("#estimated").inner_text()
                self.assertIn(f"{count/eligible:.2%}", estimate)
                self.assertIn(f"{count:,} of {eligible:,} verified", estimate)
                self.assertIn(f"{eligible-count:,} remaining", estimate)
            else:
                self.assertTrue(loc("#estimated").is_hidden())
            split = sum(summary.get("branch_trials", {}).values())
            if split:
                loc("#branchMatches .pick").click()
                self.assertEqual(loc("#count").inner_text().split()[0], f"{split:,}")
                self.assertEqual(loc("#status").input_value(), "verified")
                loc("#reset").click()
            for idx, proof in enumerate(("kbuild-repeated", "kbuild-nested")):
                count = sum(any(m.split("/")[-1] == proof for m in r["evidence"].split("|")) for r in rows)
                if count:
                    loc("#linkedProofs .pick").nth(idx).click()
                    self.assertEqual(loc("#count").inner_text().split()[0], f"{count:,}")
                    loc("#reset").click()
            first = [r for r in rows if r["status"] == "open" and r["section"] != "likely-init-data"]
            verified, opened = Counter(), Counter()
            for r in rows:
                pair = (r["image"], r["source"])
                if r["status"].endswith("-verified"):
                    verified[pair] += 1
                else:
                    opened[pair] += 1
            singles = {(r["image"], r["source"]): r for r in first if r["source"]
                       and verified[r["image"], r["source"]] and opened[r["image"], r["source"]] == 1}
            for i, expected in ((0, len(first)), (1, sum(not r["source"] for r in first)), (3, len(singles))):
                loc("#triage .pick").nth(i).click()
                self.assertEqual(loc("#count").inner_text().split()[0], f"{expected:,}")
                loc("#reset").click()
            loc("#triage .pick").nth(2).click()
            self.assertEqual(loc("#areaRows tr").count(), len(singles))
            for i, n in enumerate(sorted((verified[pair] for pair in singles), reverse=True)[:5]):
                loc("#areaRows .pick").nth(i).click()
                pair = (loc("#image").input_value(), loc("#source").input_value())
                self.assertEqual(verified[pair], n)
                self.assertEqual(loc("#count").inner_text().split()[0], "1")
                self.assertIn(singles[pair]["symbol"], loc("#rows").inner_text())
                loc("#reset").click()
            generated = [r for r in rows if r["scope"] == "builtin" and r["status"].endswith("-verified")
                         and any(e.startswith("recovery/") and e.endswith("/kernel")
                                 for e in r["evidence"].split("|"))]
            for i, subset in enumerate((generated, [r for r in generated if r["donor"] == "absent"])):
                if subset:
                    loc("#generated .pick").nth(i).click()
                    self.assertEqual(loc("#count").inner_text().split()[0], f"{len(subset):,}")
                    self.assertEqual(loc("#status").input_value(), "verified")
                    loc("#reset").click()
            builtins = [r for r in rows if r["scope"] == "builtin" and r["status"].endswith("-verified")]
            i = 0
            for focus, n in (("absentVerified", sum(r["donor"] == "absent" for r in builtins)),
                             ("editedVerified", sum(any(e.startswith(("source-revisions/", "overlays/"))
                                                        for e in r["evidence"].split("|")) for r in builtins))):
                if n:
                    loc("#revised .pick").nth(i).click()
                    self.assertEqual(loc("#focus").input_value(), focus)
                    self.assertEqual(loc("#status").input_value(), "verified")
                    i += 1
                    self.assertEqual(loc("#count").inner_text().split()[0], f"{n:,}")
                    loc("#reset").click()
            for i, control in enumerate(summary.get("linked_controls", [])):
                loc("#controls .pick").nth(i).click()
                self.assertEqual(loc("#count").inner_text().split()[0], f"{control['added']:,}")
            if summary.get("callback_targets"):
                loc("#pointers .pick").click()
                self.assertEqual(loc("#count").inner_text().split()[0], f"{summary['open_callbacks']:,}")
                loc("#status").select_option("")
                self.assertEqual(loc("#count").inner_text().split()[0], f"{summary['callback_targets']:,}")
                loc("#rows details summary").first.click()
                self.assertIn("referenced by", loc("#rows").inner_text())
                loc("#reset").click()
            if summary.get("module_private_bodies"):
                with (path.parent/"module-callbacks.tsv").open(encoding="utf-8") as stream:
                    targets = {(r["image"], r["target_section"], r["target_offset"]): r["target_status"]
                               for r in csv.DictReader(stream, delimiter="\t")}
                loc("#modulePointers .pick").click()
                opened = sum(not s.endswith("-verified") for s in targets.values())
                self.assertEqual(loc("#count").inner_text().split()[0], f"{opened:,}")
                loc("#status").select_option("")
                self.assertEqual(loc("#count").inner_text().split()[0], f"{len(targets):,}")
                loc("#rows details summary").first.click()
                self.assertIn("module tables", loc("#rows").inner_text())
                loc("#privateNames .pick").click()
                loc("#status").select_option("verified")
                self.assertEqual(loc("#count").inner_text().split()[0], f"{summary['module_private_bodies']:,}")
                loc("#rows details summary").first.click()
                self.assertIn("private symbol", loc("#rows").inner_text())
                loc("#reset").click()
            loc("#rank").select_option("patterns")
            self.assertEqual(loc("#areaRows tr").count(), len(groups))
            for i, (_, n) in enumerate(groups.most_common(5)):
                loc("#areaRows .pick").nth(i).click()
                keys = ("image", "area", "source", "comparison")
                selected = tuple(loc("#"+k).input_value() for k in keys)
                self.assertEqual(groups[selected], n)
                self.assertEqual(loc("#count").inner_text().split()[0], f"{n:,}")
                loc("#reset").click()
                self.assertFalse(any(loc("#"+k).input_value() for k in keys))
            for width in (320, 390, 900, 1600):
                page.set_viewport_size({"width": width, "height": 850})
                self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), width)
            self.assertFalse(errors)
            browser.close()

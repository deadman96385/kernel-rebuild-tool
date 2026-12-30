"""Offline release regression tests. Every source and checkout lives in a temporary folder."""
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import assembly, build, native, recipes, release, workspace
from krlib.config import ConfigError, Device, git, tomllib
from krlib.plan import Plan


class Workspace(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.config = self.root/"device.toml"
        self.src = self.root/"source"
        self.src.mkdir()
        env = patch.dict(os.environ, GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.invalid",
                         GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.invalid")
        env.start()
        self.addCleanup(env.stop)
        git(self.src, "init", "-q", "-b", "main")
        self.pkg = self.src/"drivers/sensor"
        self.pkg.mkdir(parents=True)
        (self.pkg/"Makefile").write_text("obj-m += sensor.o\n")
        (self.pkg/"sensor.c").write_text("int before;\n")
        (self.pkg/"shared.h").write_text("/* shared */\n")
        (self.src/"Makefile").write_text("defconfig:\n\tmkdir -p $(O)\nimage:\n\techo ok > $(O)/Image\n")
        self.pin()

    def pin(self):
        git(self.src, "add", "-A")
        git(self.src, "commit", "-qm", "seed")
        self.rev = git(self.src, "rev-parse", "HEAD")
        self.text = f'''name="example"
work="{self.root}/work"
[stock]
modules="stock"
[base]
src="{self.src}"
arch="arm"
out="out"
[vars]
kernel_version="4.19"
[[workspace]]
name="legacy"
profile="mediatek-legacy"
[[workspace.project]]
name="board"
path="{self.src}"
role="base"
rev="{self.rev}"
[release]
workspace="legacy"
kernel_only=true
'''
        self.device()

    def device(self, extra=""):
        self.config.write_text(self.text+extra)
        self.dev = Device(self.config)
        self.dev.work.mkdir(exist_ok=True)
        self.r = recipes.Recipe("sensor", "board", "drivers/sensor", ["sensor.c"], "kbuild")
        return self.dev

    def adopt(self, changes=""):
        self.dev.modules.mkdir(exist_ok=True)
        text = build.recipe_text(self.r, "sensor.patch" if changes else "", "0", dev=self.dev)
        (self.dev.modules/"sensor.toml").write_text(text)
        if changes:
            (self.dev.modules/"sensor.patch").write_text(changes)
        return tomllib.loads(text)

    def cli(self, *args):
        run = subprocess.run([sys.executable, Path(__file__).resolve().parents[1]/"kr.py",
                              "-d", self.config, *args], text=True, capture_output=True)
        self.assertEqual(run.returncode, 0, run.stderr)

    def test_cli_clean_build(self):
        self.device('''[native]
backend="kbuild"
kernel="kernel-4.19"
defconfig="defconfig"
goals=["image"]
outputs=[]
[native.artifacts]
"out/kernel/Image"="present"
''')
        for cmd in ("layout", "placement", "dependencies"):
            self.cli(cmd)
        self.cli("native", "legacy")
        self.cli("assemble", "--dry-run")
        self.assertFalse(assembly.output(self.dev).exists())
        self.cli("assemble")
        self.cli("manifest", "--commit")
        offline = self.src.with_name("offline")
        self.src.rename(offline)
        try:
            self.cli("release-check", "--audit-only")
            self.cli("release-check")
        finally:
            offline.rename(self.src)
        self.assertIn('"build": "completed"', (self.dev.reports/"release-check.json").read_text())
        self.assertFalse((self.src/"out").exists())
        self.assertEqual(git(self.src, "status", "--porcelain"), "")

    def test_adopt_transfer_preserves_package(self):
        self.device('''[[release.project]]
name="device"
mount="kernel-4.19"
role="base"
''')
        meta = self.adopt("--- orig/sensor.c\n+++ tree/sensor.c\n@@ -1 +1 @@\n-int before;\n+int after;\n")
        self.assertEqual(meta["origin"]["revision"], self.rev)
        self.assertEqual(meta["destination"]["directory"], "drivers/sensor")
        assembly.assemble(Plan(self.dev), commit=True)
        repo = assembly.output(self.dev)/"device"
        self.assertTrue((repo/"drivers/sensor/shared.h").is_file())
        self.assertTrue((repo/"drivers/sensor/Makefile").is_file())
        self.assertEqual((repo/"drivers/sensor/sensor.c").read_text(), "int after;\n")
        self.assertEqual((self.pkg/"sensor.c").read_text(), "int before;\n")
        self.assertEqual(git(repo, "rev-parse", "--is-shallow-repository"), "false")
        with self.assertRaises(ConfigError):
            assembly.assemble(Plan(self.dev))

    def test_manifest_includes_and_links(self):
        (self.root/"default.xml").write_text('<manifest><include name="projects.xml"/></manifest>')
        sub = self.root/"projects.xml"
        sub.write_text(f'<manifest><project name="board" revision="{self.rev}" path="source">'
                       '<linkfile src="." dest="kernel-4.19"/></project></manifest>')
        self.text = self.text.split("[[workspace.project]]")[0] + f'''root="{self.root}"
manifest="{self.root}/default.xml"
[release]
workspace="legacy"
kernel_only=true
'''
        self.device()
        assembly.assemble(Plan(self.dev))
        assembly.write_manifest(self.dev)
        dest = self.root/"check"
        assembly.restore(self.dev, dest)
        self.assertEqual((dest/"kernel-4.19").resolve(), dest/"source")
        sub.write_text('<manifest><include name="default.xml"/></manifest>')
        with self.assertRaises(ConfigError):
            self.device()

    def test_unresolved_and_declared_providers(self):
        inv = {"sensor": dict(files=[], depends={"external"})}
        with patch("krlib.plan.inventory", return_value=inv):
            with self.assertRaisesRegex(ConfigError, "missing provider"):
                Plan(self.dev).require()
            self.device('[release.owners]\nexternal="board"\n')
            Plan(self.dev).require()

    def test_legacy_recipe(self):
        raw = dict(stem="sensor", donor="board", directory="drivers/sensor", method="kbuild",
                   sources=["sensor.c"], flags=[])
        self.assertEqual(build.load_recipe(raw), self.r)

    def test_dtbs_only_selects_native_targets(self):
        cfg = dict(backend="kbuild", kernel="kernel-4.18", defconfig="defconfig",
                   goals=["Image", "mediatek/mt8173-evb.dtb", "board.dtbo"],
                   external=["vendor"], make=["HOSTCFLAGS=-fcommon"])
        steps = list(native.commands(self.root, native.trees_only(cfg), "arm64", 2))
        self.assertEqual(len(steps), 2)
        self.assertEqual(steps[0][1][-1], "defconfig")
        self.assertEqual(steps[1][1][-3:], ["HOSTCFLAGS=-fcommon", *cfg["goals"][1:]])
        self.assertEqual(cfg["external"], ["vendor"])
        self.assertEqual(native.trees_only(dict(cfg, goals=["zImage"]))["goals"], ["dtbs"])
        with self.assertRaises(ConfigError):
            native.trees_only(dict(backend="kleaf"))
        for goal in ("../board.dtb", "/board.dtb", "-Cboard.dtb", "foo/.git/b.dtb",
                     "dir//x.dtb", "dir/other", "board;rm.dtb"):
            with self.subTest(goal=goal), self.assertRaises(ConfigError):
                list(native.commands(self.root, dict(cfg, goals=[goal]), "arm64", 2))

    def test_dtbs_empty_corrupt_or_missing(self):
        cfg = dict(backend="kbuild", goals=["dtbs"])
        with self.assertRaisesRegex(ConfigError, "no device trees"):
            native.tree_outputs(self.root, cfg, "arm")
        path = self.root/"out/kernel/arch/arm/boot/dts/board.dtb"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"invalid")
        with self.assertRaisesRegex(ConfigError, "invalid device tree"):
            native.tree_outputs(self.root, cfg, "arm")
        with self.assertRaisesRegex(ConfigError, "missing"):
            native.tree_outputs(self.root, dict(cfg, goals=["missing.dtb"]), "arm")
        with self.assertRaisesRegex(ConfigError, "declared"):
            native.tree_outputs(self.root, dict(cfg, artifacts={
                "out/kernel/arch/arm/boot/dts/other.dtb": "present"}), "arm")

    def test_dtbs_release_without_explicit_hash(self):
        import json
        (self.src/"board.dts").write_text('/dts-v1/;\n/ { compatible = "test,board"; };\n')
        (self.src/"Makefile").write_text(
            "dts = $(O)/arch/$(ARCH)/boot/dts/vendor\n"
            "defconfig:\n\tmkdir -p $(dts)\n"
            "dtbs:\n\tdtc -I dts -O dtb -o $(dts)/board.dtb board.dts\n")
        self.pin()
        self.device('''[native]
backend = "kbuild"
kernel = "kernel-4.19"
defconfig = "defconfig"
goals = ["dtbs"]
outputs = []
''')
        self.cli("assemble")
        self.cli("manifest", "--commit")
        self.cli("release-check")
        result = json.loads((self.dev.reports/"release-check.json").read_text())
        self.assertEqual(result["artifacts"], result["device_trees"])
        self.assertIn("out/kernel/arch/arm/boot/dts/vendor/board.dtb", result["artifacts"])

    def test_dtbs_only_cli_preserves_validated_tree(self):
        import json
        (self.src/"board.dts").write_text('/dts-v1/;\n/ { compatible = "test,board"; };\n')
        (self.src/"Makefile").write_text(
            "dts = $(O)/arch/$(ARCH)/boot/dts\n"
            "defconfig:\n\tmkdir -p $(dts)\n"
            "board.dtb:\n\tdtc -I dts -O dtb -o $(dts)/$@ board.dts\n")
        self.pin()
        cfg = '''[native]
backend = "kbuild"
kernel = "kernel-4.19"
defconfig = "defconfig"
goals = ["zImage", "board.dtb"]
external = ["missing-driver"]
[native.artifacts]
"out/kernel/arch/arm/boot/dts/board.dtb" = "present"
'''
        self.device(cfg)
        self.cli("native", "legacy", "--dtbs-only")
        report = self.dev.reports/"dtbs.json"
        result = json.loads(report.read_text())
        rel = "out/kernel/arch/arm/boot/dts/board.dtb"
        path = Path(result["directory"])/rel
        self.assertEqual(result["artifacts"], {rel: build.digest(path)})
        self.assertEqual(git(self.src, "status", "--porcelain"), "")
        self.device(cfg.replace("present", "0"*64))
        run = subprocess.run([sys.executable, Path(__file__).resolve().parents[1]/"kr.py",
                              "-d", self.config, "native", "legacy", "--dtbs-only"],
                             text=True, capture_output=True)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("digest mismatch", run.stderr)
        self.assertEqual(json.loads(report.read_text())["build"], "incomplete")
        self.assertTrue(path.is_file())

    def test_native_output_conflict(self):
        (self.src/"list.bzl").write_text('MODULES = ["sensor.ko"]\n')
        self.pin()
        self.device('''[release.owners]
sensor="other"
[[release.outputs]]
variable="MODULES"
file="list.bzl"
donor="board"
project="board"
''')
        with self.assertRaises(ConfigError):
            Plan(self.dev).require()

    def test_dtbo_rules_are_source_but_overlay_images_are_outputs(self):
        rules = self.src/"scripts/Makefile.dtbo"
        rules.parent.mkdir()
        rules.write_text("$(obj)/%.dtbo: $(src)/%.dts FORCE\n")
        self.pin()
        assembly.audit(self.dev, "board", self.src)
        for data in (b"\xd0\x0d\xfe\xed", b"%.dtbo:\x00", b"unknown", b"%.dtbo: /home/a/files/x"):
            rules.write_bytes(data)
            with self.assertRaises(ConfigError):
                assembly.audit(self.dev, "board", self.src)

    def test_shipped_inputs_need_digest(self):
        (self.pkg/"Makefile").write_text("obj-m += sensor.o\nsensor-y := part.o private.o\n")
        (self.pkg/"part.c").write_text("int part;\n")
        blob = self.pkg/"private.o_shipped"
        blob.write_bytes(b"example")
        self.pin()
        d = self.dev.donors[0]
        r = recipes.kbuild(self.dev, d, {}, {"sensor"}, set())["sensor"][0]
        self.assertEqual(r.sources, ["part.c", "private.o_shipped"])
        build.generate(self.dev, r, d, b"", self.root/"trial")
        self.assertIn("if_changed,copy", (self.root/"trial/Kbuild").read_text())
        with self.assertRaisesRegex(ConfigError, "unapproved"):
            assembly.assemble(Plan(self.dev))
        self.assertFalse(assembly.output(self.dev).exists())
        self.device('[release.binary]\n"board/drivers/sensor/private.o_shipped"="'+build.digest(blob)+'"\n')
        assembly.assemble(Plan(self.dev))

    def test_graft_conflict(self):
        self.device('''[[component]]
donor="board"
source="drivers/sensor/shared.h"
project="board"
destination="drivers/sensor/sensor.c"
''')
        with self.assertRaisesRegex(ConfigError, "conflicting sources"):
            assembly.assemble(Plan(self.dev))

    def test_reject_shadow_and_absolute_paths(self):
        self.adopt("--- orig/kr-shadow/q.h\n+++ tree/kr-shadow/q.h\n")
        with self.assertRaisesRegex(ConfigError, "isolated"):
            assembly.assemble(Plan(self.dev))
        for path in ("/etc", "../bad", ".git/config", "foo/../../bad"):
            with self.assertRaises(ConfigError):
                native.relative(path)

    def test_dirty_or_stale(self):
        self.adopt()
        (self.pkg/"sensor.c").write_text("int changed;\n")
        with self.assertRaisesRegex(ConfigError, "modified"):
            Plan(self.dev)
        self.pin()
        with self.assertRaisesRegex(ConfigError, "origin changed"):
            Plan(self.dev).require()

    def test_kleaf_arguments(self):
        cfg = dict(backend="kleaf", target="//device:board_dist")
        _, args = next(native.commands(self.root, cfg, "arm64", 3))
        self.assertIn("--repository_disable_download", args)
        self.assertEqual(args[-1], cfg["target"])
        with self.assertRaises(ConfigError):
            next(native.commands(self.root, dict(cfg, target="--help"), "arm64", 3))

    def test_tool_manifest_can_use_a_pinned_local_mirror(self):
        xml = self.root/"tool.xml"
        xml.write_text(f'<manifest><project name="tools" remote="aosp" path="source" revision="{self.rev}">'
                       '<linkfile src="Makefile" dest="tools/rules"/></project></manifest>')
        self.dev.raw["native"] = dict(tool_manifest=str(xml), tool_root=str(self.root))
        release.tools(self.dev, self.root/"stage")
        self.assertEqual((self.root/"stage/tools/rules").read_bytes(), (self.src/"Makefile").read_bytes())

    def test_examples_parse_and_make_arguments(self):
        for file in (Path(__file__).resolve().parents[1]/"examples").glob("*.toml"):
            data = tomllib.loads(file.read_text())
            self.assertTrue(list(native.commands(self.root, data["native"], data["base"]["arch"], 2)))

    def test_no_workspace_paths_in_recipe_flags(self):
        flag = f"-I{self.src}/include"
        self.assertEqual(self.dev.freeze_flag(self.dev.donors[0], flag), "-I{donor}/include")
        self.assertEqual(self.dev.expand_flag("-I{project:board}/include"), flag)

    def test_stamp_and_tool_inputs(self):
        path = self.root/"tool"
        path.write_text("tool")
        cfg = dict(path=str(path), mount="tools/host", sha256=sha256(b"tool").hexdigest())
        self.dev.raw["native"] = dict(tool=[cfg])
        release.tools(self.dev, self.root/"stage")
        path.write_text("changed")
        with self.assertRaises(ConfigError):
            release.tools(self.dev, self.root/"other")


if __name__ == "__main__":
    unittest.main()

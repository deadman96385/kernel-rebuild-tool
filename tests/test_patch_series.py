"""Trials in one shared tree, the memory guard around their builds, and the cleanup of finished outputs."""
from contextlib import redirect_stdout
import fcntl
import io
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

import kr
from krlib import kernel_image, link_guard, next_step, patch_series as ps, reclaim
from krlib.config import ConfigError, Device

MAKEFILE = """Image: a.o b.o
\tmkdir -p arch/arm64/boot
\tcat a.o b.o > arch/arm64/boot/Image
%.o: %.c
\techo built $@
\tcp $< $@
defconfig:
\techo CONFIG_A=y > .config
broken:
\techo "a.c:1: error: broken" && false
"""


def sh(*args, cwd):
    return subprocess.run(args, cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


class Series(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()/"device"
        self.base = self.root/"work/common"
        self.base.mkdir(parents=True)
        for name, text in (("Makefile", MAKEFILE), ("a.c", "one\ntwo\n"), ("b.c", "b\n"),
                           (".gitignore", "*.o\narch\n.config\n.kr-trial\n")):
            (self.base/name).write_text(text)
        sh("git", "init", "-q", cwd=self.base)
        sh("git", "add", ".", cwd=self.base)
        sh("git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "base", cwd=self.base)
        self.head = sh("git", "rev-parse", "HEAD", cwd=self.base)
        self.toml = self.root/"device.toml"
        self.toml.write_text('name="t"\nwork="work"\n[stock]\nmodules="stock"\n[base]\nsrc="common"\nout="common"\n'
                             f'rev="{self.head}"\narch="arm64"\n')
        (self.root/"patches").mkdir()
        self.patch("one", "a.c", "one\ntwo\n", "ONE\ntwo\n")
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("KR_TRIAL", None)
        self.dev = Device(self.toml)

    def patch(self, name, file, old, new):
        path = self.root/"patches"/f"{name}.patch"
        a, b = old.splitlines(), new.splitlines()
        path.write_text("\n".join([f"--- a/{file}", f"+++ b/{file}", f"@@ -1,{len(a)} +1,{len(b)} @@",
                                   *("-"+r for r in a), *("+"+r for r in b)])+"\n")
        return path

    def tool(self, *args):
        with redirect_stdout(io.StringIO()) as text:
            ps.main([str(self.toml), *args])
        return text.getvalue()

    def add(self, name="one", parent=None):
        return ps.add(self.dev, name, self.root/"patches"/f"{name}.patch", parent or self.head, "first change")

    def test_same_patches_give_the_same_commit_elsewhere(self):
        first = self.add()
        self.patch("two", "b.c", "b\n", "B\n")
        self.add("two", "one")
        self.assertEqual(ps.check(self.dev), ["one", "two"])
        shutil.rmtree(self.root/"work/series")
        os.environ["GIT_AUTHOR_NAME"] = "someone else"
        self.assertEqual(ps.check(self.dev, "two"), ["one", "two"])
        self.assertEqual(ps.rows(self.dev)["one"], first)
        self.assertEqual(sh("git", "for-each-ref", "--format=%(refname)", "refs/series", cwd=self.base), "")
        self.assertEqual(sh("git", "status", "--porcelain", cwd=self.base), "")

    def test_changed_patch_and_tree_are_refused(self):
        self.add()
        path = self.root/"patches/one.patch"
        text = path.read_text()
        path.write_text(text.replace("+ONE", "+TWO"))
        with self.assertRaisesRegex(ConfigError, "was changed"):
            ps.check(self.dev)
        path.write_text(text)
        table = ps.rows(self.dev)
        table["one"]["tree"] = "0"*40
        ps.write(self.dev, table)
        with self.assertRaisesRegex(ConfigError, "other values"):
            ps.check(self.dev)

    def test_bad_entries_are_refused(self):
        self.add()
        for name, parent in (("one", self.head), ("../x", self.head), ("a..b", self.head), ("0"*40, self.head), ("new", "HEAD")):
            with self.subTest(name), self.assertRaises(ConfigError):
                ps.add(self.dev, name, self.root/"patches/one.patch", parent)
        with TemporaryDirectory() as other, self.assertRaisesRegex(ConfigError, "keep the patch below"):
            ps.add(self.dev, "new", Path(other)/"x.patch", self.head)
        self.assertEqual(list(ps.rows(self.dev)), ["one"])

    def test_checkout_writes_only_what_differs(self):
        self.add()
        self.patch("two", "b.c", "b\n", "B\n")
        self.add("two", "one")
        tree = ps.checkout(self.dev, "one")
        before = (tree/"a.c").stat().st_mtime_ns
        ps.checkout(self.dev, "two")
        self.assertEqual((tree/"a.c").stat().st_mtime_ns, before)
        self.assertEqual((tree/"b.c").read_text(), "B\n")
        (tree/"b.c").write_text("edit\n")
        with self.assertRaisesRegex(ConfigError, "has edits"):
            ps.checkout(self.dev, "one")
        self.assertEqual((tree/"b.c").read_text(), "edit\n")

    def test_save_records_the_edits_and_keeps_file_times(self):
        self.add()
        tree = ps.checkout(self.dev, "one")
        with self.assertRaisesRegex(ConfigError, "no edits"):
            ps.save(self.dev, "two")
        (tree/"b.c").unlink()
        (tree/"new.c").write_text("new\n")
        (tree/"a.o").write_text("ignored\n")
        before = (tree/"new.c").stat().st_mtime_ns
        row = ps.save(self.dev, "two", "more")
        self.assertEqual((row["parent"], row["patch"]), ("one", "patches/two.patch"))
        self.assertEqual((tree/"new.c").stat().st_mtime_ns, before)
        self.assertEqual(sh("git", "status", "--porcelain", cwd=tree), "")
        self.assertEqual(sh("git", "ls-files", cwd=tree).split(), [".gitignore", "Makefile", "a.c", "new.c"])
        ps.check(self.dev)
        with self.assertRaisesRegex(ConfigError, "exists"):
            ps.save(self.dev, "two")
        self.assertTrue((self.root/"patches/two.patch").is_file())

    def test_build_is_incremental_and_marks_its_output(self):
        self.add()
        self.patch("two", "b.c", "b\n", "B\n")
        self.add("two", "one")
        with self.assertRaisesRegex(ConfigError, "no .config"):
            self.tool("build", "one")
        self.tool("build", "one", "--configure", "defconfig", "-j", "2")
        self.tool("build", "two")
        reports = self.root/"reports/trials"
        self.assertIn("built a.o", (reports/"one/build.log").read_text())
        self.assertNotIn("built a.o", (reports/"two/build.log").read_text())
        self.assertIn("built b.o", (reports/"two/build.log").read_text())
        dev = Device(self.toml)
        self.assertEqual((dev.trial, dev.base_rev, dev.reports), ("two", ps.rows(dev)["two"]["commit"], reports/"two"))
        ps.require_built(dev)
        os.environ["KR_TRIAL"] = "one"
        with self.assertRaisesRegex(ConfigError, "does not hold trial one"):
            kernel_image.pair(Device(self.toml))
        with self.assertRaisesRegex(ConfigError, "a.c:1: error: broken"):
            self.tool("build", "two", "broken")
        os.environ["KR_TRIAL"] = "two"
        with self.assertRaisesRegex(ConfigError, "does not hold trial two"):
            ps.require_built(Device(self.toml))

    def test_only_one_build_at_a_time(self):
        self.add()
        with ps.alone(self.dev), self.assertRaisesRegex(ConfigError, "another trial"):
            self.tool("checkout", "one")

    def test_report_of_the_closest_ancestor(self):
        self.add()
        self.patch("two", "b.c", "b\n", "B\n")
        self.add("two", "one")
        os.environ["KR_TRIAL"] = "two"
        dev = Device(self.toml)
        self.assertIsNone(ps.parent_report(dev, "r.json"))
        path = self.root/"reports/trials/one/r.json"
        path.parent.mkdir(parents=True)
        path.write_text("{}")
        self.assertEqual(ps.parent_report(dev, "r.json"), path)

    def test_command_line_selects_the_trial(self):
        self.add()
        seen = []
        with mock.patch.object(sys, "argv", ["kr.py", "-d", str(self.toml), "--trial", "one", "next"]), \
                mock.patch.object(next_step, "show", side_effect=lambda dev, run: seen.append(dev.trial)):
            kr.main()
        self.assertEqual(seen, ["one"])


class Guard(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.linker = self.tmp/"aarch64-linux-android-ld.gold"
        shutil.copy2(shutil.which("sleep"), self.linker)
        self.said = []
        self.set = dict(lock=self.tmp/"lock", every=0.05, say=self.said.append)

    def command(self, seconds, after=":"):
        return ["sh", "-c", f"{self.linker} {seconds}; code=$?; {after}; exit $code"]

    def test_names(self):
        for name in ("ld", "ld.lld", "aarch64-linux-android-ld.gold", "ld.gold.real", "lld-9"):
            self.assertTrue(link_guard.LINKER.fullmatch(name), name)
        for name in ("sold", "clang", "ld.so", "bold", "ld-linux-x86-64.so.2"):
            self.assertFalse(link_guard.LINKER.fullmatch(name), name)

    def test_quiet_build_keeps_its_result(self):
        self.assertEqual(link_guard.run(["sh", "-c", "echo hello; exit 3"], self.tmp/"log", **self.set), 3)
        self.assertEqual((self.tmp/"log").read_text(), "hello\n")

    def test_low_memory_stops_only_the_linker(self):
        other = subprocess.Popen([self.linker, "20"])
        self.addCleanup(other.wait)
        self.addCleanup(other.kill)
        code = link_guard.run(self.command(20, "echo after"), self.tmp/"log", self.tmp/"tsv", floor=10**9, heavy=0, **self.set)
        self.assertNotEqual(code, 0)
        self.assertIn("after", (self.tmp/"log").read_text())
        self.assertIn("stopped", (self.tmp/"tsv").read_text())
        self.assertIsNone(other.poll())

    def test_small_link_is_left_alone(self):
        self.assertEqual(link_guard.run(self.command(0.3), floor=10**9, heavy=10**6, **self.set), 0)

    def test_second_large_link_waits(self):
        with open(self.tmp/"lock", "a") as gate:
            fcntl.flock(gate, fcntl.LOCK_EX)
            result = []
            thread = threading.Thread(target=lambda: result.append(
                link_guard.run(self.command(0.2), table=self.tmp/"tsv", floor=0, heavy=0, **self.set)))
            thread.start()
            time.sleep(1)
            self.assertEqual(result, [])
            fcntl.flock(gate, fcntl.LOCK_UN)
            thread.join(10)
        self.assertEqual(result, [0])
        self.assertIn("waiting", (self.tmp/"tsv").read_text())
        self.assertTrue(any("continues" in s for s in self.said), self.said)

    def test_interrupt_ends_the_build(self):
        seen = []

        def linkers(pid):
            seen.append(pid)
            raise KeyboardInterrupt
        with mock.patch.object(link_guard, "linkers", linkers), self.assertRaises(KeyboardInterrupt):
            link_guard.run(["sleep", "20"], **self.set)
        with self.assertRaises(ProcessLookupError):
            os.kill(seen[0], signal.SIG_DFL)


class Reclaim(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()
        self.dev = SimpleNamespace(work=self.work, out=self.work/"out", base=self.work/"src")
        for name in ("out", "src", "old"):
            (self.work/name/"drivers").mkdir(parents=True)
            for file in (".config", "vmlinux", "Module.symvers", "vmlinux.o", "drivers/a.o", "drivers/a.ko", "drivers/.a.o.cmd"):
                (self.work/name/file).write_text("x"*5000)
        (self.work/"keep.o").write_text("outside")
        (self.work/"old/link.o").symlink_to(self.work/"keep.o")
        (self.work/"old/linked").symlink_to(self.work/"src")

    def run_tool(self, *args):
        with mock.patch.object(reclaim, "Device", return_value=self.dev), redirect_stdout(io.StringIO()) as text:
            reclaim.main(["d.toml", *map(str, args)])
        return text.getvalue()

    def names(self, folder):
        return sorted(p.relative_to(self.work/folder).as_posix() for p in (self.work/folder).rglob("*") if p.is_file())

    def test_lists_first_and_removes_only_intermediates(self):
        before = self.names("old")
        self.assertIn("Nothing was changed", self.run_tool("old"))
        self.assertEqual(self.names("old"), before)
        self.run_tool("old", "--apply")
        self.assertEqual(set(before)-set(self.names("old")), {"vmlinux.o", "drivers/a.o"})
        self.assertTrue((self.work/"keep.o").is_file())
        self.assertTrue((self.work/"src/drivers/a.o").is_file())

    def test_refusals_come_before_any_removal(self):
        (self.work/"tree/.git").mkdir(parents=True)
        (self.work/"empty").mkdir()
        (self.work/"alias").symlink_to(self.work/"old")
        for name in ("out", "src", "tree", "empty", "alias", "missing", "/tmp", "."):
            with self.subTest(name), self.assertRaises(ConfigError):
                self.run_tool("old", name, "--apply")
        self.assertTrue((self.work/"old/vmlinux.o").is_file())

    def test_folder_in_use_is_refused(self):
        busy = subprocess.Popen(["sleep", "20"], cwd=self.work/"old/drivers")
        self.addCleanup(busy.wait)
        self.addCleanup(busy.kill)
        with self.assertRaisesRegex(ConfigError, "in use"):
            self.run_tool("old", "--apply")


class Advice(unittest.TestCase):
    def test_debug_level(self):
        stock = b"CONFIG_A=y\nCONFIG_DEBUG_INFO=y\n"
        self.assertIn("-g0", kr.debug_flags(stock, ["make", "KCFLAGS=-O2 -g0"]))
        self.assertIn("-gline-tables-only", kr.debug_flags(stock, ["KCFLAGS=-gline-tables-only"]))
        self.assertIsNone(kr.debug_flags(stock, ["KCFLAGS=-g0 -g"]))
        self.assertIsNone(kr.debug_flags(stock, ["make", "LLVM=1"]))
        self.assertIsNone(kr.debug_flags(b"# CONFIG_DEBUG_INFO is not set\n", ["KCFLAGS=-g0"]))

    def test_next_names_the_kernel_report(self):
        with TemporaryDirectory() as tmp:
            dev = SimpleNamespace(arch="arm64", reports=Path(tmp), out=Path(tmp))
            self.assertEqual(list(next_step.kernel_steps(dev)), [])
            image = Path(tmp)/"arch/arm64/boot/Image"
            image.parent.mkdir(parents=True)
            image.write_text("")
            self.assertIn("not compared yet", next(next_step.kernel_steps(dev))[0])
            report = Path(tmp)/"arm64-report.json"
            report.write_text(json.dumps(dict(open=dict(a="size", b="size", c="unsure"))))
            self.assertIn("3 built-in functions", next(next_step.kernel_steps(dev))[0])
            report.write_text(json.dumps(dict(open={})))
            self.assertIn("Confirm", next(next_step.kernel_steps(dev))[0])
            os.utime(report, (1, 1))
            self.assertIn("not compared yet", next(next_step.kernel_steps(dev))[0])


if __name__ == "__main__":
    unittest.main()

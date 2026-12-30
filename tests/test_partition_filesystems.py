"""Module partitions as ext4, EROFS and SquashFS, and the programs that read them."""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import ota                                          # noqa: E402
from krlib.config import ConfigError                           # noqa: E402

FILES = {"lib/modules/a.ko": b"first"*3000, "lib/modules/6.1/extra/b.ko": b"second", "lib/modules/modules.load": b"a.ko\n",
         "lib/modules/modules.softdep": b"", "lib/modules/notes.txt": b"no", "etc/c.ko": b"elsewhere"}
SAVED = {"lib/modules/a.ko", "lib/modules/6.1/extra/b.ko", "lib/modules/modules.load", "lib/modules/modules.softdep"}

# Stand-ins with the options and output layout of the real programs. The image is a JSON list of files after its superblock.
FAKE = '''#!{python}
import json, pathlib, sys
args = sys.argv[1:]
if "--help" in args:
    print({usage!r}, file=sys.stderr)
    sys.exit(0)
{options}
image = pathlib.Path(image)
for name, text in json.loads(image.read_bytes()[4096:].rstrip(bytes(1))).items():
    path = pathlib.Path(root)/name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
'''
FSCK = 'root = next(a for a in args if a.startswith("--extract="))[10:]; image = args[-1]'
ANDROID = '''image = args[args.index("-i")+1]; out = pathlib.Path(args[args.index("-o")+1]); assert "-x" in args
(out/"config").mkdir(parents=True); root = out/pathlib.Path(image).stem'''


def capable():
    """A real fsck.erofs that can write files."""
    fsck = shutil.which("fsck.erofs")
    text = subprocess.run([fsck, "--help"], capture_output=True) if fsck and shutil.which("mkfs.erofs") else None
    return bool(text and b"--extract[=" in text.stdout+text.stderr)


@unittest.skipIf(os.name == "nt", "needs POSIX programs and links")
class Partitions(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.image, self.dest = self.root/"vendor_dlkm.img", self.root/"out"

    def tree(self, files=FILES):
        top = self.root/"tree"
        for name, data in files.items():
            (top/name).parent.mkdir(parents=True, exist_ok=True)
            (top/name).write_bytes(data)
        (top/"lib/modules/alias.ko").symlink_to("a.ko")
        return top

    def program(self, name, usage="", options=""):
        folder = self.root/"bin"
        folder.mkdir(exist_ok=True)
        (folder/name).write_text(FAKE.format(python=sys.executable, usage=usage, options=options))
        (folder/name).chmod(0o755)

    def only_fakes(self):
        (self.root/"bin").mkdir(exist_ok=True)
        for patch in (mock.patch.object(ota, "TOOL_PATHS", ""), mock.patch.dict(os.environ, PATH=str(self.root/"bin"))):
            patch.start()
            self.addCleanup(patch.stop)

    def erofs(self, files):
        self.image.write_bytes(bytes(1024)+b"\xe2\xe1\xf5\xe0"+bytes(4096-1028)+json.dumps(files).encode()+bytes(100))

    def check(self, kind):
        self.assertEqual(ota.modules(self.image, self.dest),
                         dict(filesystem=kind, modules=2, symlinks_skipped=["lib/modules/alias.ko"]))
        self.assertEqual({str(p.relative_to(self.dest)): p.read_bytes() for p in self.dest.rglob("*") if p.is_file()},
                         {n: FILES[n] for n in SAVED})
        self.assertEqual({p.name for p in self.root.iterdir()} - {"tree", "bin"}, {"vendor_dlkm.img", "out"})    # nothing left over

    @unittest.skipUnless(shutil.which("mke2fs") and ota.tool("debugfs"), "needs e2fsprogs")
    def test_ext4(self):
        subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-d", self.tree(), self.image, "8M"], check=True)
        self.check("ext")

    @unittest.skipUnless(shutil.which("mksquashfs") and ota.tool("unsquashfs"), "needs squashfs-tools")
    def test_squashfs(self):
        subprocess.run(["mksquashfs", self.tree(), self.image, "-quiet", "-no-progress"], check=True, capture_output=True)
        self.check("squashfs")

    @unittest.skipUnless(capable(), "needs erofs-utils 1.5 or later")
    def test_erofs(self):
        tree = self.tree()
        for options in ([], ["-zlz4hc"]):
            with self.subTest(options=options):
                self.image.unlink(missing_ok=True)
                shutil.rmtree(self.dest, ignore_errors=True)
                subprocess.run(["mkfs.erofs", *options, self.image, tree], check=True, capture_output=True)
                self.check("erofs")

    @unittest.skipUnless(shutil.which("mkfs.erofs"), "needs erofs-utils")
    def test_real_erofs_superblock(self):
        subprocess.run(["mkfs.erofs", self.image, self.tree()], check=True, capture_output=True)
        self.assertEqual(ota.filesystem(self.image), "erofs")

    def test_either_erofs_program(self):
        self.erofs({"lib/modules/x.ko": "x", "bin/y.ko": "y"})
        self.only_fakes()
        # The old fsck.erofs is passed over for extract.erofs, and a later one is preferred.
        self.program("extract.erofs", options=ANDROID)
        self.program("fsck.erofs", " --extract       check if all files are well encoded", "sys.exit('used the old one')")
        for n in range(2):
            self.assertEqual(ota.modules(self.image, self.root/f"out{n}"), dict(filesystem="erofs", modules=1, symlinks_skipped=[]))
            self.assertEqual((self.root/f"out{n}/lib/modules/x.ko").read_text(), "x")
            self.program("fsck.erofs", " --extract[=X]   check if all files are well encoded, optionally\n", FSCK)
            self.program("extract.erofs", options="sys.exit('used the wrong one')")

    def test_missing_and_old_programs(self):
        self.only_fakes()
        self.erofs({})
        with self.assertRaisesRegex(ConfigError, "EROFS, install erofs-utils 1.5"):
            ota.modules(self.image, self.dest)
        self.program("fsck.erofs", " --extract       check if all files are well encoded")
        with self.assertRaisesRegex(ConfigError, "fsck.erofs is too old to extract files. Install erofs-utils 1.5"):
            ota.modules(self.image, self.dest)
        self.image.write_bytes(b"hsqs"+bytes(4096))
        with self.assertRaisesRegex(ConfigError, "install squashfs-tools"):
            ota.modules(self.image, self.dest)
        self.image.write_bytes(bytes(1080)+b"\x53\xef"+bytes(4096))
        with self.assertRaisesRegex(ConfigError, "install e2fsprogs"):
            ota.modules(self.image, self.dest)

    def test_failure_and_unknown_filesystem(self):
        self.erofs({"lib/modules/x.ko": "x"})
        self.only_fakes()
        self.program("fsck.erofs", "--extract[=X]", "print('bad block 7'); sys.exit(1)")
        with self.assertRaisesRegex(ConfigError, r"fsck.erofs failed \(1\): bad block 7"):
            ota.modules(self.image, self.dest)
        for data in (b"", bytes(4096), b"\x3a\xff\x26\xed"+bytes(4096)):
            self.image.write_bytes(data)
            with self.assertRaisesRegex(ConfigError, "unknown partition filesystem"):
                ota.modules(self.image, self.dest)
        self.assertFalse(self.dest.exists())

    def test_empty_module_is_refused(self):
        top = self.tree({"lib/modules/a.ko": b""})
        with self.assertRaisesRegex(ConfigError, "invalid module file size"):
            ota.tree_modules(top, self.dest)

    def test_links_stay_inside_the_partition(self):
        """A link names a place on the device. On the host it could reach any file."""
        host, top = self.root/"host", self.root/"tree"
        host.mkdir()
        (host/"secret.ko").write_bytes(b"host file")
        (top/"system/vendor/lib/modules").mkdir(parents=True)
        (top/"system/vendor/lib/modules/v.ko").write_bytes(b"v")
        (top/"vendor").symlink_to("/system/vendor")            # leads to v.ko in the partition
        (top/"lib").mkdir()
        (top/"lib/modules").symlink_to(host)                   # absolute, exists on the host only
        (top/"system/lib").symlink_to("../../../../host")
        self.assertEqual(ota.tree_modules(top, self.dest), [])
        self.assertEqual([str(p.relative_to(self.dest)) for p in self.dest.rglob("*.ko")], ["vendor/lib/modules/v.ko"])
        (top/"system/vendor/lib/modules/deep").symlink_to(host)
        (top/"system/vendor/lib/modules/s.ko").symlink_to(host/"secret.ko")
        self.assertEqual(ota.tree_modules(top, self.root/"again"), ["vendor/lib/modules/s.ko"])
        (top/"vendor").unlink()
        (top/"vendor").symlink_to("vendor")                    # a loop
        self.assertIsNone(ota.inside(top, "/vendor/lib/modules"))

    def test_import_from_payload(self):
        """One update with a boot image and an EROFS partition, through the whole import."""
        from tests.test_modern_firmware import SAMPLE_KERNEL, _make_boot_v3_v4, _pb_bytes, _pb_varint
        self.erofs({"lib/modules/x.ko": "x"})
        body, parts = b"", b""
        for name, data in (("boot", _make_boot_v3_v4(SAMPLE_KERNEL)), ("vendor_dlkm", self.image.read_bytes())):
            data = data.ljust(-(-len(data)//4096)*4096, b"\0")
            op = (_pb_varint(1, 0)+_pb_varint(2, len(body))+_pb_varint(3, len(data))
                  + _pb_bytes(6, _pb_varint(1, 0)+_pb_varint(2, len(data)//4096)))
            parts += _pb_bytes(13, _pb_bytes(1, name.encode())+_pb_bytes(7, _pb_varint(1, len(data)))+_pb_bytes(8, op))
            body += data
        manifest = _pb_varint(3, 4096)+parts
        update = self.root/"payload.bin"
        update.write_bytes(b"CrAU"+struct.pack(">QQI", 2, len(manifest), 0)+manifest+body)
        self.only_fakes()
        self.program("fsck.erofs", "--extract[=X]", FSCK)
        work = self.root/"work"
        work.mkdir()
        dev = SimpleNamespace(raw={}, work=work, stock=work/"stock/modules", stock_kernel=work/"stock/Image")
        info = json.loads(ota.capture(dev, update).read_text())
        self.assertEqual(info["partitions"], {"vendor_dlkm": dict(filesystem="erofs", modules=1, symlinks_skipped=[])})
        self.assertEqual((work/"stock/modules/vendor_dlkm/lib/modules/x.ko").read_text(), "x")


if __name__ == "__main__":
    unittest.main()

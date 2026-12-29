"""Optional A32 backend checks against the pinned compiler and the C specification."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import calibration, linked
from krlib.config import Device

SOURCE = r"""
#define CHECK(name, cond) \
unsigned name(unsigned x, volatile unsigned *p) { \
    if (cond) { \
        p[0] = x;     p[1] = x + 1; p[2] = x + 2; p[3] = x + 3; \
        p[4] = x + 4; p[5] = x + 5; p[6] = x + 6; p[7] = x + 7; \
    } \
    return x ^ 256u; \
}
CHECK(on7, x & 128)
CHECK(off7, !(x & 128))
CHECK(on6, x & 64)
CHECK(on8, x & 256)
CHECK(multi, x & 192)
unsigned boolean(unsigned x) { return !!(x & 128); }
"""


def functions(compiler, folder, mode, flags):
    from elftools.elf.elffile import ELFFile
    src, dest = folder/"flags.c", folder/"flags.o"
    src.write_text(SOURCE)
    subprocess.run([compiler, "-target", "arm-linux-gnueabi", "-O2", "-ffreestanding",
                    *mode, *flags, "-c", src, "-o", dest], check=True)
    with dest.open("rb") as f:
        elf = ELFFile(f)
        buf = elf.get_section_by_name(".text").data()
        code = {}
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC":
                pos = sym["st_value"] & ~1
                code[sym.name] = buf[pos:pos+sym["st_size"]]
        return code


@unittest.skipUnless(os.getenv("KR_BYTE_BRANCH"), "set KR_BYTE_BRANCH to a pinned device file")
class ByteBranch(unittest.TestCase):
    def test_polarity_and_scope(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
        from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1
        dev = Device(os.environ["KR_BYTE_BRANCH"])
        compiler, _ = calibration.profile_compiler(dev.raw["recovery"]["calibration"], "byte_sign")
        with tempfile.TemporaryDirectory(dir=dev.work/"tmp") as tmp:
            for mode in (("-march=armv5te", "-marm"), ("-march=armv7-a", "-mthumb"),
                         ("-march=armv7-a", "-marm")):
                base, alt = [functions(compiler, Path(tmp), mode, flags) for flags in ((), linked.BYTE_FLAGS)]
                self.assertEqual(set(base), {"on7", "off7", "on6", "on8", "multi", "boolean"})
                self.assertEqual(base.keys(), alt.keys())
                changed = {k for k in base if base[k] != alt[k]}
                self.assertEqual(changed, {"on7", "off7"} if mode == ("-march=armv7-a", "-marm") else set())
                for name in changed:
                    for body in (base[name], alt[name]):
                        emu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                        emu.mem_map(0x10000, 0x2000)
                        emu.mem_write(0x10000, body)
                        for high in (0, 0x100, 0x7fffff00, 0x80000000, 0xffffff00):
                            for low in range(256):
                                x = high | low
                                output = b"\xa5"*32
                                emu.mem_write(0x11000, output)
                                emu.reg_write(UC_ARM_REG_R0, x)
                                emu.reg_write(UC_ARM_REG_R1, 0x11000)
                                emu.reg_write(UC_ARM_REG_LR, 0x10800)
                                emu.emu_start(0x10000, 0x10800, count=100)
                                if bool(x & 128) == (name == "on7"):
                                    output = struct.pack("<8I", *((x+i) & 0xffffffff for i in range(8)))
                                self.assertEqual(emu.reg_read(UC_ARM_REG_PC), 0x10800)
                                self.assertEqual(emu.reg_read(UC_ARM_REG_R0), x ^ 256)
                                self.assertEqual(emu.mem_read(0x11000, 32), output)

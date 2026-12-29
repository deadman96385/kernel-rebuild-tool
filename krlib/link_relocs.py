"""Where the linker filled in an address. Repeats the final link of a built kernel and keeps its relocations.

A word without a relocation is a plain number, even when it looks like a kernel address. ioctl numbers,
cipher tables and hash constants are common examples.
"""
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

from . import builtins
from .config import ConfigError

NONE, V4BX = 0, 40                                          # these change no value


def objects(tree, out):
    """Object files in link order, asked from the kernel's own makefile without building."""
    rule = "kr-objects: ; @echo KR-OBJECTS $(KBUILD_VMLINUX_INIT) -- $(KBUILD_VMLINUX_MAIN)"
    done = subprocess.run(["make", "-s", "-n", "-C", str(tree), f"O={out}", "ARCH=arm", "CC=true", "--eval="+rule, "kr-objects"],
                          capture_output=True, text=True)
    lists = re.findall(r"^echo KR-OBJECTS (.+?) -- (.+)$", done.stdout, re.M)
    if len(lists) != 1:
        raise ConfigError("the kernel makefile did not list its objects: "+done.stderr.strip()[-300:])
    return [part.split() for part in lists[0]]


def command(tree, out, target):
    """The recorded final link, with relocations kept."""
    record, script = out/".vmlinux.cmd", out/"arch/arm/kernel/vmlinux.lds"
    match = record.is_file() and re.search(r"link-vmlinux\.sh\s+(\S+)\s+([^;]*);", record.read_text())
    symbols = sorted(out.glob(".tmp_kallsyms*.o"))[-1:]
    if not match or not script.is_file() or not symbols:
        raise ConfigError(f"{out} does not hold a finished ARM link")
    linker = shutil.which(match[1])
    if not linker:
        raise ConfigError(f"linker {match[1]} not found")
    first, main = objects(tree, out)
    return [linker, *match[2].split(), "--emit-relocs", "-o", str(target), "-T", str(script), *first,
            "--start-group", *main, "--end-group", symbols[0].name]


def read(path, data, origin, sorted_flag=None):
    """Image offsets that hold a relocated word. The link must reproduce the image bytes.

    sorted_flag is the offset of main_extable_sort_needed, which the build clears after linking.
    """
    raw = Path(path).read_bytes()
    if raw[:6] != b"\x7fELF\1\1":
        raise ConfigError("expected a 32-bit little-endian link")
    table, = struct.unpack_from("<I", raw, 32)
    entry, count, names = struct.unpack_from("<3H", raw, 46)
    sections = [struct.unpack_from("<10I", raw, table+entry*n) for n in range(count)]
    strings = sections[names][4]
    places, compared = set(), 0
    for section in sections:
        name, kind, flags, address, offset, size, _, info, _, _ = section
        label = raw[strings+name:raw.index(b"\0", strings+name)].decode()
        if flags & 2 and kind != 8 and size and 0 <= address-origin < len(data):
            # The build id covers the added sections, and the build sorts the exception table afterwards.
            if not label.startswith(".note") and label != "__ex_table":
                linked, start = bytearray(raw[offset:offset+size]), address-origin
                if sorted_flag is not None and start <= sorted_flag <= start+size-4 and linked[sorted_flag-start:][:4] == b"\1\0\0\0":
                    linked[sorted_flag-start] = 0
                if linked != data[start:start+size]:
                    raise ConfigError(f"repeated link differs from the image in {label}")
                compared += size
        if kind == 9 and sections[info][2] & 2:
            for at, what in struct.iter_unpack("<2I", raw[offset:offset+size]):
                if what & 255 not in (NONE, V4BX) and 0 <= at-origin < len(data):
                    places.add(at-origin)
    if compared*10 < len(data)*9 or not places:
        raise ConfigError("repeated link covers too little of the image")
    return places


def collect(tree, out, data):
    """Relocated offsets of the finished image built from tree in out."""
    tree, out = Path(tree).resolve(), Path(out).resolve()
    origin, table = builtins.symbol_table(data)
    flag = [offset for offset, _, name in table if name == "main_extable_sort_needed"]
    with tempfile.TemporaryDirectory() as folder:
        target = Path(folder)/"vmlinux"
        done = subprocess.run(command(tree, out, target), cwd=out, capture_output=True, text=True)
        if done.returncode:
            raise ConfigError("repeated link failed: "+done.stderr.strip()[-300:])
        return read(target, data, origin, flag[0] if len(flag) == 1 else None)

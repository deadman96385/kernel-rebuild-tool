"""Compare all classic ARM64 kernel exports, including symbols unused by the packaged modules."""
import argparse
from collections import Counter
import struct
from . import builtins, stock
from .config import ConfigError, Device


def table(data, symbols):
    """Two 64-bit pointers per ksymtab entry and one absolute 32-bit CRC per entry."""
    bounds = {}
    groups = ("", "_gpl", "_gpl_future", "_unused", "_unused_gpl")
    for offset, _, name in symbols:
        if name.startswith(("__start___ksymtab", "__stop___ksymtab", "__start___kcrctab", "__stop___kcrctab")):
            if name in bounds:
                raise ConfigError("duplicate boundary "+name)
            bounds[name] = offset
    result = {}
    for suffix in groups:
        keys = [side+"___"+kind+suffix for kind in ("ksymtab", "kcrctab") for side in ("__start", "__stop")]
        if suffix and not any(k in bounds for k in keys):
            continue
        if not all(k in bounds for k in keys):
            raise ConfigError("incomplete export or CRC boundaries "+suffix)
        a, b, c, d = (bounds[k] for k in keys)
        if not (0 <= a <= b <= c <= d <= len(data) and (b-a)%16 == 0 and b-a == 4*(d-c)):
            raise ConfigError("unsupported export layout "+suffix)
        if a == b:
            continue
        slots = {}
        for offset, _, name in symbols:
            if a <= offset < b and name.startswith("__ksymtab_"):
                if offset in slots or (offset-a)%16:
                    raise ConfigError("ambiguous export slot")
                slots[offset] = name[len("__ksymtab_"):]
        for index, offset in enumerate(range(a, b, 16)):
            name = slots.get(offset)
            if not name or name in result:
                raise ConfigError("missing or duplicate export at "+hex(offset))
            crc, = struct.unpack_from("<I", data, c+4*index)
            result[name] = (crc, "EXPORT_SYMBOL"+suffix.upper())
    if not result:
        raise ConfigError("no exports decoded")
    return result


def decode(path):
    data = stock.kernel_bytes(path)
    if data[56:60] != b"ARM\x64":
        raise ConfigError("expected ARM64 Image")
    return table(data, builtins.symbol_table(data)[1])


def compare(dev):
    reference = decode(dev.stock_kernel)
    trial = decode(dev.out/"arch/arm64/boot/Image")
    actual = {}
    for line in (dev.out/"Module.symvers").read_text().splitlines():
        value, name, owner, kind, *_ = line.split()
        if owner != "vmlinux":
            continue
        if name in actual:
            raise ConfigError("duplicate version for "+name)
        actual[name] = (int(value, 16), kind)
    if trial != actual:
        raise ConfigError("decoded trial export table differs from vmlinux entries in Module.symvers")
    rows = []
    for name in sorted(reference.keys() | trial.keys()):
        a, b = reference.get(name), trial.get(name)
        status = "equal" if a == b else "trial-only" if not a else "stock-only" if not b else "changed"
        row = dict(name=name, status=status)
        for side, value in (("stock", a), ("trial", b)):
            row[side+"_crc"] = f"0x{value[0]:08x}" if value else ""
            row[side+"_kind"] = value[1] if value else ""
        rows.append(row)
    dev.reports.mkdir(parents=True, exist_ok=True)
    stock.write(dev.reports/"arm64-exports.tsv", rows, list(rows[0]))
    print("Validated", len(actual), "vmlinux entries against Module.symvers")
    print("Stock", len(reference), dict(Counter(row["status"] for row in rows)))
    return reference == trial


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    raise SystemExit(0 if compare(Device(parser.parse_args().device)) else 1)

"""Import stock evidence from full Android block OTAs. No mounting or updater execution."""
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import struct
import subprocess
import tarfile
import tempfile
import zipfile

from .config import ConfigError


@contextmanager
def archive(path, member):
    """ZipFile can seek within a tar member, including a plaintext IMaH prefix."""
    try:
        if not member:
            with zipfile.ZipFile(path) as ota:
                yield ota
            return
        with tarfile.open(path, "r:") as tar:
            entries = [m for m in tar if m.name == member]
            if len(entries) != 1 or not entries[0].isfile():
                raise ConfigError(f"expected one regular OTA member {member}")
            with tar.extractfile(entries[0]) as stream:
                header = stream.read(192)
                if header.startswith(b"IM*H"):
                    if len(header) != 192 or any(header[44:48]) or int.from_bytes(header[156:160], "little") != 1:
                        raise ConfigError("expected a single plaintext IMaH chunk")
                    size, signature, payload = struct.unpack_from("<III", header, 16)
                    if size != 224 or size + signature + payload != entries[0].size:
                        raise ConfigError("invalid IMaH payload bounds")
                    stream.seek(size + signature)
                else:
                    stream.seek(0)
                if stream.read(4) != b"PK\x03\x04":
                    raise ConfigError("selected member does not contain a plaintext OTA ZIP")
                with zipfile.ZipFile(stream) as ota:
                    yield ota
    except (tarfile.TarError, zipfile.BadZipFile, EOFError) as exc:
        raise ConfigError(f"invalid OTA archive: {exc}") from exc


def read_entry(ota, name, limit):
    if ota.getinfo(name).file_size > limit:
        raise ConfigError(f"oversized OTA entry {name}")
    return ota.read(name)


def ranges(text):
    """Parse v2-v4 full transfer lists. Never approximate incremental operations."""
    lines = text.splitlines()
    if len(lines) < 5 or lines[0] not in ("2", "3", "4"):
        raise ConfigError("expected Android transfer list v2-v4")
    all_ranges, writes, blocks = [], [], 0
    for line in lines[4:]:
        cmd, _, args = line.partition(" ")
        if cmd not in ("new", "zero", "erase"):
            raise ConfigError(f"unsupported transfer {cmd!r}, need a full block OTA")
        count, *pairs = map(int, args.split(","))
        if not pairs or count != len(pairs) or count % 2:
            raise ConfigError("invalid transfer range count")
        for start, end in zip(pairs[::2], pairs[1::2]):
            if not 0 <= start < end <= 4 * 1024**2:  # 16 GiB at 4 KiB per block
                raise ConfigError("invalid partition block bounds")
            all_ranges.append((start, end))
            if cmd == "new":
                writes.append((start * 4096, end * 4096))
            if cmd != "erase":
                blocks += end - start
    all_ranges.sort()
    if not writes or blocks != int(lines[1]) or any(a[1] > b[0] for a, b in zip(all_ranges, all_ranges[1:])):
        raise ConfigError("overlapping or incomplete OTA ranges")
    return writes, all_ranges[-1][1] * 4096


def chunks(ota, name):
    compressed = name not in ota.namelist()
    if compressed:
        try:
            import brotli
        except ImportError:
            raise ConfigError("install Brotli for .new.dat.br (python3 -m pip install Brotli)")
        decoder = brotli.Decompressor()
        name += ".br"
    with ota.open(name) as stream:
        while buf := stream.read(65536):
            if compressed:
                try:
                    buf = decoder.process(buf)
                except brotli.error as exc:
                    raise ConfigError(f"invalid {name}: {exc}") from exc
            yield memoryview(buf)
    if compressed and not decoder.is_finished():
        raise ConfigError(f"truncated {name}")


def partition(ota, name, image):
    writes, size = ranges(read_entry(ota, name+".transfer.list", 8 << 20).decode("ascii"))
    # A fresh sparse file already contains zeroes in zero/erase ranges.
    with image.open("xb") as out:
        out.truncate(size)
        runs = iter(writes)
        pos, end = next(runs)
        for buf in chunks(ota, name+".new.dat"):
            while buf:
                if pos == end:
                    pos, end = next(runs, (0, 0))
                    if not end:
                        raise ConfigError(f"extra data for {name}")
                if out.tell() != pos:
                    out.seek(pos)
                n = out.write(buf[:end-pos])
                pos += n
                buf = buf[n:]
        if pos != end or next(runs, None):
            raise ConfigError(f"short data for {name}")


MODULE_PATHS = ("/lib/modules", "/system/lib/modules", "/vendor/lib/modules")
TOOL_PATHS = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def filesystem(image):
    """The filesystem of a raw partition, from its superblock."""
    with image.open("rb") as stream:
        head = stream.read(1024+58)
    if head[:4] == b"hsqs":
        return "squashfs"
    if head[1024:1028] == b"\xe2\xe1\xf5\xe0":              # 0xe0f5e1e2
        return "erofs"
    if head[1080:1082] == b"\x53\xef":
        return "ext"
    raise ConfigError(f"unknown partition filesystem, expected ext2/3/4, EROFS or SquashFS "
                      f"(starts with {head[:4].hex()}, superblock {head[1024:1028].hex()})")


def tool(name):
    return shutil.which(name, path=os.pathsep.join((os.environ.get("PATH", ""), TOOL_PATHS)))


def run(command):
    # Some of these programs report a failure on standard output.
    result = subprocess.run(command, capture_output=True, env={**os.environ, "LC_ALL": "C"})
    if result.returncode:
        text = (result.stderr+result.stdout).decode(errors="replace").strip()
        raise ConfigError(f"{Path(command[0]).name} failed ({result.returncode}): {text[-500:]}")


def unpack(image, kind, folder):
    """Extract a whole EROFS or SquashFS image below a new folder and return its root directory."""
    root = folder/"root"
    if kind == "squashfs":
        if not (program := tool("unsquashfs")):
            raise ConfigError("this partition is SquashFS, install squashfs-tools for unsquashfs")
        run([program, "-no-progress", "-no-xattrs", "-d", str(root), str(image)])
        return root
    fsck = tool("fsck.erofs")
    if fsck:
        # Version 1.4 has an --extract that only checks the data. Later ones take a folder.
        usage = subprocess.run([fsck, "--help"], capture_output=True)
        if re.search(rb"--extract(=|\[=)", usage.stdout+usage.stderr):
            run([fsck, f"--extract={root}", str(image)])
            return root
    if program := tool("extract.erofs"):
        # It names the root after the image and keeps ownership lists in config.
        run([program, "-i", str(image), "-x", "-o", str(root)])
        found = [p for p in root.iterdir() if p.is_dir() and not p.is_symlink() and p.name != "config"]
        if len(found) != 1:
            raise ConfigError("extract.erofs did not write one root directory")
        return found[0]
    raise ConfigError("this partition is EROFS, "+(f"but {fsck} is too old to extract files. Install" if fsck else "install")
                      + " erofs-utils 1.5 or later for fsck.erofs, or put extract.erofs in PATH")


def debugfs(image, cmd, optional=False):
    """Only fixed paths or numeric inode references go to the read-only reader."""
    if not (program := tool("debugfs")):
        raise ConfigError("this partition is ext2/3/4, install e2fsprogs for debugfs")
    result = subprocess.run([program, "-R", cmd, str(image)], capture_output=True, env={"PATH": TOOL_PATHS, "LC_ALL": "C"})
    errors = result.stderr.decode(errors="replace").splitlines()
    if errors and errors[0].startswith("debugfs "):
        errors.pop(0)
    if optional and len(errors) == 1 and "File not found by ext2_lookup" in errors[0]:
        return b""
    if result.returncode or errors:
        raise ConfigError(f"debugfs {cmd}: {' '.join(errors)}")
    return result.stdout


def entry(name):
    if not re.fullmatch(r"[\w.+-]+", name):
        raise ConfigError(f"unexpected module directory entry {name!r}")
    return name


def wanted(name):
    return name.endswith(".ko") or name.startswith("modules.")


def store(dest, rel, size, read):
    # depmod leaves empty modules.* lists, but an empty module is damage.
    if not (0 if rel.suffix != ".ko" else 1) <= size <= 128 << 20:
        raise ConfigError(f"invalid module file size: {rel}")
    data = read()
    if len(data) != size:
        raise ConfigError(f"short read of {rel}")
    (dest/rel).parent.mkdir(parents=True, exist_ok=True)
    with (dest/rel).open("xb") as out:
        out.write(data)


def ext_modules(image, dest):
    pending = [(path, Path(path[1:])) for path in MODULE_PATHS]
    seen, links = set(), []
    while pending:
        source, folder = pending.pop()
        for line in debugfs(image, "ls -p "+source, source.startswith("/")).decode().splitlines():
            if not line:
                continue
            _, ino, mode, _, _, name, size, _ = line.split("/")
            if name in (".", "..") or ino == "0":
                continue
            ref = f"<{int(ino)}>"
            rel = folder/entry(name)
            if mode.startswith("04") and ref not in seen:
                seen.add(ref)
                pending.append((ref, rel))
            elif mode.startswith("12") and name.endswith(".ko"):
                links.append(str(rel))
            elif mode.startswith("10") and wanted(name):
                store(dest, rel, int(size), lambda: debugfs(image, "cat "+ref))
    return links


def inside(root, path):
    """Follow the links of an extracted tree as the partition would, or None when they leave it or lead nowhere."""
    todo, done = list(reversed(PurePosixPath(path).parts[1:])), []
    hops = 0
    while todo:
        part = todo.pop()
        if part == "..":
            done = done[:-1]
            continue
        here = root.joinpath(*done, part)
        if here.is_symlink():
            target = PurePosixPath(os.readlink(here))
            hops += 1
            if hops > 40:
                return None
            if target.is_absolute():
                done, target = [], target.relative_to("/")
            todo += reversed(target.parts)
        elif here.is_dir():
            done.append(part)
        else:
            return None
    return root.joinpath(*done)


def tree_modules(root, dest):
    """The same selection from an extracted tree. A link in it is never opened, since it could point at the host."""
    pending = [(found, Path(path[1:])) for path in MODULE_PATHS if (found := inside(root, path))]
    seen, links = set(), []
    while pending:
        source, folder = pending.pop()
        for item in sorted(source.iterdir()):
            rel, status = folder/entry(item.name), item.lstat()
            if stat.S_ISDIR(status.st_mode) and item not in seen:
                seen.add(item)
                pending.append((item, rel))
            elif stat.S_ISLNK(status.st_mode) and item.name.endswith(".ko"):
                links.append(str(rel))
            elif stat.S_ISREG(status.st_mode) and wanted(item.name):
                store(dest, rel, status.st_size, item.read_bytes)
    return links


def modules(image, dest):
    kind = filesystem(image)
    if kind == "ext":
        links = ext_modules(image, dest)
    else:
        with tempfile.TemporaryDirectory(dir=image.parent) as tmp:
            links = tree_modules(unpack(image, kind, Path(tmp)), dest)
    return dict(filesystem=kind, modules=sum(1 for p in dest.rglob("*.ko")), symlinks_skipped=links)


def tree(dest, rel, blob):
    path = dest/rel
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(blob)
    result = dict(file=rel, sha256=sha256(blob).hexdigest())
    check = subprocess.run(["dtc", "-q", "-I", "dtb", "-O", "dts", "-o", "/dev/null", str(path)],
                           capture_output=True)
    if check.returncode:
        raise ConfigError(f"invalid {rel}: {check.stderr.decode(errors='replace')}")
    for key, kind in (("model", "s"), ("compatible", "s"), ("qcom,msm-id", "x"), ("qcom,board-id", "x")):
        value = subprocess.run(["fdtget", "-t", kind, str(path), "/", key], capture_output=True)
        if not value.returncode:
            result[key] = value.stdout.decode(errors="replace").strip()
    return result


def extract(ota, dest, partitions):
    from . import image
    if len(set(ota.namelist())) != len(ota.namelist()):
        raise ConfigError("duplicate ZIP entries")
    kernel, info = image.boot(read_entry(ota, "boot.img", 256 << 20))
    raw, trees = image.split(kernel)
    if raw[36:40] != image.ZIMAGE:
        raise ConfigError("import-ota expects an ARM zImage")
    image.unpack(raw)
    (dest/"zImage").write_bytes(raw)
    info["kernel_sha256"] = sha256(raw).hexdigest()
    info["dtbs"] = [tree(dest, f"dtb/{i:03}.dtb", blob) for i, blob in enumerate(trees)]
    tables = [n for n in ("dtbo.img", "firmware-update/dtbo.img") if n in ota.namelist()]
    if len(tables) > 1:
        raise ConfigError("ambiguous DTBO images")
    if tables:
        entries = image.overlays(read_entry(ota, tables[0], 64 << 20))
        info["overlays"] = [dict(tree(dest, f"dtbo/{i:03}.dtbo", blob), **fields)
                            for i, (blob, fields) in enumerate(entries)]
    meta = "META-INF/com/android/metadata"
    if meta in ota.namelist():
        info["metadata"] = dict(line.split("=", 1) for line in read_entry(ota, meta, 65536).decode().splitlines()
                                if line.startswith(("post-build=", "pre-device=", "ota-type=")))
    info["partitions"] = {}
    (dest/"modules").mkdir()
    for name in partitions:
        if not re.fullmatch("[a-z0-9_]+", name):
            raise ConfigError(f"invalid partition {name}")
        with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
            file = Path(tmp)/"partition.img"
            partition(ota, name, file)
            info["partitions"][name] = modules(file, dest/"modules"/name)
    return info


def extract_payload(stream, dest, partitions, kernel_name="Image"):
    """Extract kernel, DTBs/DTBOs, and module partitions from an A/B payload.bin stream."""
    from . import image, payload
    block_size, data_offset, parts = payload.parse_manifest(stream)
    if "boot" not in parts:
        raise ConfigError("payload.bin has no boot partition")
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        boot_img = Path(tmp)/"boot.img"
        payload.extract_partition(stream, block_size, data_offset, parts["boot"], boot_img)
        kernel, info = image.boot(boot_img.read_bytes())
        raw, trees = image.split(kernel)
        image.unpack(raw)
        (dest/kernel_name).write_bytes(raw)
        info["kernel_sha256"] = sha256(raw).hexdigest()
        info["dtbs"] = [tree(dest, f"dtb/{i:03}.dtb", blob) for i, blob in enumerate(trees)]
        if "vendor_boot" in parts:
            vb_img = Path(tmp)/"vendor_boot.img"
            payload.extract_partition(stream, block_size, data_offset, parts["vendor_boot"], vb_img)
            vb_trees, vb_info = image.vendor_boot(vb_img.read_bytes())
            info["vendor_boot"] = vb_info
            base_idx = len(info["dtbs"])
            info["dtbs"].extend(tree(dest, f"dtb/{base_idx+i:03}.dtb", blob) for i, blob in enumerate(vb_trees))
        if "dtbo" in parts:
            dtbo_img = Path(tmp)/"dtbo.img"
            payload.extract_partition(stream, block_size, data_offset, parts["dtbo"], dtbo_img)
            entries = image.overlays(dtbo_img.read_bytes())
            info["overlays"] = [dict(tree(dest, f"dtbo/{i:03}.dtbo", blob), **fields)
                                for i, (blob, fields) in enumerate(entries)]
        info["partitions"] = {}
        (dest/"modules").mkdir()
        for name in partitions:
            if not re.fullmatch("[a-z0-9_]+", name):
                raise ConfigError(f"invalid partition {name}")
            if name not in parts:
                continue
            part_img = Path(tmp)/f"{name}.img"
            payload.extract_partition(stream, block_size, data_offset, parts[name], part_img)
            info["partitions"][name] = modules(part_img, dest/"modules"/name)
    return info


def capture(dev, path):
    cfg = dev.raw.get("firmware", {})
    dest = dev.work/"stock"
    kernel_name = dev.stock_kernel.name if dev.stock_kernel else ""
    if dev.stock != dest/"modules" or dev.stock_kernel != dest/kernel_name or kernel_name not in ("zImage", "Image"):
        raise ConfigError('import-ota needs stock.modules = "stock/modules" and stock.kernel = "stock/zImage" or "stock/Image"')
    if dest.exists() or dest.is_symlink():
        raise ConfigError(f"{dest} already exists, choose an unused work directory")
    digest = sha256()
    with path.open("rb") as stream:
        while buf := stream.read(1 << 20):
            digest.update(buf)
    actual = digest.hexdigest()
    if cfg.get("sha256", actual) != actual:
        raise ConfigError(f"firmware SHA-256 mismatch: {actual}")
    with tempfile.TemporaryDirectory(dir=dev.work) as tmp:
        stage = Path(tmp)/"stock"
        stage.mkdir()
        with path.open("rb") as probe:
            magic = probe.read(4)
        if not cfg.get("member") and magic == b"CrAU":
            with path.open("rb") as stream:
                info = extract_payload(stream, stage, cfg.get("partitions", ["vendor_dlkm", "vendor", "system"]), kernel_name)
        else:
            with archive(path, cfg.get("member")) as ota:
                if "payload.bin" in ota.namelist():
                    with tempfile.TemporaryFile(dir=tmp) as extracted:
                        with ota.open("payload.bin") as src:
                            while chunk := src.read(1 << 20):
                                extracted.write(chunk)
                        extracted.seek(0)
                        info = extract_payload(extracted, stage, cfg.get("partitions", ["vendor_dlkm", "vendor", "system"]), kernel_name)
                else:
                    info = extract(ota, stage, cfg.get("partitions", ["vendor", "system"]))
        if not any(p["modules"] for p in info["partitions"].values()) and not dev.raw.get("release", {}).get("kernel_only"):
            raise ConfigError("no modules found, check firmware.partitions or set release.kernel_only for a kernel-only capture")
        info.update(archive=path.name, sha256=actual, member=cfg.get("member"))
        (stage/"inventory.json").write_text(json.dumps(info, indent=2)+"\n")
        stage.rename(dest)
    return dest/"inventory.json"

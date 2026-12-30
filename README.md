# Kernel Rebuild

Rebuild Android kernels, vendor modules, and device trees from donor sources. Compare the results with stock firmware and assemble separate Git repositories that build together with Kbuild or Kleaf.

Run the CLI directly. For Codex or Claude Code, copy this repository into your skills directory as `kernel-rebuild`. See the [skill](SKILL.md) and [starter prompt](STARTER.md).

Whole kernels work too, not only modules. Two guides lead through it:

- [Whole ARM kernels](references/whole-kernel.md), with drivers built into the image. The [DJI RC RM330 example](examples/rm330.toml) starts from the firmware archive. [Recovering built-in drivers](references/legacy-arm.md) is the detailed reference.
- [ARM64 kernels](references/arm64-kernel.md), including Clang LTO and CFI.

Whole-kernel support is beta. Many of the specialised ARM tools grew out of one device and may need changes for another. Nothing in this repository flashes a device.

## Quick start

On Linux or WSL2 with Python 3.10+, compare two ARM or ARM64 modules from the repository root. Substitute your own paths.

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -e ".[modern]"
kr compare stock/driver.ko rebuilt/driver.ko
```

(Or install `requirements.txt` and invoke `python3 kr.py` directly.) Add `--json` for machine-readable output on `compare`, `init`, `facts`, `next`, `doctor`, `leads`, and `status`. A match returns exit code 0. A difference returns 1.

Full builds need Git, Make, `patch`, a kernel toolchain, and tens of gigabytes on a Linux filesystem. Avoid spaces in build paths. Use trusted donors since build rules execute code.

```sh
device="$HOME/kernel-projects/my-device"
kr -d "$device/device.toml" init /path/to/extracted-firmware
kr -d "$device/device.toml" facts
```

Or copy [device.example.toml](device.example.toml) manually. `import-ota` supports both legacy block OTAs and modern A/B `payload.bin` OTAs; module partitions may be ext2/3/4, EROFS (needs erofs-utils 1.5 or later) or SquashFS; kernel extraction supports Android boot headers v0–v4, `vendor_boot`, and gzip/LZ4/XZ/ZSTD compression. See [krlib/README.md](krlib/README.md) for the codebase architecture map.

Use `reports/facts.json` and `reports/modules.tsv` to [find donors](references/finding-donors.md). Pin their Git revisions and build the base kernel before running `doctor`.

## Command reference

Run `python3 kr.py -d DEVICE.toml COMMAND`. Append `--help` to any command for options.

| Commands | Purpose |
| --- | --- |
| `init`, `import-ota`, `compare-kernel` | Scaffold `device.toml` from a firmware dump, import a block or A/B `payload.bin` OTA, or compare Linux payloads and appended device trees. |
| `builtins`, `builtin-edit`, `native WORKSPACE --builtins` | Locate built-in symbols, edit private copies of pinned source files and compare a fresh kernel build. |
| `recover NAME`, `recover --discover`, `recover --missing-from IMAGE` | Infer ARM callback C, compile twice and verify against stock. Add `--check` to replay saved results. |
| `next` | Read the reports, group what is open by cause, and name the next command. |
| `facts`, `doctor` | Inventory firmware and check the base config, compiler, symbols, and version checksums. |
| `compiler-trial` | Measure candidate compilers on a small sample. Broad commands stop until the [compiler](references/compiler.md) matches stock. |
| `profile-corpus`, `explain-drift` | Count proven functions in the [whole kernel](references/whole-kernel.md) and find causes shared by several functions. |
| `tool kernel_report` | List what is open in a linked [ARM](references/whole-kernel.md#the-last-few-hundred) or [ARM64 kernel](references/arm64-kernel.md) by shared cause and source file, with missing settings and symbols. |
| `tool source_versions` | Try every version of a C file from Git histories and rank them by what they explain. `--open` does it for every open file. ARM and ARM64, no kernel link. |
| `tool patch_series`, `--trial NAME` | Keep kernel trials as patches in one source tree and build them incrementally with a memory guard. |
| `tool reclaim` | Show or remove the object files of finished outputs. |
| `tool [NAME]` | List or run every specialised check. The list and `tool NAME --help` need no `device.toml`. |
| `split-config`, `scratch` | Keep recipes in `experiments/` and one-off scripts in the work folder. |
| `layout`, `native` | Inspect project mounts and prebuilts. Build a pinned workspace in a disposable checkout. |
| `sweep`, `leads` | Find local donor recipes, try build fixes, rank candidates, and locate missing sources. |
| `edit`, `try`, `adopt` | Edit a private copy, rebuild it, and save the accepted recipe and patch. |
| `compare`, `status` | Compare two modules without a device config. Regenerate `STATUS.md` from a sweep. |
| `placement`, `dependencies` | Resolve repository ownership, shared inputs, and module providers. |
| `assemble`, `manifest`, `release-check` | Create local repositories, pin their commits, and verify a fresh checkout. |

## Split repositories

The [workspace guide](references/workspaces.md) covers mixed donors, binary approvals, and native builds. The MediaTek GKI profile uses this layout.

```text
common/                          Android common kernel
kernel_device_modules-6.12/      Device drivers and board trees
vendor/mediatek/kernel_modules/  Vendor packages
```

Preview with `assemble --dry-run`. After `assemble`, review and commit each project before running `manifest`. `release-check` verifies the build, providers, and declared artifacts. Add `--audit-only` to skip compilation or `--require-match` to reject stock differences. Nothing is pushed or flashed.

## Tested configurations

| Kernel | Architecture | Local results |
| --- | --- | --- |
| [RM330 4.9.227-perf+](examples/rm330.toml) | ARM | Whole kernel. All 45,486 functions agree with stock. The image and all 22 modules equal stock except for build IDs, module signatures and debug data, in two clean builds. |
| [Essential GEM 4.14.170](references/arm64-kernel.md#essential-gem-results) | ARM64, Clang LTO and CFI | The kernel image, all five device tree entries and the WLAN module matched stock byte for byte. The other 30 modules matched after stripping debug data. |
| [Linux 4.18](examples/linux-4.18.toml) | ARM and ARM64 | MT6580 and MT8173 DTBs reproduced across two clean builds each. |
| [MID7021 4.19.191](examples/mid7021.toml) | ARM | Built `zImage`, the MT6765 tree, and eight of ten vendor modules. One module matched. `fpsgo` and `hcnstub` remain missing. |
| [SN515AR 6.12.38](examples/sn515ar.toml) | ARM64 | Android 16 Kleaf build covered all 502 stock module names. Of 518 packaged copies, 447 matched, 57 differed in metadata, nine in ABI, and five in code or data. |

Six SN515AR performance modules still use 12 precompiled objects. The generic, Qualcomm GKI, and Samsung Exynos [profiles](profiles/) are layout templates. None of these results has been verified on hardware.

For [standalone device trees](references/workspaces.md#legacy-device-trees), install `device-tree-compiler` and configure the 4.18 example. Run `python3 kr.py -d device.toml native linux --dtbs-only`. Find retained outputs and hashes in `reports/dtbs.json`.

## Troubleshooting and tests

A `match` means the normalized ELF comparison passed. Raw bytes, signatures, and local build labels can differ. See [mismatch causes](references/mismatch-causes.md) for `meta-diff`, `abi-diff`, and `code-diff`. For `invalid-elf`, check the input. For `build-failed` or `no-recipe`, inspect the build log or run `leads`.

Run `python3 -m unittest discover -s tests -v` with Clang, LLVM, AArch64 GCC, e2fsprogs, device-tree-compiler and the Python requirements installed. For [device checks](tests/test_devices.py), set `KR_RM330`, `KR_SN515AR` or `KR_MID7021` to your imported `device.toml`. For optional artifact checks use `KR_SN515AR_BUILD` or `KR_MID7021_BUILD` for the build root. Tests that need such a device are skipped without it.

## License

[MIT](LICENSE). The `tools/*.cpp.patch` files change LLVM 8 and stay under [LLVM's license](tools/LICENSE-LLVM.txt). Kernel source that you rebuild, and patches made from it, keep the license of the kernel or vendor.

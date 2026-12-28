# Kernel Rebuild

Rebuild Android kernels, vendor modules, and device trees from donor sources. Compare the results with stock firmware and assemble separate Git repositories that build together with Kbuild or Kleaf.

Run the CLI directly. For Codex or Claude Code, copy this repository into your skills directory as `kernel-rebuild`. See the [skill](SKILL.md) and [starter prompt](STARTER.md).

## Quick start

On Linux or WSL2 with Python 3.10+, compare two ARM or ARM64 modules from the repository root. Substitute your own paths.

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 kr.py compare stock/driver.ko rebuilt/driver.ko
```

Add `--json` for per-function details. A match returns exit code 0. A difference returns 1.

Full builds need Git, Make, `patch`, a kernel toolchain, and tens of gigabytes on a Linux filesystem. Avoid spaces in build paths. Use trusted donors since build rules execute code.

```sh
device="$HOME/kernel-projects/my-device"
mkdir -p "$device"
cp device.example.toml "$device/device.toml"
```

In the copied [template](device.example.toml), point `stock.modules` at extracted `.ko` files grouped by partition. Set `stock.kernel` to an extracted `Image` or `zImage`, or omit it. Relative paths resolve under `work`. Keep captures private.

```sh
python3 kr.py -d "$device/device.toml" facts
```

Use `reports/facts.json` and `reports/modules.tsv` to [find donors](references/finding-donors.md). Pin their Git revisions and build the base kernel before running `doctor`.

## Command reference

Run `python3 kr.py -d DEVICE.toml COMMAND`. Append `--help` to any command for options.

| Commands | Purpose |
| --- | --- |
| `facts`, `doctor` | Inventory firmware and check the base config, compiler, symbols, and version checksums. |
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
| [Linux 4.18](examples/linux-4.18.toml) | ARM and ARM64 | MT6580 and MT8173 DTBs reproduced across two clean builds each. |
| [MID7021 4.19.191](examples/mid7021.toml) | ARM | Built `zImage`, the MT6765 tree, and eight of ten vendor modules. One module matched. `fpsgo` and `hcnstub` remain missing. |
| [SN515AR 6.12.38](examples/sn515ar.toml) | ARM64 | Android 16 Kleaf build covered all 502 stock module names. Of 518 packaged copies, 447 matched, 57 differed in metadata, nine in ABI, and five in code or data. |
| [standalone device trees](references/workspaces.md#legacy-device-trees)|Any| install `device-tree-compiler` and configure the 4.18 example. Run `python3 kr.py -d device.toml native linux --dtbs-only`. Find retained outputs and hashes in `reports/dtbs.json`.|

## Troubleshooting and tests

A `match` means the normalized ELF comparison passed. Raw bytes, signatures, and local build labels can differ. See [mismatch causes](references/mismatch-causes.md) for `meta-diff`, `abi-diff`, and `code-diff`. For `invalid-elf`, check the input. For `build-failed` or `no-recipe`, inspect the build log or run `leads`.

Run `python3 -m unittest discover -s tests -v` with Clang, AArch64 GCC, and `dtc`. For [device checks](tests/test_devices.py), point `KR_SN515AR` or `KR_MID7021` at your `device.toml` and `KR_SN515AR_BUILD` or `KR_MID7021_BUILD` at the build root.

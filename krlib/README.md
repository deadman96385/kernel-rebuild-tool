# `krlib/` Architecture Map

`krlib/` contains both the general-purpose kernel rebuild engine and specialized legacy ARM32 recovery tools. Use this map to navigate the library without getting lost in legacy modules.

## Core Engine (all devices)
- `config.py` — `device.toml` parsing, path expansion, donor pinning, rule matching
- `stock.py` — stock firmware inventory, IKCONFIG extraction, `Module.symvers` & ABI auditing
- `elfmod.py` — relocation- and address-normalized `.ko` comparison (ARM & ARM64)
- `toolchain.py` — compiler identification (`.comment` + banner), compiler gate, `compiler-trial`
- `image.py` — Android boot image (v0–v4), `vendor_boot`, zImage/DTB splitting, gzip/LZ4/XZ/ZSTD unpack
- `ota.py` — full block OTA (`.transfer.list`/`.new.dat.br`) and A/B `payload.bin` extraction. Reads module partitions as ext2/3/4, EROFS or SquashFS
- `next_step.py` — report aggregator and next-command recommender
- `toolbox.py` — categorized discovery and dispatch for `kr.py tool`
- `init_device.py` — `kr.py init` firmware auto-detection and `device.toml` scaffolding

## Vendor Modules (Kbuild / Kleaf)
- `recipes.py` — static Starlark (`BUILD.bazel`) and Kbuild (`Makefile`) recipe discovery
- `build.py` — isolated module builds, header shadowing/overlays, content-addressed caching, patch generation
- `repair.py` — automatic build-log and inline-stub repair flags during `sweep`

## Whole Kernels (ARM64 & ARM)
- `kernel_image.py`, `kernel_report.py`, `image_diff.py` — fast linked-kernel comparison & byte-level diff
- `arm64_aligned.py`, `arm64_flow.py`, `arm64_sites.py` — ARM64 ADRP/switch/CFI resolution
- `kernel_arm.py`, `kernel_bugs.py`, `kernel_calls.py`, `kernel_debug.py`, `kernel_drift.py`, `kernel_exports.py`, `kernel_patterns.py`
- `source_versions.py`, `try_source.py`, `donor_base.py` — Git-history file-version attribution without linking
- `patch_series.py`, `link_guard.py`, `reclaim.py` — single-tree incremental patch series & LTO memory guard

## Split Release Repositories
- `workspace.py`, `plan.py`, `assembly.py`, `native.py`, `release.py` — workspace layout, placement, dependency audit, repo assembly, manifest pinning, and `release-check`

## Legacy ARM32 Recovery & Optional Adapters
- `adapters.py` — lazy registry for chip-specific adapters (e.g., `focaltech.py`)
- `corpus_*.py`, `scout_*.py`, `bundle_*.py`, `module_*.py`, `arm_*.py`, `source_trial.py`, `recover.py`, `linked.py`, `calibration.py`, `policy_*.py`, `adc_recovery.py`, `unit_*.py` — specialized legacy ARM32 built-in driver recovery (reached via `kr.py legacy` and `kr.py tool`).

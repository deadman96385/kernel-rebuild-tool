---
name: kernel-rebuild
description: Rebuild Android kernels, built-in drivers and vendor modules from pinned donor trees and stock firmware. Use for legacy ARM controllers, phones, tablets, stock-equivalent kernel source, donor comparison, GKI/KMI mismatches and mainline ports.
---

# Kernel rebuild

`kr.py` does the repeatable work: inventory, base checks, building every module from every donor, comparing, ranking and recording. You choose donors, explain the differences that are left, and write the source edits.

Run it on Linux or WSL with the build output on a Linux filesystem. It needs Python 3.10+, `pyelftools`, `git`, `patch` and the kernel's own toolchain.

```
python3 <this skill's folder>/kr.py -d <device>/device.toml <command>
```

From Windows, call it through WSL with `/mnt/c/...` paths.

A device folder holds `device.toml`, plus what the tool writes: `reports/`, `STATUS.md` and `modules/` (one recipe and at most one patch per module). Corrected shared headers go in `include/<donor name>/`. Large files go in `work`.

## Choose your path

| Target | When to use | Golden-path commands | Guide |
| --- | --- | --- | --- |
| **GKI / Vendor Modules** | Modern Android (5.10–6.12+) with `.ko` modules in `vendor_boot` / `vendor_dlkm` | `init` → `facts` → `doctor` → `sweep` → `edit`/`try`/`adopt` → `assemble`/`release-check` | Phases 1–7 below |
| **Whole ARM64 Kernel** | Built-in ARM64 drivers, Clang LTO/CFI | `init` → `facts` → `doctor` → `tool patch_series` → `tool kernel_report` → `tool source_versions` → `tool image_diff` | [arm64-kernel.md](references/arm64-kernel.md) |
| **Legacy ARM32 Kernel** | Legacy 32-bit ARM with built-in drivers or block OTAs | `import-ota` → `facts` → `doctor` → `builtins`/`recover`/`profile-corpus` (or `kr.py legacy`) | [whole-kernel.md](references/whole-kernel.md) |

Use `--json` on `init`, `facts`, `next`, `doctor`, `leads`, `status`, and `compare` for machine-readable output. Run `kr.py tool` for the categorized tool list.

## Phases

Run `next` (or `next --json`) at the start of a session, after each batch and after a context reset. It reads the reports, groups what is open by cause and names the next command.

Do them in order. Each gate exists because skipping it cost hours in the past.

**1. Facts.** Run `kr.py -d <device>/device.toml init <dump_dir>` (or copy `device.example.toml` and set `[stock]`). `import-ota` supports both legacy block OTAs and modern A/B `payload.bin` OTAs; `image.py` reads Android boot v0–v4, `vendor_boot`, and gzip/LZ4/XZ/ZSTD kernels. Run `facts`. Check for an embedded config, compiler and Git suffix. Older banners can omit the commit. Use `/proc/modules` (`stock.loaded`) when available to distinguish loaded modules from packaged ones. Search for donors as described in [finding-donors.md](references/finding-donors.md). Start with the same SoC, kernel branch and board parts. List the base kernel as the last donor, since vendors also ship upstream modules.

**1a. Source layout.** Read [workspaces.md](references/workspaces.md). Group donors by release and record each project, full Git revision, native mount and role. Run `layout` before making placement decisions. Use manifests, Kleaf, Kbuild, stock compiler paths and sibling trees as evidence. A reused module keeps its original subsystem path. Place reconstructed sources beside their subsystem peers. Never invent a device-wide driver directory. Keep product names in genuine board configuration, board DTS and device-specific code.

**2. Base kernel, gate 1.** Build the base with the exact compiler and host tools, then run `doctor` until it passes. Do not work on modules before that. A wrong base makes every later comparison wrong. `facts` names the compiler from the stock modules, because the kernel banner can hide the vendor. With the wrong compiler, `sweep` and the recovery commands refuse to start. Measure candidates with `compiler-trial` and follow [compiler.md](references/compiler.md). Never record an exception only to get past the gate.

**3. Boot test, gate 2.** Give the user the rebuilt base kernel with the *stock* modules, and what to check. The user does any flashing. Record the answer under `[boot_test]`. Continue with phase 4 while waiting, but keep "never booted" visible in every report. Ask again after each large batch of adopted modules.

**4. Full sweep.** Run `sweep` with all donors before touching any single module. Then:
- Build failures first. One missing include or option usually explains many. Fix it once in `[build] includes` or a `[[rule]]`.
- `reports/shared-gaps.tsv` next: one missing provider or option shared by many modules.
- `leads` for modules without a recipe.
- Sweep again. Adding a good donor usually gains more than hand-fixing.
- `edit` and `adopt` the matches. No source change is needed for these.

Repeat until a round gains little, then start phase 5. New donors can still be added at any time.

**5. Single modules.** Work down `STATUS.md`. For each: `edit NAME`, change the files in the printed tree, `try NAME`, repeat, `adopt NAME`. The hint in the report points to a section of [mismatch-causes.md](references/mismatch-causes.md). Compare with Ghidra only when the function report is not enough. If a fix would apply to other modules, make it a `[[rule]]`.

**6. Finish every module.** The goal is zero open modules in `STATUS.md`. Being 99% done, slow progress, or a hard module is not a reason to stop, to keep the stock module, or to ask whether the rest is worth it.

The only difference that may remain is debug text: warning line numbers, `__LINE__` in a log call, or the source hash. `adopt NAME --debug-only "how it was confirmed"` checks this and refuses anything else. Check every constant it lists against the source, because a line number and a real value look the same.

When a module resists, change the method, not the goal:
1. Diff the file across all donors and their full history, including other branches, kernel versions and sibling chips.
2. Look for a new donor with the same driver or part, including the chip maker's own releases. See [finding-donors.md](references/finding-donors.md).
3. Fix the provider first if a type, version or import differs.
4. Go function by function. Take the smallest changed function in the `try` report, read the stock version in Ghidra, and correct the source until that function matches. Then take the next.
5. With no source at all, reconstruct the module from the stock binary, starting from the closest sibling driver. Use its strings, symbols, tables, device tree nodes and imports.
6. If the C is equal in meaning but the bytes are not, look at declaration order, types, inlining, options and compiler flags.

Write what was tried and the exact remaining difference in `notes/NAME.md`. **Rotation guardrail:** if 3 distinct hypotheses on a single module fail to close the diff, stop iterating on it, record the exact remaining diff and hypotheses tried in `notes/NAME.md`, and rotate to the next open module. Batch any missing proprietary blobs or user-only inputs into one concise question while continuing with the other modules.

**7. Source release.** Keep recovery records, scripts and isolated trial files outside all release projects. Run `placement` and `dependencies` throughout recovery. Check original labels, shared headers, Kconfig, per-object flags, providers and every shipped input. Resolve conflicts explicitly. Do not satisfy a release build with the stock provider tables used by isolated trials.

Run `assemble --dry-run` first. Inspect the result and assemble in a fresh directory. Keep the donor history and native build rules where possible. Review and commit only when requested. Run `manifest` on clean local repositories and `release-check` with declared tools. Check the kernel, modules and board DT outputs against every selected stock copy. Use `--require-match` for strict equivalence. Report build success, remaining comparisons and hardware state independently. An audit-only check leaves the build unverified.

For legacy Kbuild trees, use `native WORKSPACE --dtbs-only` to compile the selected board targets with their pinned source and defconfig. See [legacy device trees](references/workspaces.md#legacy-device-trees). Check the board identity and compare the relevant stock blob before claiming device parity.

**8. Upstream.** This follows the stock rebuild and does not replace unfinished modules. Use the recovered source as the specification. Start with what boots to a serial console: device tree, clocks, pinctrl, UART, storage. Aim for behaviour and upstream style, not identical bytes.

## Rules

- **A match is a static result.** It means the module's code, data, relocations, imports and versions equal stock. It does not mean it was tested on hardware.
- **Never edit donors or the base.** To change a header for one module, put a copy in `kr-shadow/<include path>` in its edit tree. `sweep` refuses a donor that is modified or on another revision. Edits live in `work/edits` and end up in `modules/*.patch`.
- **Reconstruct from evidence, do not fake a match.** Source written from the stock binary's behaviour is expected. Padding, dummy code or edited reports are not. Do not embed stock machine code as arrays unless the user allows it, and list it separately if they do.
- **Replay tests only where the code differs.** Emulating a rebuilt function that is already identical proves nothing new. Use them while a reconstructed function still differs, or as a specification for an upstream driver.
- **Check once per batch.** `try` while iterating, one full `sweep` before a commit.
- **No new per-module scripts.** Check `tool` first. If `kr.py` lacks something general, add it there with a test. One-off questions go in `scratch NAME`, with the result written down. Device facts belong in `device.toml`, recipes in `experiments/`.
- **One series, no copies.** Record kernel trials with `tool patch_series` and select one with `--trial`. Do not clone the tree, copy `device.toml` or write a staging script per trial.
- **No hand-written counts.** Point to `STATUS.md`. Every report states how many modules are still open.
- **Commit** a batch of adopted modules or one shared fix at a time, only if the user asked for commits.
- **Ask before** flashing, changing security settings, publishing, or sharing dumps.

## Long sessions

State belongs in files, because summaries lose it. Keep `NOTES.md` in the device folder with four short lists: the goal, decisions by the user, finished requests, next step. Read it after every context reset. Do not answer a finished request again.

## Parallel agents

Split by module family after phase 4, never before. Give each agent a list of module names, the `edit`/`try` commands and phase 6. An agent does not hand a module back as "good enough". `edit` folders are per module, so agents do not collide. Several `try` runs can go at once. Only the lead changes `device.toml`, runs `sweep` and runs `adopt`. An agent reports module, status, cause, and whether the fix is general.

## Changing the kit

Run `python3 -m unittest discover -s tests -v`. Run the [optional device checks](README.md#troubleshooting-and-tests) when the local sources are available.

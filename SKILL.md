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

## Phases

For a clean legacy ARM delivery, use the [independent source workflow](references/independent-source.md). Keep per-function evidence, clean rebuilds, exact file equality, ABI compatibility and live hardware evidence separate. Publish a staged census only after checking every earlier queue and preserving each prior verification.

When several recovery passes are running, use the [parallel scouting workflow](references/legacy-arm.md#scout-several-families-in-parallel). Screen archived builds before starting new ones. Rank recurring immediates, check shared headers against multiple consumers, and trace module load order on held-out source files. Deduplicate candidate locations against an immutable checkpoint and keep export conflicts out of the recovery count.

For a whole-kernel progress report after a linked ARM trial, run [profile-corpus RUN](references/legacy-arm.md#profile-the-whole-stock-image) and open `reports/corpus/RUN/index.html`. Review the largest open areas, stock-only ranges and separate module inventory. Select **One open location per file** to isolate remaining bodies. Run `explain-order RUN` for recurring A32 instruction order differences. Treat those as open leads. For [independent linked builds](references/legacy-arm.md#compare-independent-linked-builds), use `preserve-genksyms` for tree-wide filename mappings and check the complete export table before combining results. Replay with `--check`. Keep verified function bodies separate from whole-driver readiness.

For [source-backed external modules](references/legacy-arm.md#rebuild-external-arm-modules-from-source), configure pinned module trials. Use `capture-module-sources TRIAL DIRECTORY STEM` for common legacy Kbuild inputs. The profile builds each trial twice, preserves per-build results and counts overlapping function matches once.

For ARM register save and restore differences, test a whole-build compiler preference on separate known-source controls and replay the holdout. See [compiler calibration](references/legacy-arm.md#calibrate-arm-compiler-choices). A compiler experiment never changes the comparison rules. Keep the actual stock compiler and integration status explicit.

When packaged modules name a compiler release, [benchmark it in isolation](references/legacy-arm.md#evaluate-an-external-arm-compiler) on pinned controls, holdouts and archived C revisions. Keep the original reports, map all altered header consumers and check complete callers for inlined behavior. Separate archive and registration evidence from verified function counts.

For I2C devices, check [inline register recovery](references/legacy-arm.md#recover-i2c-probes-and-inline-register-writes) and `i2c_candidates` in the stock-only inventory. Include interrupt callbacks, inspect the device-tree evidence and replay the probe error paths.

For a partial C donor, use [source-trial](references/legacy-arm.md#compare-partial-c-donors) to rebuild and compare the full stock selection, including unprefixed helpers. Track inline sites through their enclosing bodies. Keep missing source, short functions and unresolved data explicit.

For a recovered platform, I2C or procfs driver with agreeing header trials, use [linked kernel verification](references/legacy-arm.md#verify-built-ins-in-a-linked-kernel). Run `link-trial RUN` on a private checkout, then `verify-linked RUN NAME` for each selected driver and `audit-linked RUN` for imported driver objects, initcall order, shared state and module versions. Replay both reports with `--check`. Pass `--preserve-imports EARLIER_RUN` to `audit-linked` to check imported symbol coverage and retain all earlier matches. Use `explain-linked RUN` to trace local branch distances and store order in audited imports. Run `audit-controls RUN` for the whole configured control objects and replay it with `--check`. Keep unresolved callers, hardware behavior and release readiness separate.

For AI-assisted reconstruction, treat proposed C as a hypothesis. Check field accesses against callback owners and donor headers. Turn common observations into bounded rules, test incorrect variants, and replay previously agreeing functions on the available devices. Check the separate kernel trial and table verdicts when present. Emulated samples never close a strict mismatch. See [iterating on open callbacks](references/legacy-arm.md#iterate-on-open-callbacks).

For dual-supply initializers with a shared success path, try [recover NAME --join-scheduling](references/legacy-arm.md#replay-shared-success-paths-in-supply-initialization). Review the independent donor controls and replay both builds. Keep unresolved OF table sizes open.

For missing ARM built-ins, begin with [automatic source trials](references/legacy-arm.md#automatic-source-trials). Run `recover --missing-from IMAGE` against the linked donor, `recover --discover` for unnamed sysfs families, or `recover NAME` for one device group. Repeat with `--check` and record the compiler digest. Read the generated TSV before writing code. Verify accepted field accesses against donor structures and focus manual reconstruction on open functions. Never treat a set of isolated callback matches as an entire driver.

For a driver with little or no source, define a \`[drivers.NAME]\` group. Run \`driver NAME\` for annotated ARM instructions, callback pointers, strings, direct calls and device tree evidence. Cross-check against the pinned subsystem headers. Reconstruct a small C unit and compile it separately, then run \`driver NAME --object FILE.o --only GLOB\`. Check every unresolved relocation and missing function. Move supported changes into the native source tree through \`builtin-edit\`. Keep evidence, object trials and partial source outside the release. Only a fresh linked build can verify integration.

For a legacy ARM kernel, first read [Recovering built-in drivers](references/legacy-arm.md). Use `import-ota` for a compatible full update. Run `builtins` to inventory linked text even when no .ko files exist. During base recovery, use `builtins --only GLOB --donor NAME`, `builtin-edit` and `native WORKSPACE --builtins` to find source, apply private edits and compare the linked result. Recover one driver family at a time, including its Kconfig, Kbuild, OF bindings, data and callers. Record unresolved names, input revisions and remaining differences. A named text span can include padding or references. Inlined functions need their callers checked. Review the edits before setting `builtins.integrate` for assembly. Keep base and module verification separate.

Do them in order. Each gate exists because skipping it cost hours in the past.

**1. Facts.** Copy `device.example.toml` and set `[stock]`. Run `facts`. Check for an embedded config, compiler and Git suffix. Older banners can omit the commit. Use `/proc/modules` (`stock.loaded`) when available to distinguish loaded modules from packaged ones. Search for donors as described in [finding-donors.md](references/finding-donors.md). Start with the same SoC, kernel branch and board parts. List the base kernel as the last donor, since vendors also ship upstream modules.

**1a. Source layout.** Read [workspaces.md](references/workspaces.md). Group donors by release and record each project, full Git revision, native mount and role. Run `layout` before making placement decisions. Use manifests, Kleaf, Kbuild, stock compiler paths and sibling trees as evidence. A reused module keeps its original subsystem path. Place reconstructed sources beside their subsystem peers. Never invent a device-wide driver directory. Keep product names in genuine board configuration, board DTS and device-specific code.

**2. Base kernel, gate 1.** Build the base with the exact compiler and host tools, then run `doctor` until it passes. Do not work on modules before that. A wrong base makes every later comparison wrong.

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

Write what was tried and the exact remaining difference in `notes/NAME.md`. If an approach is exhausted, work on another open module and return with a fresh approach. It stays open. If something only the user can supply is missing, ask for that one thing and continue with the other modules.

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
- **No new per-module scripts.** If `kr.py` lacks something general, add it there with a test. Device facts belong in `device.toml`.
- **No hand-written counts.** Point to `STATUS.md`. Every report states how many modules are still open.
- **Commit** a batch of adopted modules or one shared fix at a time, only if the user asked for commits.
- **Ask before** flashing, changing security settings, publishing, or sharing dumps.

## Long sessions

State belongs in files, because summaries lose it. Keep `NOTES.md` in the device folder with four short lists: the goal, decisions by the user, finished requests, next step. Read it after every context reset. Do not answer a finished request again.

## Parallel agents

Split by module family after phase 4, never before. Give each agent a list of module names, the `edit`/`try` commands and phase 6. An agent does not hand a module back as "good enough". `edit` folders are per module, so agents do not collide. Several `try` runs can go at once. Only the lead changes `device.toml`, runs `sweep` and runs `adopt`. An agent reports module, status, cause, and whether the fix is general.

## Changing the kit

Run `python3 -m unittest discover -s tests -v`. Run the [optional device checks](README.md#local-integration-tests) when the local sources are available.

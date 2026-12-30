# Recovering built-in ARM drivers

Start with an inventory, then work on one named driver at a time. A `CONFIG_…=y` driver is part of the linked kernel. An individual C function that was fully inlined has no independent text span. Recover it through its callers and check those callers after recompilation.

## Capture

Use Linux or WSL, Python 3.10+, the packages in `requirements.txt`, e2fsprogs and device-tree-compiler. Run from the kit directory. For the [RM330 example](../examples/rm330.toml), supply the local 01.03.2500 archive.

```sh
device="$HOME/kernel-projects/rm330"
mkdir -p "$device"
cp examples/rm330.toml "$device/device.toml"
kr() { python3 kr.py -d "$device/device.toml" "$@"; }
kr import-ota /path/to/V01.03.2500_rm330_dji_system.bin
kr builtins --only 'dji_*'
kr driver battery
kr driver s1
```

The importer accepts a full Android block OTA ZIP or the exact tar member in `firmware.member`, including a single plaintext IMaH chunk. The example pins the archive digest. It reads the v0–v2 Android kernel field, splits gzip ARM zImage and appended DTBs, validates each tree with dtc, and reads Android DTBO tables. It reconstructs one temporary partition at a time using full v2–v4 new, zero and erase operations, supporting plain or Brotli data. Allow space under work for one temporary partition. Incremental transfers and encrypted containers are unsupported. It detects the filesystem of each partition and never mounts it or executes package contents:

| Filesystem | Program | Ubuntu package |
| --- | --- | --- |
| ext2/3/4 | `debugfs` | `e2fsprogs` |
| EROFS | `fsck.erofs` 1.5 or later, else `extract.erofs` | `erofs-utils` (22.04 has 1.4, which cannot extract) |
| SquashFS | `unsquashfs` | `squashfs-tools` |

EROFS and SquashFS partitions are extracted whole for a moment, so allow space under work for their full contents too. A/B updates read `vendor_dlkm`, `vendor` and `system` by default. List others, such as `system_dlkm`, in `firmware.partitions`.

`work/stock/inventory.json` records hashes, board candidates and skipped module symlinks. Board strings alone cannot identify the tree selected at boot. The importer searches the conventional lib/modules directories of the listed partitions. It refuses to replace a capture. Rerun `kr facts` to refresh reports. For old modules without a modinfo name the tool checks the ARM module header. Use the stem in `reports/modules.tsv` for donor searches. The file column preserves packaging names.

For an existing capture, set `stock.kernel` to an Image, gzip zImage or legacy boot.img and `stock.modules` to the directory of extracted .ko files. With no packaged modules, explicitly set `release.kernel_only = true` and keep an empty modules directory. The kernel-only doctor checks the pinned base, compiler, config and release without claiming a module ABI result.

## Choose and pin the baseline

The example uses a [Qualcomm MSM8953 tree](https://github.com/CodeLinaro-mirror/la_kernel_msm-4.9/tree/04a74cdb1d9682dda06c54a08352baeaeb3a9581) as a candidate. The stock release lacks an exact Git suffix. Check the donor before running any build rules.

```sh
git clone --no-checkout --depth 1 -b LA.UM.8.6.2.c25 \
  https://github.com/CodeLinaro-mirror/la_kernel_msm-4.9.git "$device/work/donors/kernel-4.9"
git -C "$device/work/donors/kernel-4.9" checkout --detach 04a74cdb1d9682dda06c54a08352baeaeb3a9581
kr builtins --only 'dji_*' --donor msm
```

Repeat `--donor` to search more pinned sources. The references include callers and declarations. Inspect the surrounding subsystem, headers and sibling implementations. A missing hit says only that this checkout lacks the exact term. Recheck alternate names, tags and hardware bindings before concluding a driver needs reconstruction.

## Automatic source trials

Put `work` on a Linux filesystem with room for the donor and build. If it is a separate drive, optionally set top-level `work_mount = "/biggy"` alongside `work = "/biggy/kernel-work/my-device"`. The kit checks the mount before creating files. OTA partition scratch space, private build trees and compiled trials all use that filesystem.

```sh
kr recover --missing-from /path/to/donor/arch/arm/boot/zImage
kr recover --discover
kr recover battery
kr recover battery --check
```

| Selection | Inputs and scope |
| --- | --- |
| `--missing-from IMAGE` | Compare linked text names, then try every stock name absent in the donor. Compiler-generated names and renamed functions can appear in this set. |
| `--discover` | Identify sysfs callbacks from the stock image alone. Results can include drivers already published. |
| `NAME` | Limit trials to the shell globs in `drivers.NAME.symbols`. |

The classic ARM reader checks compressed symbol metadata and independent image anchors. On text-only kernels it requires references to the names, token table and token index inside the symbol expander. Discovery uses named device attributes where present. Otherwise it checks record layout, mode bits, attribute strings and callback pointers. An inferred record remains a hypothesis.

Recovery follows supported ARM register moves, loads, bit extraction, formatting calls and platform registration wrappers. It recognizes common traced readers, including GNU mcount instrumentation. It produces isolated C with provisional byte offsets, compiles in two independent directories, and checks the object bytes and relocation targets against stock. Unknown patterns, size differences, ambiguous names and unsupported references remain open. The method does not recover arbitrary control flow, infer complete structures, or verify runtime semantics.

Inspect `reports/recovery/<selection>.tsv` first. Each attempted function links to a line of the generated `.c` by number. The source can contain failed trials. Use the JSON for the individual verdicts, compiler, flags, hashes and immutable artifact directory. Generated trial files are disposable. Copy reviewed code into a private edit for integration, and replace provisional field offsets with validated types.

For reproducible runs set `[recovery]` with `compiler` pointing to Clang and `sha256` set to the compiler executable digest. Use the same Python dependencies. `--check` recompiles twice and compares the saved source, object, input digests and report. It fails on drift and preserves the earlier results. It can pass with open functions. Add `--require-all` to require agreement for every selected name. A run without `--check` updates the current report and retains earlier content-addressed trials.

### Iterate on open callbacks

Use the assembly and nearby data to propose an explanation for each open case. An AI assistant can suggest C, look for repeated instructions and compare the proposal with donor headers. Keep the evidence local. Capture repeated observations as rules with negative tests. Recompile and check every candidate, including those suggested by an assistant. A normal update on the same stock image, selection and donor comparison now refuses to drop an earlier agreement. To investigate a changed scope, use a separate group.

Discovery handles signed register displacements, pointer chains, narrow fields, strings, and a limited set of integer writes. Platform recovery joins a probe, its shutdown slot and a sysfs command through the same device attribute. It uses a contiguous resource allocation, validated error paths, the stock timer frequency and the ARM delay convention to emit typed GPIO and regulator fields and delay calls. These templates cover particular ARM instruction layouts. Recheck the headers and object lifetime before using this code. An inline helper has evidence only through the callers that include it.

For a second compiler trial, add an ordered `[[recovery.alternates]]` table per compiler and CPU combination. Each table requires an absolute compiler path and SHA-256 digest. Set `cpu` to a CPU name or leave it generic. Each alternate compiles the same source twice while unresolved candidates remain. The JSON keeps the primary comparison and each alternate verdict. `matched_alternate` is a zero-based index. A set of matches from different compilers still needs a coherent linked build. Internal calls must resolve to unique function entries in the object and unique stock addresses. An accepted call target does not imply an accepted callee.

For optional integer store testing, install ld.lld and Python unicorn 2.1.4 and set `replay_stores = true` in `[recovery]`. The tool links a disposable copy of the primary object. It emulates the stock and trial callback with the same modeled parser results, varying errors, old values, flags and signed boundaries. Each run observes field reads, ordered writes, logs, return values and ABI preservation. It stops at unexpected memory accesses or control flow. `sampled-equal` describes finite tests with mocked kernel services. All strict mismatches stay open, including sampled successes. Check `replay` for a counterexample or an inconclusive test.

### Calibrate ARM compiler choices

When many independent functions have only a `saved_register_difference`, check the compiler against known-source controls first. The optional [build recipe](../tools/build-arm-llvm8.sh) adds one disabled-by-default option to [LLVM 8 frame lowering](https://github.com/llvm/llvm-project/blob/llvmorg-8.0.0/llvm/lib/Target/ARM/ARMFrameLowering.cpp). When LLVM already needs an extra callee-saved register for stack alignment, it tries the configured eligible registers in order. LLVM still computes the frame, decides whether a spill is necessary and emits all instructions. The same order applies to the whole build. The backend has no symbol rules, stock bytes or per-function hints.

Use the [official release archives](https://releases.llvm.org/8.0.0/) on Linux x86-64. The script checks SHA-256 before extraction. It needs Python 3, GNU tar, Clang++ 14, LLD, the C++ development headers, libtinfo5 and the development libraries reported by llvm-config. Pass an unused output directory, the Ubuntu 18.04 compiler archive and both source archives. Keep the upstream sources, licenses and host build details beside the result.

```sh
bash tools/build-arm-llvm8.sh "$work/llvm8-csr" \
  clang+llvm-8.0.0-x86_64-linux-gnu-ubuntu-18.04.tar.xz \
  llvm-8.0.0.src.tar.xz cfe-8.0.0.src.tar.xz
```

Pin the printed executable digest in a new generic `[[recovery.alternates]]` entry. Set `arm_csr_order` to a list of distinct registers from 4 to 11 based on the recurring choices observed in the training files. An isolated alternate can also use `soft_float = true` for the Linux software floating point ABI. Header trials already use it. Select the new index using `kernel_alternate` only on applicable groups.

Configure `[recovery.calibration]` with zero-based `baseline` and `candidate` alternate indices, an absolute path to the GNU ARM cross assembler named `as`, `assembler_sha256`, and two non-overlapping lists of tracked donor C paths named `sources` and `holdout`. Keep the latter out of profile selection. Run `kr calibrate-arm` and repeat with `--check`. For each file the command builds twice under each of three settings. With the option disabled the entire object must equal the upstream baseline. With it enabled, existing matches must survive and every new match must have had a register-only discrepancy. See `reports/recovery/arm-calibration.json` for sections, function names, both verdicts, object hashes and counts. The denominator includes ambiguous donor/stock name pairs. Matches are source controls, separate from missing driver recovery.

When the donor's Kbuild commands include `-fno-delete-null-pointer-checks` and `-fno-strict-overflow`, set `kernel_c_semantics = true` in `[recovery.calibration]` to run a fourth profile. This changes just those two options relative to the register profile. `semantics_counts` tracks both subsets independently and aborts on a lost match. The original three comparisons remain in the same report. Enable the same setting separately under each `[source_trial.NAME]` to test a whole driver. The `semantics_control` field records a rebuild without the flags, keeping the adapted sources, stock selection, header dependencies and link inputs fixed.

To test machine common subexpression elimination across PHI inputs, build into a new directory with a fifth argument `--phi-pressure`. Pin the new `compiler` and `sha256` under `[recovery.calibration.phi_pressure]`. Keep kernel C semantics enabled. Calibration checks the new binary with the option disabled against the preceding compiler, then measures `-mllvm -cse-phi-pressure` on the same files. Check `phi_counts` on both subsets. Enable `phi_pressure = true` per source trial to run the same paired control on the whole driver. Changes to the disabled objects or loss of an existing agreement abort the experiment.

Six additional LLVM 8 profiles build on that control. Build each into an empty location with the same archives and one fifth argument. Each executable includes the preceding experiments and leaves the options disabled by default.

| Build argument | Calibration subsection | Trial switch | Compiler flag after `-mllvm` |
| --- | --- | --- | --- |
| `--simple-iv` | `recovery.calibration.simple_iv` | `simple_iv = true` | `-lsr-keep-simple-iv` |
| `--asm-inputs` | `recovery.calibration.asm_inputs` | `asm_inputs = true` | `-sched-asm-inputs` |
| `--live-phi` | `recovery.calibration.live_phi` | `live_phi = true` | `-cse-live-phi` |
| `--store-order` | `recovery.calibration.store_order` | `store_order = true` | `-arm-order-store-runs` |
| `--frame-stores` | `recovery.calibration.frame_stores` | `frame_stores = true` | `-arm-order-frame-stores` |
| `--shared-adds` | `recovery.calibration.shared_adds` | `shared_adds = true` | `-keep-shared-icmp-adds` |

Pin each subsection's absolute `compiler` and `sha256`. Enable all preceding stages in order. The first preserves simple unit-stride integer loops when a comparison already tests zero or the induction variable has several uses. Single-use counters with nonzero limits can still benefit from conversion to countdowns. The second uses the target's operand latency for explicit register inputs to inline assembly. It leaves implicit operands alone. Neither pass reads stock data or symbol names.

The third checks if a register value already feeds a PHI on a specific incoming edge. Machine common subexpression elimination can reuse the value in that incoming block, or in an immediate predecessor if the value was defined before the incoming block. This uses machine control flow alone.

The fourth changes ARM preallocation scheduling after LLVM groups adjacent stores. It moves an earlier doubleword-aligned field ahead of at least two consecutive word stores when the run starts eight or twelve bytes above that field. All stores must use the same base, distinct aligned offsets and plain unconditional A32 word operations. The pass excludes volatile and atomic memory accesses, bundles, writeback and intervening instructions. Compare builds with the LLVM machine verifier enabled when changing this pass.

The fifth checks local structures before LLVM replaces frame indices with stack offsets. It reverses strictly descending runs of adjacent, aligned A32 word stores within one structure. Each value must have a unique virtual register definition other than an immediate move. Only direct pointer and 32-bit integer fields with zero memory operand displacement are eligible. Self-references through a frame index, split wide values, arrays, volatile and atomic stores, predication, intervening instructions and unrelated frame indices stop the run. Recheck the complete function and its relocation targets. A store permutation alone is insufficient evidence of recovery.

The sixth changes LLVM's integer comparison optimization. Given a comparison involving two additions with unequal offsets of the same sign, LLVM can subtract the smaller offset from both sides. If the addition that would disappear also feeds another user such as a loop counter, the adjustment may leave the original addition live alongside an adjusted comparison. The optional rule keeps the original comparison in that case. Both single-use additions and equal offsets retain the ordinary optimization. Check both operand orders with the compiler fixture.

Inspect `iv_counts`, `asm_counts`, `live_counts`, `store_counts`, `frame_counts` and `shared_counts` for calibration and the corresponding `*_control` fields for paired source trials. Each step verifies the disabled compiler against its predecessor, including the complete object hashes. Enabled stages must preserve earlier agreements.

To guard earlier reconstructions, set `generated_controls` in `[recovery.calibration]` to a list of driver group names that have `kernel_trial` enabled and use the candidate compiler. Run `kr recover GROUP` for each group before calibration. Calibration checks the stock, headers, source and object digests, then compiles those C files twice with both the original and final profiles using the original assembler. An earlier body or table regression fails calibration. The `generated` results remain separate from the donor totals and leave the original recovery artifacts intact.

To probe loop differences, enable `loop_control = true` under both `[recovery.calibration]` and the selected `[source_trial.NAME]` with PHI pressure enabled. This adds two independent full builds with LLVM loop strength reduction disabled. Read both `gained` and `lost` for each calibration subset and source trial. The extra experiment is kept separate even when some functions improve.

The source trial uses the same standalone comparison on both sides of this experiment. It carries over no callback identities, link evidence or inferred object boundaries. The `loop_control.additional` map lists complete standalone agreements still open in the primary report. Each entry has the source path, body size and checked targets. Its corresponding artifacts live under `loop-controls` in the work tree. Replays check those artifacts and earlier alternate matches must survive in at least one build. The normal counts and `--require-all` gate continue to describe the primary build only.

Treat this as an experimental compiler profile. Even exact object matches leave the identity of the original toolchain, build flags, inline boundaries and linked behavior open.

### Evaluate an external ARM compiler

Use the stock kernel banner and the ELF comments of every hash-checked module to identify the candidate release. A matching version is insufficient to identify the original executable. Record provenance and applicable terms. Pin a package manifest, all compiler resources, the sandbox executable and the launcher independently. Check these inputs before execution. The Linux launcher in `tools/isolated-clang` uses Bubblewrap with a new network namespace, read-only sources and private build storage. Keep untrusted package contents out of the installed skill and system PATH.

Configure a named `compiler_benchmark` profile with the installed tool paths, resource directory, banner, control builds, pilot files and separate holdouts. Use distinct linked output folders and preserve all prior baselines. Run from the toolkit with the relevant device and profile variables set.

```sh
python3 -m krlib.compiler_benchmark "$device" "$primary" "$compiler"
python3 -m krlib.compiler_benchmark "$device" "$primary" "$compiler" --check
python3 -m krlib.compiler_benchmark "$device" "$primary" "$compiler" --function-literals
python3 -m krlib.compiler_benchmark "$device" "$primary" "$compiler" --function-literals --check
python3 -m krlib.driver_benchmark "$device" "$experiment"
python3 -m krlib.driver_benchmark "$device" "$experiment" --check
```

Intersect controls on source, object path, emitted symbols and exact stock span. Report stable and compiler-sensitive results separately. The optional literal pass binds a private constant to its unique function and verifies all contents, relocations and placements in each image. Record gains and losses. Retain every successful earlier proof when adding a new control.

For a linked experiment, select the isolated profile in compiler_stages and pin the run wrapper in run_wrappers. A source_delta names a hash-pinned patch and every original Git blob it edits, applied before diagnostic paths. Rebuild all affected objects, compare the linked kernel with stock, then compare the entire export table. A profile with conflicting exports stays out of the cumulative result. For modules, use an independent compiler_from trial with units set to "all". A line_regions_from trial can infer separate diagnostic line intervals from repeated witnesses. Protect unchanged controls and check the entire module after compiling twice.

For a driver_benchmark experiment, pin the source_revision proof and the earlier and external linked manifests. The runner keeps the selected C and headers, removes only the recorded compiler experiments, rechecks header contents and builds two regular and two split object sets. A source_revision header change needs header_users for every affected C file. A driver_benchmark source_delta additionally pins a previous compiler benchmark for that driver and requires all gains to originate in the edited C files with no regressions. A trailing byte with alignment space needs independently verified reader and writer evidence. The optional verify_writer check binds the byte, every state access and the complete split call graph used by the writer. Count the enclosing body only. Include driver_benchmarks in the corpus only after the underlying source_revisions and parent experiments.

For independent checks of the default initramfs, run `python3 -m krlib.initramfs_trial "$device" "$control"` and repeat with `--check`. Require byte-exact control and stock archives. Change only the private generator time. Leave the kernel banner, original build and function inventory unchanged.

### Compare partial C donors

After reviewing the two independent builds, add a table to `[[corpus.source_controls]]` with `trial`, `parent` and `control` to include compiler evidence. List reviewed C revisions in `corpus.source_revisions`. A full profile replays each selected build against its pinned outputs. Each location counts once, even when the new experiment repeats an earlier agreement.

For revisions on top of a compiler control, set `control = {parent = "BASE", run = "OTHER", sha256 = "REPORT_DIGEST"}` in the revision. The original trial and the control must both reproduce. Use `section_calls = true` to repeat split builds of the original and changed sources. Review the section comparisons separately from direct matches. The `section_calls.changes` totals include the control's local branches. Setting `switch_calls = ["FUNCTION"]` additionally requires a complete, unique read-only switch table for that exact owner in both layouts. Each local branch must resolve independently. Use `patch_from` to share an already pinned patch between revisions.

For a genuine duplicate name, `global_calls = {CALLER = "CALLEE"}` applies only to direct external ARM calls. Both caller objects must import a global symbol, another compilation unit must define the sole global function and stock must have a single unaliased global text entry among local namesakes. The original ambiguous result stays visible. This verifies only the caller. For inferred branch hints, `branch_weights = {"relative/file.c" = 2}` scopes the LLVM likely-branch weight to an edited source file. Describe the setting as a reconstruction choice and check nearby alternatives.

Run `python3 -m krlib.source_control DEVICE TRIAL PARENT CONTROL` for a compiler experiment using two linked builds. The parent compiler and flags must match the original source trial. The command compiles every archived C input twice with the new settings, checks the same headers, rebuilds configured partial links and records gains and losses. Repeat with `--check`. The reports under `source-controls` remain separate from the inventory.

For an independent revision of archived C, place an exact unified diff in `trials/REVISION.patch`. Under `[source_revision.REVISION]`, set `trial`, `parent_sha256` for the original JSON, `patch_sha256` and `callback_initializers`. Run `python3 -m krlib.source_revision DEVICE REVISION`, then repeat with `--check`. The new evidence includes two builds in each layout, both object sets and the changed C files. An initializer with a shared MOVT requires identical MOVW relocations to a single external symbol along both paths. Jump table entries must independently reach the same instruction. Every callback body must pass in both layouts.

For a repeated notifier name in a single source file, `notifier_bss = true` rechecks the registration-selected address and independently resolves exact BSS extents in the object and its partial link. Both callback bodies and all targets must agree. The registrar retains its own verdict.

For a shared header change use `python3 -m krlib.overlay_trial DEVICE NAME` and repeat with `--check`. Under `[overlay_trial.NAME]` set the archived `run`, the SHA-256 of `trials/NAME.patch` in `patch_sha256`, and a `files` table mapping each edited C or header path to the original digest. List each consumer under `[[overlay_trial.NAME.units]]` with `source`, `source_sha256`, `object_sha256` and `command_sha256` from the corresponding object report. The Clang virtual filesystem keeps the archived tree unchanged. Original objects must reproduce exactly. The experiment repeats ordinary and separate-section compiles and refuses to lose prior matches or tables. After review, list the names under `corpus.overlays` for a complete replay.

For a consumer built with CONFIG_MODVERSIONS and exported symbols, set `versioned = true` in that unit. Replay the preprocessor, genksyms and relocatable link for both layouts. The four version scripts are archived. The candidate must retain the original exports and agree with every corresponding stock version, including any additions. An export match alone never verifies a function body.

To test an extended string array, use `[linked_trial.string_arrays.RUN]`. Pin `source`, `header`, `source_sha256`, `header_sha256`, the numeric `limit` macro and the array `field`. The three `anchors` in stock order identify the preceding symbol, the local array and the following symbol. Both neighbors must be unique. The generator requires a complete donor prefix of distinct terminated strings followed by new entries. The linked trial stores a source diff and rechecks each relocated pointer against stock and the linked output. Linked ownership comes from the containing ELF file and exact object size.

Use `kr source-trial NAME` for A32 built-ins when public driver sources cover part of a stock family. Prepare the pinned kernel headers and configure the compiler and assembler as for calibration. Pin each source tree in a `[[donor]]` entry. The following example uses illustrative names.

```toml
[source_trial.panel]
group = "panel"  # uses drivers.panel.symbols
alternate = 2
ranges = [["panel_first", "panel_last"]]
trace_inline = true
includes = ["include"]
defines = ["PANEL_SPI"]

[[source_trial.panel.tree]]
donor = "chip"
prefix = "drivers/panel"
files = ["core.c", "core.h", "config.h"]

[[source_trial.panel.tree]]
donor = "board"
prefix = "panel"
files = ["spi.c"]

[[source_trial.panel.splice]]
file = "core.c"
donor = "board"
path = "panel/core.c"
anchor = "static int panel_probe("

[source_trial.panel.switches."config.h"]
PANEL_GESTURE_EN = 1
```

Only group, alternate and the file selection are required. The optional splice replaces a complete file tail at a unique shared line prefix. Inspect both revisions and retain their licence notices. Switches accept only unique literal 0 or 1 header definitions. Files come from Git blobs at clean pinned revisions with CRLF converted to LF. The donor checkout stays unchanged.

Use reviewed inclusive ranges to pick up helpers between uniquely named stock text symbols. Proximity alone cannot assign ownership or settle duplicate names. The TSV in `reports/source-trials` lists every selected stock name, even if no object supplies it. The JSON includes the exact recipe, dependency and object hashes, warnings, source units, comparisons outside the selected set and an archive path under `work/source-trials`. Two independent builds must agree. With `trace_inline`, a third build using Clang's inline diagnostics must reproduce the same objects and dependencies. Inspect `inline_sites` for call sites in matching callers. A remark describes the candidate compiler's decisions. It cannot establish original source boundaries, code surviving optimization or a separate recovered function.

An agreement covers one complete body under the A32 relocation checks. Review `short_agreements` separately. A unique named BSS base with matching extent may resolve a direct address pair. Its fields remain unverified. `line_clusters` groups possible log line shifts with a common macro and delta. These still fail instruction comparison.

Set `recover_log_lines = true` in a source trial to recover simple `printk(format, __func__, __LINE__)` diagnostics. The unmodified call must be a standalone macro invocation and the control must match every instruction and target except one MOVW. The A32 recognizer checks the format, function string, line argument register and direct printk call against stock. It requires a matching macro definition. The generated C passes the recovered log value explicitly. Inspect `log_control.edits` for the original mismatch and printed values. Both final builds must reproduce the full functions. This identifies the printed value. The recognizer also handles an ARM address-limit restore between argument loads when it can check the entire intervening instruction sequence.

If a remaining diagnostic accompanies a changed numeric creation mode, enable `recover_open_modes = true` alongside `recover_log_lines`. This handles a single unambiguous `filp_open` call with a literal octal mode and the supported create flags. It checks the named relocation, direct stock call and both immediate arguments. The intermediate build must leave just the verified log instruction different. `mode_control` retains the initial comparison and both modes. `log_control` retains the intermediate result. Review the permissions separately before using this code on hardware. Review `missing_imports` for missing selected functions and external symbols without a unique stock address. Resolve all imports again at link time.

Use `kr source-trial NAME --explain` to apply the same branch and store analysis as `explain-linked` to the verified archive. The optional report goes under `reports/source-trials/differences`. The analyzer keeps short store permutations separate across calls and relocations. It cannot establish that the writes are interchangeable. Include `--explain` when checking this report.

Run `kr source-trial NAME --check` to rebuild and verify both reports and the archived files. Add `--require-all` to fail on open functions, data records or missing imports. Use a fresh name for alternatives that lose previous agreements. Verify integration, initcalls, module ABI and hardware separately.

### Generate missing A32 driver source

Add `[source_trial.NAME.infer]` to a pinned source trial. The optional `selector` names a global function that makes two ordered substring searches on boot_command_line. The generator recovers both string arguments and return values from ARM code. The inferred source passes through the same compiler and comparator as the donor. Review `inferred` for extracted facts and `inference_control` for the complete prior port rebuilt without the new stage. Only the status in `functions` gives body credit.

For compatible FocalTech donors, set `infer.focaltech.model` to the lower-case header model, `probe` to the unique probe symbol, `donor_descriptor` to the original test descriptor and `anchors` to the preceding ID table, OF table and following proc operations in order. A pinned state linker is required. The generator reads the probe's ten-byte chip copy, checks the header declaration, model and test IDs, then compiles the candidate. Both builds must reproduce the same linked layout, every byte between the anchors, the local copy relocations and the same destination field. Keep probe coverage independent of the record proof.

The optional `factory` and `flash` subsections each specify a pinned `donor` and relative `prefix`. The factory port uses both test attribute callbacks. The flash port also needs the ordered `arrays` of external firmware symbol names and the observed BSS `alias`. It emits declarations for the arrays and verifies module and setting records without bringing in payloads. Inspect `state_link.firmware` for separate and linked comparisons, pending functions and allocation and cleanup evidence. The alias remains unresolved. A verified pointer use does not establish the other symbol's size or meaning. These private artifacts omit external payloads and cannot be deployed as a complete driver.

For the in-cell test callback, configure `infer.focaltech.tests` with a pinned `donor`, the directory `prefix` containing the per-chip C files and a list of `models`. The tool builds each variant against the same headers and ranks the literal sets by their intersection divided by their union. A tie or zero overlap stops selection. Inspect `inferred.tests` for scores before any diagnostic changes. Full literal agreement can still accompany different instructions. Use the enclosing callback comparison to assess the inlined tests.

Set `infer.focaltech.short_read` to the proc reader symbol when its driver-info case returns zero for short requests. The original source must differ by a single signed branch at the length check. The guard verifies the stack buffer threshold and requires the original edge to lead through the matching cleanup check and release call. The stock edge must skip that block. The tool moves the short return ahead of the driver-info copy and requires the complete new reader to agree. Inspect `inferred.short_read` for the prior object digest, branch offsets, bounds and checked targets.

To restore factory setup and teardown, set `infer.focaltech.factory.integration` with the pinned `donor`, core directory `prefix`, `probe` and `remove` symbols. Inspect the recovered stock call positions in `inferred.factory.hooks`. A matching hook does not verify the surrounding probe.

For a version reported by an A32 reader, set `[source_trial.NAME.infer.version]` with `caller`, `header` and `macro`. The supported pattern is a direct snprintf call with a single string argument followed by a newline. The literal must have a unique version-like value at the call site. Inspect `inferred.version` for the original definition, stock offset and call location. The control rebuilds the donor definition. String recovery alone earns no function credit.

#### Reproduce a donor adaptation

The optional `[[source_trial.NAME.port]]` entries run in order after the base switches. Each names a materialized `file`. For a C file set `donor`, `path`, `first` and `stops` to copy complete groups of switch cases between identical labels. List one exclusive stop per occurrence of the first label, in source order, including repeated kernel API variants. For a matching initializer suffix use `assignment` with the exact unique assignment line instead. For a header, `prototype` and `before` name a new single-line declaration in the donor and its insertion point in the original header. A header entry with just `file` and `defaults` changes existing boolean switches. A compiled feature can start disabled.

Inspect `control` to see the original mixture rebuilt with the same compiler, inputs, and stock selection. Any lost function or table agreement aborts the trial. Look for repeated A32 load/store displacement changes in `offset_clusters`. This is a diagnostic only. Each changed word must otherwise have the same registers and instruction encoding. Independent edits to two nested structures can produce different shifts in the same function.

For a container with a union of integer threshold records, configure `[source_trial.NAME.layout]` with the C `unit`, `header`, `container`, `union`, `count_field`, stock `initializer`, and `alternatives` listing the inner threshold record names. The `omit` table maps a record to one contiguous run of reviewed plain integer fields. The tool measures both layouts with Clang, checks diagnostics leave the object unchanged, then looks for stock blocks that address the union and store the expected counts. Each distinct count must appear exactly once. Matching offsets constrain the structure. They cannot prove unused field names.

When the next BSS symbol starts after the end of an object, `[source_trial.NAME.state_link]` accepts a pinned ARM `linker`, its `sha256` and `units` in link order. Two partial links must reproduce. Every object and boundary in the combined section must match stock placement. Gaps require evidence of a byte read and write or an exact-size zero initialization. Those witnesses must agree in both the individual and combined objects. The original table comparison stays open, and the report retains the original unresolved body verdict. This is a private partial link. Repeat integration checks in the complete kernel.

When two drivers reuse a callback name, configure `[source_trial.NAME.notifier]` with the registration `caller`, `api` and `callback`. The A32 check follows the address pair through a store into the notifier and a direct call or tail branch. Inspect `notifier.stock` and the original address set. Resolution is scoped to that registration and requires matching local or global binding. Compare the selected callback body separately.

#### Bound a final BSS symbol with a neighboring kernel object

If the last symbol ends before a linker alignment boundary, inspect the actual next input in the kernel link. Set `state_link.neighbor.object` to its Kbuild object path relative to the prepared output and pin `state_link.neighbor.sha256`. The verifier links it after the listed units twice. The complete linked BSS inventory must follow the input sections, with every name and displacement matching the stock sequence. The neighboring object's symbols serve only as boundary evidence.

An empty lock class key can have an address even when the callee ignores it. Under `state_link.opaque."symbol"`, set `caller`, `callee`, the zero-based AAPCS `argument`, the three caller byte offsets in `positions` (MOVW, MOVT and direct BL), and the callee's Kbuild `object` and `sha256`. The single address use must resolve in the separate and linked caller with full agreement. The relocation-free callee must independently agree byte for byte and overwrite the incoming register with an immediate before consuming it. This establishes the pointer argument for that call only. Unproven extents remain visible in the table report. Inspect `open_gaps` and `pending` for other uses, which receive no body credit from this path.

If an adjacent translation unit starts with unnamed read-only constants, `state_link.rodata` can list tables whose raw symbol distances include them. The verifier checks the entire linked read-only section. Objects must be contiguous, have unique names and preserve section positions. Every visible symbol and both outer boundaries must agree with stock. A compiler-local constant must have at least one checked relocation. Each complete object must agree byte for byte with resolved targets in both separate and linked inputs. Only a fully accounted sequence of following local constants can explain an extent difference. The report retains the original distance and lists each owner and offset under `state_link.rodata`.

For single-byte objects in that link, add entries of the form `flag = {read = "reader", write = "writer"}` to `[source_trial.NAME.state_link.byte_flags]`. Each access must resolve independently in stock and both forms of the candidate. A store in a body with different instructions elsewhere can constrain the flag address. It earns no credit for the writer.

To check an interval crossing driver boundaries, configure `[source_trial.NAME.rodata_link]` with local `units`, a separate `neighbor_trial`, its `neighbor_units`, three consecutive stock `anchors` and the middle table's `consumer`. List inputs in section order. Keep the linker pinned in `state_link`. The last table starts the neighbor's final input. Both builds compile the neighbor from its pinned tree, reproduce the layout under natural alignment and check every byte between the middle and last tables. Unresolved relocations and any extra relocation in the anonymous interval stop the comparison. The consumer and all three tables must agree separately and after linking. Inspect `rodata_link.prior_counts` for the result before this step.

An A32 reader can branch straight from a zero comparison to a byte store on the same base. The evidence for that taken edge includes `branch` and the store offset in each build. It covers only the taken edge. A different store location keeps that body open.

#### Compare an independent source mixture and its callbacks

For a driver with more than one public ancestor, use a separate trial with `[source_trial.NAME.adapt]`. Set `control` to a trial without `adapt` using the same compiler profile and stock selection. The control is rebuilt directly from its donors. Previously agreeing bodies and tables must survive, including table sizes and checked targets. Review the per-function list in `control.gained`. The original trial remains independently replayable.

1. Use `[[source_trial.NAME.adapt.graft]]` to replace the span of `file` between unique line prefixes `first` and `until` (exclusive). A replacement names a pinned `donor`, `path`, `take_first` and optional `take_until`. Omitting the donor deletes that span. Omit the end anchor only for a complete tail.
2. For an API change, set `names`, `order` and `last` on each `[[source_trial.NAME.adapt.migrate]]` rule. For example, order `[0, 2, 1]` and last `["false", "0"]` convert a four-argument call to three when the final argument has one of those exact spellings. Map each source path in the rule's `counts` table to the expected counts by name. This transform handles nested expressions, skips comments and literals and does no preprocessing. Inspect each donor for macros, inactive branches and side effects before using it.
3. Use `after_calls = true` for grafts that already use the destination API. The final `patch` is relative to the device directory. Pin its LF-normalized `sha256`. Generate plain unified hunks with `a/` and `b/` paths, without timestamps or section labels. Hunks apply only to known inputs at exact positions. Keep local changes and any donor attribution with the recipe.
4. For each `adapt.records."unit.c".record_name` set the expected `size` and a `witness` table mapping fields to `["caller", byte_offset, "ldr"]` or another supported access. A diagnostic Clang build must reproduce the object. Checks require an agreeing caller and the measured displacement in the indicated stock instruction. Field identities still need review.
5. For a table populated at runtime, set `adapt.bindings.record_name` with the table `symbol`, initializer `caller`, expected unique slot `count` and two half-open byte ranges `stock` and `trial` relative to that caller. Pick straight-line A32 blocks only. The decoder pairs MOVW/MOVT addresses, resolves candidate relocations, and follows constant offsets through STR and STM writes. It rejects unknown instructions, repeated writes and ambiguous targets. Inspect each recorded slot and its target's independent body status. A slot agreement covers only that write. It leaves other paths, unwritten slots, later overrides and initializer behavior open.

For an optional assembly check, set `[source_trial.NAME.partial_link]` with absolute `linker`, its `sha256`, and `units` listing every source exactly once in link order. Two relocatable links using the independent builds must reproduce byte for byte. The combined object must preserve the function inventory and sizes, strong imports and callback table sizes. This leaves final kernel addresses, registration order, weak CRC references, symbol versions and hardware behavior open.

#### Try individual functions from a pinned donor

Add one entry per C unit under a source trial. Run `kr source-trial panel` initially with no accepted names. Review `function_control.trials` in the JSON report for skipped definitions, compilation failures, size differences, unresolved references, instruction differences and agreements. The scan starts with the ported source and each open function has its own compilation. Use the same compiler, kernel headers and local files for all candidates.

```toml
[[source_trial.panel.function_trials]]
file = "core.c"
donor = "board"
path = "panel/core.c"

[[source_trial.panel.function_trials.constants]]
header = "core.h"
path = "panel/core.h"
from = "BUS_ERROR"
to = "IO_ERROR"

[[source_trial.panel.function_trials.members]]
header = "core.h"
path = "panel/core.h"
record = "panel_state"
from = "pen"
to = "stylus"

[source_trial.panel.function_trials.accept]
panel_check_mode = "direct"
panel_wait_ready = "after_break"
```

Aliases are optional. Constant aliases require identical integer literals. Member aliases require a matching direct struct pointer type and a field access. Verify actual offsets separately with record witnesses. The extractor accepts one conventional definition per name and compares signature tokens, including parameter names. It skips preprocessor branches except for complete disabled statement blocks. The optional `after_break` experiment moves a post-increment from a retry test to just after the early exit. Inspect counter semantics before accepting this hypothesis.

You can also test a retry loop in the existing source. The `read_first` experiment evaluates the pair of status bytes separately, starts the attempt number at one and keeps any diagnostic count zero-based. It requires a single bounded loop and an explicit integer limit from a local header. Review the resulting C and the exit conditions.

```toml
[[source_trial.panel.function_trials]]
file = "panel.c"
local = true
limits = { MAX_ATTEMPTS = "core.h" }
accept = { panel_reload = "read_first" }
```

Use `retry_readback` for a bounded do-while loop comparing two local byte arrays. It requires descending, paired indices down to zero and a byte counter used only for the retry limit. The variant exits on equality before testing exhaustion and advances the one-based attempt number only on a retry. A scan with another donor can use the same local limit header. For a local width switch that serializes one, two or four little-endian bytes, `ordered_bytes` tries WRITE_ONCE on each verified byte assignment. The source is a hypothesis about how to express the observed order.

Where a fixed settings branch assigns constants to a global structure, try recovering conditional defaults from stock.

```toml
[source_trial.panel.infer.defaults]
file = "panel.c"
caller = "panel_init_info"
state = "panel_info"
guard = "FIXED_INFO"
prefix = "FIX_"
```

The extractor expects the else branch of `#if !defined(FIXED_INFO)` to contain assignments such as `panel_info->rows = FIX_rows;`. It checks the unique A32 global pointer load, then a load, all-ones comparison, conditional immediate and conditional store to the same field for each assignment. It accepts only increasing, disjoint byte or word fields. The generated C checks each unsigned type and offset at compile time. The entire initializer must newly agree with stock relative to the control without inference. Inspect `inferred.defaults.stores` for field names, offsets, widths and values.

Only reviewed choices enter the rebuilt source. Each must agree independently, including reference targets, and reproduce that comparison in the combined builds. Additional gains require a traced inline site, agreement of the entire caller and identical isolated and combined object hashes. All earlier function and table agreements must survive. Check the report with `kr source-trial panel --check`. The selected C and the object digests are in the ordinary trial archive and report. The temporary probe objects are disposable.

### Build a GPIO and regulator driver trial

For a recognized ARM platform group, set `kernel_trial = true` inside its `[drivers.NAME]` table. Prepare the donor's `base.out` with the matching ARM headers and generated config first. Optionally set `kernel_alternate = 1` to select the executable of the second pinned alternate. The kernel trial supplies its own recorded ARMv7 flags. It builds a single translation unit twice with Linux headers, separate from the isolated compiler comparisons.

The generator requires a complete match for the supported probe layout, the power callbacks, the device attribute, and a compatible device tree record. It checks the allocation size and caller offsets before writing `reports/recovery/NAME.kernel.c`. The trial checks structure sizes, field offsets, allocation flags and delay scaling against the headers during compilation. See `kernel_trial.functions` and `kernel_trial.tables` in the JSON. The table check compares bytes as well as the targets of each supported ARM address relocation. The source is a private trial. Check each discrepancy before placing it in a build. A successful object comparison leaves linked addresses, initcall ordering, interactions and hardware open. Replay includes the private source and object. `--require-all` also counts open kernel trial comparisons.

### Build a battery and AC supply trial

For a matching platform group, select the registration wrappers, probe, any duplicate initializer, remove handler, delayed workers, both property readers and both halves of each sysfs attribute. Use the same `kernel_trial` and compiler settings as above. The current rules recognize one 32-bit ARM layout. They check the platform callback slots, workqueue initialization, allocation and field accesses, then join the two supply descriptors to the kernel's property names. A property switch needs every reachable handler, every unused slot and the default path accounted for. ARM absolute jump table words must resolve to the same offsets inside the function. A different saved register pair is reported under `saved_register_difference` and stays a code difference.

The mapped integer writers keep the first input test as a branch. The direct case writes the observed constant once. The other case evaluates a separate equality. The generated C resolves the global on each path, then sets the change flag after the value. The isolated and header builds share the same mapping rules. A successful comparison verifies the generated instruction sequences and targets. The source-level use of volatile or WRITE_ONCE is a reconstruction choice. The binary cannot establish the original qualifiers or prove concurrent access safe.

With `replay_stores = true`, the disposable linked kernel object also runs against the stock functions with modeled services. Check the TSV columns `kernel_line`, `kernel_status`, `kernel_replay` and `kernel_cases` against the separate `.kernel.c` file. Some initializers exist only in that file. The JSON section `kernel_trial.replay.functions` records the first counterexample or a trace digest and count. The cases include unsupported property IDs, signed limits, notification timing inputs, changing debug flags, allocation and registration failures, and sysfs cleanup. Services are simulated. Interrupts, concurrency, actual timers, device lifetime and boot remain untested. Normal updates protect previous kernel replay successes and case counts. Use `--require-all` to fail on open comparisons or unsuccessful enabled replays.

Verify every public data table independently. A matching pointer establishes the referenced address only. A missing terminator, untyped storage range or provisional field needs further evidence. Retain the normal Linux OF table terminator in the trial and report a size discrepancy if it is absent in stock. Review error returns and work cancellation before considering integration.

For a worker that reads a debug flag, check `kernel_trial.bindings.parameter`. The ARM rule requires a unique 20-byte built-in parameter within the linker bounds, a matching named string, ordinary integer operations, supported mode, default level and a direct reference to the observed storage. The generator uses the recovered module prefix as KBUILD_MODNAME and emits module_param_named. The comparison then checks the section, every record byte, the complete terminated name and all three address targets. Missing or ambiguous parameter evidence leaves registration open.

#### Replay shared success paths in supply initialization

Preserve the original trial and calibration. Build a separate compiler with `tools/build-arm-llvm8.sh` using the same three archives and the fifth argument `--join-scheduling`. Pin its absolute `compiler` and `sha256` under `[recovery.calibration.join_scheduling]`. It includes the previous optional passes. Both new options default to off.

* `-mllvm -reuse-join-immediates` reuses an identical constant produced on both incoming control-flow edges when its only non-debug use is another PHI. It requires the same register class, unconditional immediate definitions and no memory effects.
* `-mllvm -sched-root-fanout` breaks equal-height scheduling ties above two cycles by counting data edges from independent immediate producers. It leaves ordering dependencies, anti-dependencies and unrelated overwrites at the original priority. A consumer can read and update the same register.

After `calibrate-arm`, run the following in WSL from the toolkit checkout. Use a supply group in `generated_controls` with replay enabled. Replace the example group and set `DEVICE` to the local TOML file.

```sh
python3 tools/join-controls.py -d "$DEVICE"
python3 tools/join-controls.py -d "$DEVICE" --check
python3 kr.py -d "$DEVICE" recover battery --join-scheduling
python3 kr.py -d "$DEVICE" recover battery --join-scheduling --check
```

Review gains and losses in `reports/recovery/join-controls.json` for both the training and holdout files. This diagnostic uses the existing calibration flags and compares the disabled compiler's object hash with the previous shared-adds build. It never awards coverage.

The supplemental trial replays the original report, rebuilds the configured generated controls, and checks a shared log path with literal formats, independent reading assignments and a single status write through WRITE_ONCE. It builds the whole translation unit twice per option combination with LLVM machine verification enabled. The disabled build must also reproduce the original compiler's object for the new source. Both initializers must agree, earlier functions and tables must retain their matches and all modeled traces must be identical. Inspect `NAME-join.kernel.c` and `NAME-join.json` alongside the original files. Run `profile-corpus` again to count any new agreements. Open tables still fail `--require-all`. Keep the search for original qualifiers, concurrency guarantees and hardware behavior separate.

### Verify an adapted single-file driver

Use `kr recover-unit NAME` for a reviewed reconstruction against one compiled translation unit. Start with the source in the linked trial's tree. Save a unified diff against it under `trials/NAME.patch`, with one pair of `a/` and `b/` paths. Review the matching row in the linked trial's object inventory. Under `[unit_trial.NAME]`, set `run`, `source`, `source_sha256`, `object_sha256`, `command_sha256` and `patch_sha256`. List any registration objects that must agree in `required_tables`. Use a distinct name for every recovery recipe.

The original compile must reproduce the archived object byte for byte. The simple unit path supports a single compiler invocation. If Kbuild adds a linking or symbol-versioning step, reproduce that step before using this method. The command rejects shifted patches, changed commands, lost direct matches and lost table agreements. Two candidate builds must agree. The whole-body comparator checks code and relocation targets, including local tables. Only individual passing bodies enter the next inventory. The patch, candidate C, verification report and immutable object archive remain separate from the linked build. Use `kr recover-unit NAME --check` to replay.

Use `kr recover-unit NAME --preview` and `kr recover-unit NAME --preview --check` to review a candidate in `reports/unit-probes` without changing the corpus inputs. To include a reviewed result, run the recovery and its check without `--preview`, then rebuild and compare the full inventory against its preceding checkpoint.

For a FocalTech source trial with an independently verified shared pointer and module list, run `python3 -m krlib.flash_recheck DEVICE TRIAL`, then repeat with `--check`. The tool revisits pending diagnostic arguments after binding the pointer. It compiles ordinary and separate function sections twice, checks that the data and prior references remain intact and requires each call to reach the same verified function in both layouts and stock. The candidate C and evidence are previews in `reports/unit-probes`. External firmware arrays remain declarations. This command performs no device operations.

For an isolated local object at the end of a unit's BSS, the distance to the next symbol can include alignment space. Under `[unit_trial.NAME.terminal_bss]`, pin the partial link's `command_sha256`, original built-in.o `group_sha256`, absolute `linker` path and `linker_sha256`. The tool reproduces the original partial link, substitutes the candidate and verifies the entire group's BSS layout. It requires unique ownership, a contiguous preceding object, a single local successor in the next input and matching boundaries in both images. Only the object's actual size is used. Unexplained gaps and ambiguous symbols still fail.

For local calls whose distances changed, set `function_sections = true` in the unit trial. The workflow builds both control and candidate twice with `-ffunction-sections`, retains the ordinary comparison and records independent evidence under `kernel_trial.sections`. Each changed A32 branch must target the exact start of its named local function. The condition, link bit, instruction mapping, ordinary object entry and split entry all matter. Losing a previously verified caller or table stops publication.

Use `adjacent_strings = true` only for a read-only object followed immediately by an ambiguous table of string pointers. These two local objects must fill the input section, with no aliases or overlapping labels. Both stock extents, the unique first object's contents and every relocated string pointer must agree. Only the exact input location receives a private binding. Same-name external references stay unresolved.

### Recover a QPNP thermistor callback

Use `kr recover-adc NAME` followed by `kr recover-adc NAME --check`. Configure `[adc_trial.NAME]` with a pinned linked run, compiler stage, kernel header, two function names, two pairs of table names, voltage limits, temperature axis, registration index and instruction sites. The implementation and registration subtables each pin a source path and the source, object and command SHA-256 digests.

The generator checks the two complete stock functions before cloning the existing donor definition. Allowed differences are independently decoded branch distances, endpoint values and the addresses of two named tables. All other instructions must agree. The arrays contain signed voltage and temperature points with a strictly decreasing voltage and a fixed temperature step. The registration pass accounts for every slot, including null entries, plus the symbol export and name. Reject a different layout and review it independently.

Both control objects must reproduce the archived Kbuild output. The candidates use the generated header, compile twice, run genksyms and link relocatable objects. All stock export versions and all prior function and table matches must survive. The generated patch, common C, registration C and header are published together. The registration unit supplies corroborating data and receives no automatic body credit. The census replays the trial.

### Recover a trailing cpufreq policy byte

Start with `kr scan-policy`. It enumerates visible show/store pairs and checks the supported read/write pattern and table slots without a donor. Review reports/policy-traces/scan.json for candidates and exclusions. This discovery step cannot verify bodies or establish a type. Use `--check` to compare against a previous scan.

For the A32 policy read/write pair use `[policy_trial.NAME]` with the same run, source, object and command pins, plus `header_sha256` for include/linux/cpufreq.h, `attribute` and `allocator`. Run `kr recover-policy NAME`, then replay with `--check`. This family checks both members, the input format, guard and error branches, raw byte return, zero/nonzero assignment, the descriptor and its enclosing attribute array. It checks the compiler's before and after layouts against the immediate size at the same allocation call. A matching allocation site alone never verifies the allocator.

The generator emits a C fragment, a candidate header and a complete C translation unit in reports/recovery. It replays preprocessing, genksyms and the relocatable link independently for the original, a u8 control and a bool candidate. The export names must agree across all three. Only the bool declaration may match every stock version word at its own unique __kcrctab entry. Inspect the three .ver files and the bindings in the report. A passing object test leaves whole-kernel ABI and hardware checks outstanding.

Use `kr replay-policy NAME` and `kr replay-policy NAME --check` with Unicorn and ld.lld to compare bounded ARM traces. Each run first rechecks the stored recovery. The stock and independently linked candidate must have the same reads, writes, return value and preserved registers, and both must satisfy the expected behavior. The parser is modeled at its call boundary. These cases cannot establish parser behavior, concurrency or device behavior. Trace reports do not change coverage.

### Recover a boolean device attribute and exported getter

To scan without driver names, run `python3 tools/find-boolean.py -d DEVICE` and repeat with `--check`. The scan follows bounded device callbacks up to 1,024 bytes, looking for direct parser calls and exported byte getters. Inspect `reports/recovery/boolean-candidates.json`. A recognized group proposes a symbol selection only. The scan never awards coverage.

For an ARM device attribute that calls `kstrtobool`, select its reader, writer and exported getter in one driver group. Set `kernel_family = "sysfs-boolean"` and `kernel_alternate` to the index of a pinned compiler. Run `recover NAME` and replay with `--check`. The decoder requires the supported A32 instruction sequences, all three accesses to the same unique BSS symbol, matching formats, one 0644 device attribute with both callback addresses and an export record within the ordinary kernel export bounds.

The tool compiles the callbacks and a separate boolean definition twice each. The comparison checks the complete bodies, the device attribute, the export pointers and the terminated export name. Keep `NAME.kernel.c` and `NAME.state.c` together. The byte accesses and parser support a boolean interpretation. Symbol spacing cannot prove the original storage extent. That uncertainty keeps `--require-all` open. Export CRCs, registration with the device, runtime behavior and concurrent updates need independent verification.

### Recover a procfs integer reader

Under `recover --missing-from IMAGE`, inspect `proc_candidates` for groups with a complete registration path. Select just the four functions in a new driver group with `kernel_trial = true` and run `recover NAME`. The current ARM rule follows the level-six initcall through proc_create, file_operations, single_open and seq_printf to a single signed 32-bit global. It checks the initial value, format, error message, full table, external seq_read target and open callback. It accepts an immediate return in the exit routine only when that is the entire stock function. Other layouts stay open. Check the global's writers separately.

### Recover I2C probes and inline register writes

Check `i2c_candidates` in the `recover --missing-from IMAGE` JSON. Each candidate joins a level-six registration and exit to the driver structure, a terminated I2C ID list, an OF match table and the two callbacks. Include every name from its `functions` mapping in the driver group, especially interrupt threads with unrelated names. Set `kernel_trial = true` and select the generic compiler profile. Run `recover NAME --require-all` and repeat with `--check`.

The generator currently covers two related ARM layouts with two GPIOs, one or two supplies, and contiguous two-byte sends. It checks the command words against the values logged on success, both result branches, and the sequence of services. Each write has a probe offset. The reconstructed helper must inline into the original callers. Retain unusual strings, status handling and cleanup paths during comparison. The ordinary whole-function checks still decide agreement. Device lifetime and cleanup need independent review before reuse.

With `replay_i2c = true` under `[recovery]`, ld.lld and Unicorn run finite differential tests against both objects. The comparison covers commands, logs, data accesses, regulator and GPIO arguments, registration targets, delays and return values. The services are modeled. To check raw board evidence, install python3-libfdt in the Python environment and set `inspect_i2c_trees = true`. The command verifies captured tree hashes, checks complete compatible strings and records named properties and overlay fixups. A missing property on a raw node may be supplied elsewhere. The result cannot identify the active board.

### Verify built-ins in a linked kernel

Set `link_source` in each driver group to the donor-relative path of its reviewed generated C file. Place the identical file and the Kbuild edits under the donor's private built-in overlay. Configure `[linked_trial]` with the pinned base `donor`, zero-based generic ARM compiler `alternate` matching each group's `kernel_alternate`, a `wrapper` path, its `wrapper_sha256` and a `make` argument list. The wrapper must invoke `KR_TRIAL_CC`. Kbuild receives the profile through KCFLAGS. Keep big builds on the mounted work volume.

```sh
kr recover sdcard --require-all
kr link-trial misc-01 -j 14
kr verify-linked misc-01 sdcard
kr verify-linked misc-01 sdcard --check
kr audit-linked misc-01
kr audit-linked misc-01 --check
```

To try a calibrated compiler in a fresh build, map its run name to the last enabled stage in the device configuration. For example, after checking all five stages with `kr calibrate-arm`, use the following.

```toml
[linked_trial.compiler_stages]
misc-02 = "store_order"
```

The run uses the pinned compiler for that stage and adds all stage flags through that point to KCFLAGS for the whole kernel. The linked alternate must match the calibration candidate. Kbuild supplies its own kernel C flags. Unlisted runs retain their original compiler and flags. Keep the independently compiled recovery objects on their original profile and verify them against both images again. Use `kr audit-linked misc-02 --check --preserve-imports misc-01` when the earlier run includes imported objects. It replays both audits, checks that stock is identical and compares every imported function and table by source, symbol and size. It exits with status 1 for any lost match or dropped symbol, including previously open names. The comparison keeps new and lost matches separate. Recheck the generated driver groups independently with `verify-linked`.

Run `kr explain-linked RUN` after the linked audit. Replay with `kr explain-linked RUN --check`. The `differences.json` file groups store permutations and local branch differences in the imported ARM sources. It uses ARM mapping symbols to skip literal pools and excludes relocated words. For a local branch, the unique named target, every intervening symbol boundary and the sum of the size changes must account for the entire displacement. `affected_callers` lists the callers to revisit for each size change. All these rows remain open until a new build matches the original comparison.

For a historical build that used a different source location, add `[linked_trial.source_locations.RUN]` and set the driver group name to its original relative C path. The override applies only to that run and group. Both the source and object must be in the verified manifest, and the regenerated source digest must still agree. A known failed build should reproduce the original issues.

Choose a fresh run name for each build. The command clones the pinned donor, applies private edits, seeds olddefconfig from stock and builds zImage under `work/linked/RUN`. Keep the JSON manifests and log. Verification checks file hashes, the decompressed Image and the embedded configuration. Both the independently rebuilt candidate and the Kbuild object must agree with both images on all selected functions, full data extents and supported relocation targets. Initialization checks include the level, ordinal, adjacent named slots and unique pointer. Exit registrations are checked in the objects. Replaying a saved run checks the recorded artifacts and recompiles the candidate. A second whole build needs a new run.

For older compilers without a macro prefix map, set `[linked_trial.diagnostic_paths]` and assign the new run name a list of at least two imported or edited C files. Supply the relative paths only. Each must occur in a complete, absolute, NUL-delimited filename in stock. They must agree on a single source root. The tool uses this text solely for source diagnostics. It never accesses the recovered paths. A `#line 1` directive names each private translation unit and keeps the original line numbers. The manifest records the discovered names and original and mapped digests. Replaying the run re-derives the filenames and verifies both sets of digests. Use a separate run for this experiment and keep the unmodified comparison. Leave generated sources checked by `verify-linked` unchanged.

For diagnostics add `globals` to `[linked_trial]` and optional `[[linked_trial.control]]` records with a modified C `source`, list of `functions` and `tables` mapping names to byte lengths. The audit requires the baseline Module.symvers and stock module inventory. It compares version issues, configuration differences and control objects independently. Aligned data pointers and bounded ARM MOVW/MOVT references give leads for shared state. Indirect users and other address forms can be missed. A matching version or control table prefix cannot close an open function. Neither command establishes module compatibility, runtime behavior or bootability.

Use `kr audit-controls RUN` and `kr audit-controls RUN --check` to compare every emitted function in the configured control sources. The separate `controls.json` report keeps each image’s verdict and counts full matches in both. It checks embedded list heads by validating both self-pointers and all surrounding bytes. It can also verify a two-object constant section with one named table, a gap and one compiler-local constant. The named anchor must be unique and its span must cover the entire section. All bytes after the table must agree without relocations. Review `original` for the initial unresolved comparison and `constant_tail` for the extra evidence. Do not add these totals to the selected control counts.

For a separate upstream driver tree, pin a `[[donor]]` by name, path, URL and full revision. Add a `[[linked_trial.source_tree]]` with its `donor`, a new donor-relative `destination` and an explicit `files` list including build files and licence. Only tracked regular source files and LICENSE can be selected. The trial reads committed contents, records their hashes, then applies the private overlay. Include only C files built by the selected configuration. Each needs a recorded object. Keep Kconfig and parent Makefile changes in the overlay. If the configuration changes, verification also rebuilds and replays the same source under the run's headers in `reports/linked/RUN/recovery`.

Read `initcall_comparison` for the full level-six order, including the sync subsection, and inspect any unresolved slots in each image. Each registration label must correspond to its pointer target. Review `import_comparison` for the per-file donor checks against both images. Only `agree/agree` counts as a match. The denominator covers names emitted by the imported objects. Missing stock-only names, unreferenced source and inline behavior outside those callers still need investigation. A BSS extent is evidence of layout only.

Inspect `registration_changes` even when the stock and donor initcall labels match. It compares the direct ARM registration calls of named initializers across levels, including delayed registrations. A driver can move from I2C to SPI without changing the initializer name. Use `driver NAME` to check the calls and callback tables. Literal pools can resemble branch instructions, and indirect or wrapped registrations can go undetected.

## Profile the whole stock image

Keep a separate function estimate with `python3 -m krlib.corpus_metadata -d "$device" --run "$primary" --control "$control"`. This uses loaded ELF sections, ordered symbol boundaries and initcalls. Preserve executable exit code, ambiguous records and the original named-location denominator. Registration and data evidence do not count as new functions.

For a local address mismatch combined with a local branch, run `python3 -m krlib.local_branches "$device" "$primary" "$checkpoint" "$control"` and repeat with `--check`. Resolve private addresses independently in each layout, require the original linked comparison, repeat the split build and check all branch fields and destinations. For repeated source basenames, use `python3 -m krlib.scout_owners "$device" "$primary" "$checkpoint" "$control"` with the same replay. An owner needs unambiguous independent text peers, both neighboring bounds, the entire local object and exact callers against both images. These scouts do not change census verdicts.

Before starting a new recovery pass, run `kr snapshot-corpus RUN LABEL`. It saves the current summary and function inventory in the device work directory and refuses to replace an existing label with different contents. After rebuilding the profile, run `kr compare-corpus RUN LABEL`. The resulting changes-LABEL.md and changes-LABEL.tsv separate new agreements from stronger verification of existing bodies. Use `--check` to replay the comparison. The kernel, module manifest and every location including size and aliases must still agree. Each location counts only once, regardless of the number of matching builds. Losing a prior level is an error.

After building an A32 linked trial, run the following from the device workspace. Keep the original stock capture, module manifest, linked build directory, donor sources, recovery reports and trial archives available.

```sh
kr profile-corpus RUN
kr profile-corpus RUN --check
```

Open `reports/corpus/RUN/index.html` locally. Each named built-in address or module section and offset counts once. The strongest evidence wins when a source trial, an isolated generated function and a linked build overlap. Read the following files alongside the explorer.

| File | Use |
| --- | --- |
| `summary.md`, `summary.json` | Read the denominator, verification levels, limitations and input hashes. |
| `functions.tsv` | Search the complete inventory by symbol, alias, source or evidence. `object_status` gives the stock and linked comparisons in that order. |
| `covered.tsv`, `objects.tsv` | Set aside C files with direct agreement for every emitted function. Ambiguous, missing, duplicate or unmatched bodies prevent this. Keep data, registration and inline consumers in scope. |
| `areas.tsv`, `modules.tsv` | Compare driver groups, source areas and separate module inventories. Unmapped name prefixes are hints about ownership. |
| `gaps.tsv` | Find consecutive open stock-only names. A provisional init-data classification requires ordered linker anchors. These locations remain in the total. |
| `locals.tsv` | Audit Kbuild matches that needed independent address resolution. Look for neighboring object names, self-pointers and proofs of unique compiler constants. |
| `regions.json` | Trace linker boundaries and read-only projections from vmlinux to the linked Image. Self-pointers must preserve the exact displacement in each copy of the object. |
| `module-trials.json` | Inspect each donor build, source hashes, warnings, code checks, changed branch words and relocation targets. |
| `module-callbacks.tsv` | Follow verified pointer graphs to the original module, section, slot and target. The explorer derives this file from the comparison and inventory digests. |
| `branches-RUN.json` | Trace split Kbuild caller proofs to their input object, command, two reproducible compilations, stock entry and linked entry. |
| `sections.json` | Review complete callers from the optional function-section builds, changed call destinations and resolved callback pointers. |
| `register-probes-RUN.json` | Use `kr explain-registers PRIMARY RUN` for whole-file compiler controls. Replay with `--check` and review losses as well as gains. |
| `module-order.tsv` | Run `kr explain-module-order RUN` after profiling and replay with `--check`. Inspect unresolved memory access ordering across the primary module builds. |
| `instruction-order.tsv` | Run `kr explain-order RUN` after profiling and replay with `--check`. Group open built-in bodies by repeated instruction order differences. |
| `inline.json` | Find conventional C definitions missing from the linked symbol table, the compiler's inline decisions and the results of separate builds. |

The profiler checks the existing Kbuild objects against both images and imports earlier comparison reports with stock and artifact digest checks. Use the original commands with `--check` to rebuild individual trials. No credit comes from a symbol name, an equal size or raw span equality alone. A visible address can include assembly, padding or data. Unnamed code and fully inlined functions have no independent count. Modules without a paired source comparison stay open. The profile refuses to overwrite earlier results if a verified location disappears or drops to a weaker verification level. Use a new run for a different stock inventory.

Choose **Most open by file and comparison** to group repeated mismatches in one image and C file. Select a row to filter the open functions, or switch to all statuses to include bodies verified by another method. The comparison filter always uses the original verdict. Built-in pairs show stock first and linked second. Each module has one verdict. Similar verdicts help prioritize an investigation but do not prove a shared cause.

To replay the explorer in a browser, set `KR_CORPUS_HTML` to the generated index.html and run `python -m unittest discover -s tests -p test_corpus_browser.py` from the tool directory with Playwright for Python. Set `KR_CHROME` to a local Chrome executable if needed. The test independently groups the TSV and checks the top five selections, control gains, resets and viewport widths.

### Replay a recovery queue

Use `python3 -m krlib.compiler_regressions "$device" "$primary" "$checkpoint" "$parent" "$trial" --output "$folder"` to review gains and losses per source against a pinned linked parent. Add further trial names before --output for adjacent comparisons. Use --pins for separately pinned scout inputs and replay with --check. Retain prior proofs for compiler regressions. A union of multiple builds does not describe the results of any individual build.

Run `python3 -m krlib.control_evidence "$device" "$name"` and repeat with --check. A control_evidence recipe pins the primary, checkpoint and summary SHA-256. The owner-blocks method intersects two controls with different objects, identical source and the same independently proven stock objects. The local-branches method rebuilds split objects. The trace-descriptors method checks the descriptor, string and pointer cell in both images. Include the chosen control_evidence names in the scout queue to deduplicate by address.

Use `python3 -m krlib.stage_queue "$device" "$primary" "$checkpoint" "$name"` to stage a validated queue. The private work directory under tmp must be new. The command writes the original and draft configurations, a baseline copy and a fresh profile. It runs every configured historical queue twice against the staged profile and checks all snapshots for losses. Review all results before publication. Unsupported queue edits stop before a build.

For an independent ARM syscall alias review, run `python3 -m krlib.scout_syscalls -d "$device" --run "$primary" --control "$trial" --checkpoint "$checkpoint"` and capture the JSON twice. Use repeated --source and --exclude-symbol options to record the selection. Check the EABI table, source alias declarations, exact two-name registration, object ownership, both bodies and all targets. Never count the same stock address twice. This scout leaves the general alias handling and census unchanged.

The optional `syscall-pairs` method in `control_evidence` requires two linked controls at one pre-merge checkpoint. Pin the selection text file relative to the device directory with `selection` and `selection_sha256`. Supply explicit `--source` options and any `--exclude-symbol` options in the file. Both builds must agree on the stock bytes, owner, source, registration slot and alias pair. A call to another alias requires that target in the same intersection. Only a fully replayed pair can change the cumulative verdict. Both raw inventories keep their ambiguous verdicts.

Two more optional methods accept explicit `sources`. Use `trace-locals` with one control to resolve ordinary data alongside trace descriptors, with separate private address maps for each image. Use `scalar-runs` with two controls to compare repeated static storage. Require distinct corroborating callers and reject alternative same-name positions. Keep singleton cases open. Staging preserves the checkpoint's module comparison file by hash before starting a fresh profile.

### Replay inlined registration and workqueue paths

Use `python3 -m krlib.driver_benchmark "$device" "$name"` followed by `--check`. Keep the parent source revision and compiler profile pinned. With `section_calls = true`, the driver replay checks fully assembled local branches against an independent split build, even when the original revision did not request that check.

For a pinned source delta, `callback_order` selects a previously measured record and the stock instruction range. Use `callback_order.moves(text, symbol, slots)` to enumerate one change at a time inside runs of plain C assignments. Review any proposed edits before compiling. Never move assignments globally based on output offsets. The checker requires an agreeing initializer first, then rechecks every assigned slot and instruction position in the regular and split objects. A slot names a target. A separate body comparison establishes its implementation.

The optional `firmware_bindings` check currently applies to the FocalTech flash adapter. It combines the measured pointer lifetime with independently verified tables and a workqueue callback. The regular, partially linked and split objects must all pass. This check binds only the proven pointer, leaving its colocated data alias unresolved.

### Compare independent linked builds

Use a second run to test a compiler profile or restore diagnostic filename literals across a pinned kernel tree. Keep the main run and its artifacts. For example, after configuring two independently built runs with the same donor, configuration and imports, extend the device file as follows.

```toml
[linked_trial.diagnostic_paths]
alternate = ["fs/example/first.c", "fs/example/second.c"]

[linked_trial.diagnostic_tree]
alternate = "preserve-genksyms"

[corpus.linked_controls]
primary = ["alternate"]
```

Replace the two example paths with recorded private sources. Their complete diagnostic names in stock must establish the same root. Discovery adds only full, NUL-delimited C and header filenames under that root that also name regular pinned Git files. The tool checks each original blob or recorded overlay and saves both original and edited hashes. It never opens a filename from stock. When compiling a C file, the mapped name begins at the original line 1. During symbol version generation, the compiler supplies its original main input name via `__BASE_FILE__`. This distinction matters because genksyms treats main-file and header types differently. The older Boolean `true` mode maps names during both passes and can change export versions. Retain that mode only for replaying experiments.

Build with `kr link-trial alternate` and run `kr audit-linked alternate --preserve-imports primary`. Recheck the individual driver groups with `verify-linked`. Compare module version issues and initialization separately. A complete body comparison cannot establish module compatibility.

Run `kr profile-corpus primary` and replay with `--check`. Each control must match the primary stock, donor revision, seed, final configuration and all Module.symvers rows, including multiplicity. The profile independently compares each control object with stock and its own linked image. Only complete dual agreements can promote the same bounded stock location. The primary object verdict stays in `object_status`. The control's `functions-RUN.tsv`, `objects-RUN.tsv`, `locals-RUN.tsv` and `regions-RUN.json` hold its own results. Use the gains button in the explorer or filter `linked_gain` to find the new matches. A file enters `covered.tsv` only when one build verifies every emitted body. Extra files must match the primary file's original digest and emitted function set. Continue reviewing data, callbacks, inline callers and registration independently.

### Compare compiler options without overwriting earlier builds

Use `tools/build-arm-llvm8.sh` with the same three pinned archives and separate empty destinations. Build twice and compare the resulting compiler digests. The new modes extend the shared-adds profile and default to disabled until the corresponding flags are supplied.

| Build mode | Pinned compiler key under recovery.calibration | Linked stage |
| --- | --- | --- |
| `--indexed-loads` | `indexed_loads` | `table_index`, `load_results`, or `indexed_loads` for both |
| `--sibling-phi` | `sibling_phi` | `sibling_phi` adds reuse across sibling paths to both options |
| `--group-init` | `group_init` | `group_init` groups independent constant initializers and schedules addresses feeding bulk stores |
| `--power-select` | `power_select` | `power_select` keeps a scalar integer select between zero and a power of two through DAG combining |
| `--byte-sign` | `byte_sign` | `byte_sign` extends indexed loads with a signed byte comparison for single-use A32 bit-7 branches |
| `--store-release` | `store_release` | `store_release` extends power select with an equal-height scheduling preference for an immediate zero feeding a store before a register overwrite |
| `--remat-cost` | `remat_cost` | `remat_cost` extends byte sign with a configurable spill weight for values that the compiler can rematerialize |
| `--field-init` | `field_init` | `field_init` uses explicit store operand latency, orders independent callback addresses and includes constant initializers in frame and grouped store passes |
| `--field-init` | `field_init` | `store_inputs` adds only explicit store operand latency to the byte-sign control so that its effect can be measured separately |
| `--read-test` | `read_test` | Keeps a dependent comparison after an inline read and its full DSB barrier. This extends `store_inputs` without removing a barrier. |
| `--call-phi` | `call_phi` | Extends `store_release` by retaining shared call results on PHI edges and testing alternate scheduling and allocation weights. Use it as a scoped module experiment. Retain earlier builds. |

A rematerialization trial needs a percentage for the run under `[linked_trial.remat_cost_percent]`. The upstream value is 50. Compare hypotheses on independent files and report losses. The value influences allocation priority without assigning registers directly.

Before adding fresh runs to the inventory, run `python3 -m krlib.scout_linked DEVICE PRIMARY CHECKPOINT PARENT NEW_RUN [MORE_RUNS...]` and repeat with `--check`. Choose a parent among the checkpoint's linked controls. The command repeats the linked scans, checks the pinned parent TSV, and writes the overlap, gains and losses under `reports/corpus/PRIMARY/scouts/CHECKPOINT/PARENT`. In the TSV, a parent loss means at least one trial missed that parent's match. The missing column identifies which trials. Already covered locations and upgrades are separate from new locations. The preview leaves the inventory untouched. Retain the earlier controls when integrating the new runs, then compare the complete profile against the checkpoint.

An entry under `[linked_trial.register_order]` replaces the single reviewed callee-save preference for the same named calibrated run. Keep the original run. The register probe report records later linked confirmations by name along with the changes and losses in each isolated experiment.

The direct scan can also identify repeated, unaliased local text names. It pairs a complete label sequence between two unique names in each image, demands one occurrence within that interval and requires Kbuild and linked ELF file ownership before comparing either body. Inspect `repeated.json` and `repeated-RUN.json`. Each proof includes both offsets and the matched neighbors. A second pass checks nested table pointers using these specific callback locations and uniquely relocated read-only objects. See `nested.json` and `nested-RUN.json`. If counts change, review the Kbuild inventories again. Changes in commands, file contents or emitted functions cannot pass a count-only review.

Set `workers` under `[corpus]` to overlap the primary scan, external module builds and independent linked scans. The default of 1 runs sequentially. A value of 6 allows a primary, a module worker and four linked controls. The module worker already uses parallel make. Set the total according to available memory. Evidence always merges in configuration order and the full replay verifies the same files.

### Trace events and repeated callbacks

Add a trial name to `corpus.flash_rechecks` to replay its FocalTech comparison during the profile. Each newly credited body needs the same stock span, a single source owner and a complete replay. Set `corpus.static_inline = true` to emit `inline-static.json` for static functions missed by the first search. Only a complete repeatable comparison adds object evidence. Inlined callers are tracked independently.

For unassigned stock names without a linked donor body, run `python3 -m krlib.scout_inline DEVICE PRIMARY CHECKPOINT` and repeat with `--check`. The preview searches for unique static definitions, including names on a new line and functions containing conditional code. It adds a noinline and used attribute to the declaration only. The compiler selects active code with the original configuration. The report records original inline sites and checks emitted bodies from two builds. Review the evidence in `scouts/CHECKPOINT/static-inline.json` before adding a new control.

### Scout several families in parallel

Freeze a checkpoint first. Each scout writes its own report below the primary inventory. Use separate trial names and scratch directories. Run each command from the toolkit with `python3 -m krlib.` before the module name and repeat with `--check`.

| Command | What to review |
| --- | --- |
| `scout_history DEVICE PRIMARY CHECKPOINT` | Check unlisted archives for identical stock, revision, seed, configuration and complete export rows. Use scout_linked on eligible archives regardless of age. |
| `scout_constants DEVICE PRIMARY CONTROL` | Rank open A32 functions with fully enumerated immediate changes. Inspect consistent shifts by source directory. Reordering, register changes and data references require separate evidence. |
| `scout_stores DEVICE PRIMARY MODULE_STEM` | After explain-module-order, inspect load destinations that reach a stack store within twelve instructions. Branches, writes, relocations and data boundaries stop the search. |
| `scout_helpers DEVICE PRIMARY CHECKPOINT` | Set `helper_trials` in the scout queue to pinned source trial names. Rank inlined helpers by distinct open callers and list verified controls. Use sites only as leads for whole-caller tests. |
| `scout_exports DEVICE PRIMARY PARENT TRIAL` | Inspect a literal table experiment with changed export versions. Compare changed versions directly to bounded stock records. Its individual body results remain outside the profile. |
| `scout_queue DEVICE PRIMARY CHECKPOINT` | Join independently replayed previews by image, section and offset. Check size and symbol, drop prior matches and list export holds separately. This command never changes coverage. |
| `scout_remaining DEVICE PRIMARY CHECKPOINT` | Verify the queue against the saved checkpoint. Write remaining.md, remaining.tsv and remaining.json with the unexplained locations and most frequent source paths. Keep ambiguous, unbounded and export-held rows. |
| `control_evidence DEVICE NAME --check` with `method = "local-sites"` | Identify repeated local text by stock `offsets` and `sources`. Require both neighbors, exact file membership and full comparisons. Repeated basenames need an independent group of peer functions. |
| `control_evidence DEVICE NAME --check` with `method = "global-calls"` | Map `providers` and `users` from symbols to source paths. Distinguish a single uppercase T entry from lowercase t alternatives using the input and linked ELF binding. Require undefined A32 call imports and reject wrong targets. |
| `control_evidence DEVICE NAME --check` with `method = "section-units"` and `warning_flags = true` | Check anchored, zero-initialized one-byte warning flags in `.data.unlikely`. Require independent callers in one object and reject all alternative addresses. |
| `control_evidence DEVICE NAME --check` with `method = "selected-definitions"` | Resolve duplicate C definitions using two pinned ARM controls. Specify the compressed boot ELF in `boot`, exact `symbols` and both owners in `sources`. Require either a strong definition and weak fallback or a separate boot link with relocated peers and complete zImage projection. Verify the kernel body and all targets in both controls. |
| `scout_assembly DEVICE PRIMARY CHECKPOINT FIRST SECOND --roots arch/arm lib` | Find common assembly source candidates for unmapped rows in remaining.tsv. Require agreement on source digest, section, input offset, extent and label type. These are search leads only. |
| `module_incremental DEVICE NAME` | Rebuild selected ARM module units in private scratch from an archived standalone build. Reproduce the original composite first, relink the revision twice, regenerate module metadata and compare selected functions. |

When working on a residual list, start with archived objects. The `section-units` control uses two independent linked controls, a checkpoint, a list of C sources and a fingerprint of their common stock evidence. It accepts complete data sections and exact reference targets in each image. For coalesced constants, supply a `merged` array of tables mapping both C source paths to their local constant names. The verifier checks both inputs and rejects other labels at that destination. Every accepted caller must fail with substituted destinations. Replay with `python3 -m krlib.control_evidence DEVICE NAME --check`.

For an incremental trial, put an exact source patch and matching TOML file in the device's trials directory. Pin the standalone bundle, build label, module group, stem, stock image and compiler. Record the selected sources and input hashes, including each compiler command, linker scripts, metadata tool, build manifest and ordered module list. The selected source list includes any edited headers. Other objects stay at their archived versions. Use header changes only to explore a hypothesis until a separate build checks all consumers. Keep the incremental comparison outside the census.

Set `[scout_queue.CHECKPOINT]` with optional lists of `sources` (relative report paths), `modules` (probe names), `linked` (relative scout paths without extensions) and `export_holds` (array trial names). The queue records input digests. Rebuild each underlying comparison before promotion. Preserve the archived controls and require the complete profile and checkpoint comparison to pass.

Before changing the profile, use `kr explain-module-order RUN --checkpoint CHECKPOINT` to retain the original module comparison file by digest. Use `--checkpoint CHECKPOINT` with scout_stores and scout_constants to write historical diagnostics under the checkpoint's scout directory. The same option on scout_exports selects the historical stock inventory. Recheck each with `--check`.

Run `kr profile-corpus RUN --stage LABEL --reconcile CHECKPOINT` with the reviewed additional controls configured. A new label places the full census and explorer in `WORK/corpus-staging/RUN/LABEL`. The live reports stay in place. This compares the stock identity and level of every prior location, all queued builds and source revisions, and the export holds. Module rankings can change but their comparison facts must remain identical. Use `--check` with the same arguments for a full repeated scan. The shorter `python3 -m krlib.scout_reconcile DEVICE RUN CHECKPOINT --folder PATH --check` audits the saved census without recompiling. Review the complete delta before replacing published files.

For wrappers with repeated field initializers, use `python3 -m krlib.scout_fields DEVICE PRIMARY NAME`. Set `[field_scout.NAME]` with a checkpoint, module stem, a list of example symbols in `examples`, expected family size in `count` and ordered field names in `fields`. Configure a single C unit and an ordinary parent in the module revision. The scout matches stock ARM mnemonic sequences among open wrappers and proposes swapping the first two adjacent assignments. It requires the same owner and simple operands. Inspect the C for side effects, conditional compilation, volatile fields and aliasing before accepting a patch. Pin the resulting digest, repeat with `--check`, then build the module. Use `source_order = true` only for a scoped LLVM source-order scheduling experiment. Check the code change and scheduler independently, retain the parent and inspect every loss.

Add `--probe NAME` to scout_stores to compare each predicted site against a separately rebuilt module. Inspect false positives and losses as well as the matches. Require the original and disabled compiler hashes for the modules to agree.

For built-ins, `scout_constants DEVICE PRIMARY CONTROL --stores` separately groups single-base word-store permutations. The totals split contiguous, aligned stores with distinct destinations by both compiled and stock order. This is a way to choose compiler tests. A reorder may affect device behavior and earns no credit.

To test a module C revision, set `revision_from` to an ordinary module trial, pin the digest of `trials/NAME.patch` in `patch_sha256`, and list the exact edited C paths in `units`. Use `kr probe-module PRIMARY NAME` and repeat with `--check`. Only the selected C files may change. The compiler, original source digests, wrapper, configured flags and module owners must match the parent.

For a load feeding a stack store, test `stage = "store_inputs_only"` with `compiler_from` pointing to a shared-adds parent. Select a small set of `units` and reserve independent translation units for validation. This adds only `-mllvm -sched-store-inputs` to those files. The probe rebuilds the complete module at one path with each compiler and the new option disabled. Both tools use the same debug prefix maps for Clang's built-in headers. Their complete module hashes must agree before enabling the option. The active module is built twice. Review losses and gains before trying `units = "all"` in a separate trial. The earlier control remains necessary for any lost matches.

From the toolkit directory, run `python3 -m krlib.trace_flags DEVICE PRIMARY` and repeat with `--check`. The scanner reads the verified inventory and all linked controls. It lists open A32 trace event handlers where the stock body is one word longer and a unique signed-byte comparison corresponds to a bit-7 test in every control. Inspect `trace-flag-probes.tsv`. A signature describes a short instruction sequence only. Require fresh builds, branch and relocation checks and the complete stock comparison for any credit.

To replay the exact candidate set from an earlier snapshot after testing another compiler, add `--checkpoint NAME`. The scanner validates every stock identity, looks up the original trials and joins the current status and evidence by offset. Results are saved separately. Run `KR_BYTE_BRANCH=DEVICE PYTHONPATH=tests python3 -m unittest test_byte_branch` with Unicorn installed to test both branch senses, all byte values and five upper-bit patterns. Thumb, older ARM, different masks and materialized Boolean values are controls.

The primary scan now resolves repeated callbacks in rounds. To independently replay those rounds, run `kr explain-repeated PRIMARY CONTROL`. Every additional round uses completed proofs from earlier rounds in that same input file. An exact input offset, section, length and name are required in addition to the verified stock and linked addresses. Self-references and unseeded cycles cannot bootstrap a proof. Inspect `repeated-callbacks-CONTROL.json` and repeat with `--check`. Only the primary scan contributes to coverage.

### Isolate diagnostic filename effects

When a control changes multiple settings, test the filename separately. Choose a previously unmapped file with new agreements in one control. Review the original Kbuild command under the primary output directory and pin the complete .cmd file's SHA-256 from objects.tsv in the device file. Only use reviewed commands from your trusted builds.

```toml
[corpus.filename_probes.primary]
"drivers/example/example.c" = "<reviewed command_sha256>"
```

Run `kr explain-filenames primary alternate` and repeat with `--check`. Both compilations use the pinned primary compiler, flags, headers, private output location and unchanged C input. Only the diagnostic filename differs. The control must reproduce the original body's bytes and references for every emitted function. The tool checks the original target difference against stock, agreement with the primary linked image, then the mapped body against stock, the alternate linked image and the alternate object. Local targets require independent evidence. Unresolved or changed comparisons remain unexplained. Read `filename-probes-alternate.json` in the primary corpus directory. This diagnostic never increases the verification count.

If only a header literal changes, the probe verifies the original header digest and supplies a private copy to Clang with a single virtual file overlay. It holds the main C filename fixed. The object bytes, relocation sites and every other reference must be identical. The report names the one mapped input. Clang's inline remarks identify candidate call sites in the reproduced caller. They cannot establish the original compiler's inline decisions or verify the callee in isolation.

### Resolve local data before rewriting a caller

An ELF object size can be smaller than the distance to the next kernel symbol. The profiler first checks the ordinary exact extent. If this fails, it can use two consecutive named data objects with the same spacing in the original C object, linked vmlinux, linked Image and stock. The ELF files must agree on both object sizes. The second name must belong to the same input section. Initialized data requires an exact comparison of the intervening bytes and the original object, including pointer relocations. For zero-filled objects the checker requires the ELF NOBITS bounds. The evidence records the original size, the adjacent label and its input section offset. No function or object is resized.

For a private compiler constant without a kernel symbol, the profiler searches the checked read-only region independently in both images. It requires exactly one complete occurrence in each. It resolves references to strings by the full NUL-terminated value and references to callbacks by their unique function entries. Only then can it apply the addresses to that C unit and compare both full caller bodies. Ambiguous matches and unsupported relocations remain open.

Two additional read-only proofs require ELF ownership before locating a caller. A named object can be followed by unrelated unnamed data. Require matching input and output object sizes, a unique complete relocated copy at the named address in both regions, the same next symbol and spacing, and a separate full table check. The intervening data is outside the proven object.

A repeated literal without a visible name can instead be positioned from at least two uniquely named objects in the same input section. Require a single common translation in each image, local ownership, equal bracketing symbol distances and an exact comparison of the whole intervening literal interval belonging to that input section. Reject overlaps and every relocation in the interval. The address is private to the verified object and offset. For a nested table, compare every parent byte and pointer separately.

For the last object in an input section, the next name can belong to a different C file. Require the exact input section end, a sized output ELF object and the same unaliased successor and distance in both images. The interval between initialized objects must contain only zero bytes in both images. For BSS, verify the NOBITS section and sizes instead. When the stock linker omits both BSS boundaries, the profiler uses only the interior between two unique common B/b symbols beyond the initialized image. Their extents must agree with the linked NOBITS objects. The chosen bounds appear in regions.json. See next_distance and next_size in locals.tsv. The input object keeps its original size.

For duplicate private data names such as separate drivers' local state pointers, look for a unique, directly adjoining object from the same input section. Each eligible neighbor must identify the same unaliased site independently in both kernels, with matching sizes, storage types and output ELF entries. Initialized data must match completely and have no relocations on this path. The resulting binding is local to that object and cannot replace a global name. The neighbor_pair field records the anchor names, relative positions and the two addresses. Any ambiguity leaves the body open.

If there is no adjoining input anchor, the profiler checks ELF ownership and the enclosing output symbols. A private STT_OBJECT must belong to a unique STT_FILE in vmlinux and match the input owner. A global object requires a single global definition. The same two unique names must bracket the selected site in both kernels. All intervening names, positions, types and extents must agree, including gaps in initialized storage. Multiple occurrences of the target inside that interval keep the result open. The selected data object still needs its full initialized bytes and pointer checks or a bounded NOBITS extent. Read owner_interval in locals.tsv.

When a linked ELF repeats a source basename, require the original object to contain exactly one such file record. Check the positions and sizes of the local functions in the same linked file block. Require two other uniquely named functions with the original section-relative distances. Continue checking the stock callback entry independently. A repeated successor may bound an already identified data object only when its exact address has an unaliased extent in both images and the output ELF confirms that second object. Keep this evidence local to the reference.

### Follow local function pointers

Use **Open callback targets** in the explorer to find unresolved bodies referenced by verified callers. Expand a row for the distinct caller names. The callbacks.tsv report retains a row per run and reference, including both stock offsets and the current target verdict. The count covers local function pointers checked through Kbuild relocations. It does not enumerate every callback in the system or establish execution.

When a local function pointer cannot use the ordinary exact extent check, callback_entry records separate entry evidence. Require a function start at offset zero within the target, verified ELF ownership and linked size, an unaliased entry and identical preceding and following function names in both kernels. The first unrelocated ARM instruction must agree. The caller still requires full byte and relocation agreement against both images. The callback can have a different stock size. A pointer comparison can never promote that body.

### Replay supply initialization experiments

For a generated dual-supply driver and a compatible linked compiler profile, run `python3 tools/supply-initializers.py -d DEVICE GROUP CONTROL` from kernel-rebuild. Replay with `--check`. This tests a shared success log, configuration assignment order, workqueue publication barrier, data store qualifiers and two compiler flag sets. The full candidate goes through the normal function and data comparisons. Review lost agreements and unresolved targets in reports/recovery/GROUP-initializers-CONTROL.json. Experiments can change ordering semantics and never replace a candidate or award coverage.

### Rebuild external ARM modules from source

Keep the linked tree, configured output directory, Module.symvers, compiler and pinned donors on the work volume. Use one or more independent recipes in the device file.

```toml
[corpus]
module_trials = ["sound"]

[module_trial.sound]
donor = "vendor-sound"
manifest = "trials/sound.toml"
kernel_includes = ["include/linux"]
```

The recipe is TOML. Under `[sources]`, map each internal module name to an ordered list of donor-relative C files. Add any compile-only support modules to `[providers]`. Use `[kbuild]` for donor-relative `includes` and simple `defines`. A device recipe may supply these instead, plus a forced `header`, pinned kernel header mappings and a compiler `stage`.

If an existing external build records absolute paths in `.tmp_versions/NAME.mod` and `.NAME.o.cmd`, capture a starting recipe with the command below. The capture reads the ordered C inputs, donor include directories and common definitions. It never executes recorded command strings. It rejects conflicting per-file options and refuses to overwrite a different manifest. Check other options and kernel include directories separately against Kbuild.

```sh
kr capture-module-sources sound /absolute/path/to/build sound_driver
kr capture-module-sources sound /absolute/path/to/build sound_driver --check
kr profile-corpus RUN
kr profile-corpus RUN --check
```

The profiler generates a private Kbuild from pinned source, compiles twice from empty directories and compares complete module files, diagnostics and source ownership. It keeps the C, headers, Kbuild and objects under `module-trials/RUN/TRIAL` on the work volume. Optional `diagnostic_paths = true` restores diagnostic filenames using `#line` only when at least two unambiguous stock strings identify the same build root. Those strings are never opened as files.

Each verified body needs one source unit, all instruction and data bytes, ARM mapping symbols and resolved targets. For changed direct branch displacements the checker resolves the same unique entry in each image, reapplies the stock displacement and requires the exact stock word. Moved calls with relocations require the original name and PC bias. MOVW and MOVT address loads require explicit zero-addend ELF symbols. Moved data needs equal extent and complete contents or a bounded zero-initialized range. In-function table entries must point to matching code offsets. Unresolved or ambiguous cases stay open.

Several trials may cover one module. A whole-module comparator match takes priority, then the largest number of verified bodies, then the trial name. Other builds may contribute independent body evidence. The combined count never describes one linked module. Check symbol versions, dependencies, signing and runtime separately.

For a repeated private name, inspect `private_symbols` under the module comparison. The trial must retain a unique STT_FILE record for the source. The stock image can omit those records. Look for the same ordered sequence of local functions and objects between two unique names in both symbol tables. At least one boundary must belong to that trial source. The sequence includes checked function-name strings, excludes ordinary compiler string labels and compares object sizes. A private match also requires the same occurrence in section address order among all siblings, a unique extent and a single occurrence within the trial unit. The report records both offsets, sizes, raw spellings and boundaries.

Qualified names identify entries and callbacks only. A body comparison requires the unique C path from the separate Kbuild input object inventory, the entire stock span and all normal branch and relocation checks. Data requires the complete initialized graph or the bounded zero-filled extent. The inventory retains each original stock name and address. A failed private comparison stays unverified even when another function with that name agrees.

For a moved A32 jump table, each ABS32 word must be mapped as data and point to the same aligned code offset inside its own function. A case can begin with a relocated MOVW, B or BL. Inspect `moved[].landing` for its instruction and offset, then look up that offset in `relocations` for the independent operand check. The body must still pass every relocation. Branch entries also require the named destination and the original PC bias.

For read-only tables, `identity` records any additional ELF evidence. A local device array and its global MODULE_DEVICE_TABLE alias need matching names and identical extents on both sides. A repeated private table name needs a unique callback in the same slot among all siblings, the same section offset and a proven parent. Both cases apply only to nested objects. A private constant may change from `.Lfunction.variable` to `.L__const.function.variable` when the labels are unique, the alternate spelling is absent in each file and both objects are referenced directly. These checks still require the complete contents and pointer graph.

A numbered local switch table must match its caller's name. Its read-only section, size and full digest must identify a unique isolated object in each image. For a compound literal, require a single incoming ABS32 reference from the same slot of the same named parent in both images. A second reference, even to an interior byte, rules out that identity. Identical contents at another slot give no credit. Both kinds of compiler-generated objects must be fully initialized leaves without child relocations. The enclosing table and the full caller must still agree.

When a module references a table that moved, inspect the function's `tables` list and the corresponding records under the module comparison. The checker follows initialized pointers through nested objects and cycles. It requires the same named objects, sizes, section attributes, scalar bytes, pointer positions, interior displacements, string contents and callback entries. The report stores the normalized data digest and every resolved field. Each graph is accepted only after every reachable node passes. A callback entry verifies its identity only. Its body needs a separate comparison.

To test diagnostic line drift, list a new trial after an ordinary control and set only `line_offsets_from = "CONTROL"` in its recipe. The probe checks same-size A32 mismatches with one source and records counts by file in `control_code_differences`. The `same-word-multiset` group contains the same normalized words in different orders. Investigate instruction scheduling and operand targets separately. This grouping earns no credit.

The `line_probes` records identify the original source hash, proposed shift, witnesses and excluded observations. Only unconditional unrelocated MOV or MOVW constants with unchanged registers can vote. At least two symbols and two distinct source lines must support a strict majority among uniform shifts. Conflicting observations within its range disqualify the file. The trial inserts one numeric `#line` before the first include, keeping the original filename mapping. It changes no operations or literals in the C source. Review the two clean builds and individual body comparisons, including any matches lost from the control. A successful comparison does not establish the original source layout.

To investigate a stock function absent from a compiled module, list a second trial after its control. The second recipe inherits the pinned control. The tool searches only the relevant C inputs for each missing function, inserts `__noinline__` and `__used__` attributes on unique definitions, and repeats the complete build and verification. See `emission_probes` for the exact changes and unresolved names. A successful body comparison leaves earlier callers and the control build unchanged.

```toml
[corpus]
module_trials = ["sound", "sound_emit"]

[module_trial.sound_emit]
emit_missing_from = "sound"
```

The **First pass** filter selects bounded open locations outside likely initialization data. Ambiguous and unbounded entries remain in the totals. Choose **One open location per file** in the ranking to see image and source pairs with at least one verified body and exactly one remaining entry in the first pass, with no additional unresolved locations. Select a symbol to inspect that last body. The ranking combines evidence from multiple trials and cannot establish whole-file coverage. Use `covered.tsv` for that decision.

Use `kr explain-order RUN` to investigate compiler scheduling. The scanner rechecks the primary ARM object against the linked control and stock. It accepts only complete lists of differing words in one mapped A32 region. Each difference must be part of a disjoint adjacent pair with the exact opposite order in stock. All pairs in a function must have the same two mnemonics. The tool skips changed relocations, literal pools, PC operands and control transfers. The TSV gives every pair's starting byte offset and the first pair's operands. Compare the groups in `instruction-order.json` with held-out source files before adopting a compiler change. A reordered read, write or barrier may change behavior. Every result stays open.

In the local explorer, select **Most open by source file** to rank assigned locations. Select **Unassigned** under **Source file** to see the others. Source attribution alone earns no body credit.

For register probes, pin the Kbuild inventory through the same branch trial configuration. Require a full original match with the linked control. The stock difference must exchange one saved register consistently in the prologue and all changed restores. The probe substitutes a single register in the existing compiler preference list, compiles the entire file twice and checks the emitted symbol set. It reports all direct stock matches gained or lost. A successful experiment never replaces the active profile or adds coverage by itself.

The module order report scans only previously open locations with one assigned source. All changed A32 words must be a permutation of one unconditional immediate-offset load or store kind. The offsets may have intervening unchanged instructions. The probe rejects changed data words, changed relocation sites, unknown branch destinations, instructions involving the PC, writeback and mixed widths. Each row gives registers and displacements in stock and compiled order. Never use a word permutation as a body comparison. Investigate the compiler schedule against independent C files and require the full module verifier for any new agreement.

For an individual module function, use the internal module name in the stock inventory. The following commands save and replay a report in `reports/corpus/RUN/context/STEM/SYMBOL.json`.

```sh
kr explain-module RUN STEM SYMBOL
kr explain-module RUN STEM SYMBOL --check
```

The report lists named A32 call relocations, literal strings, stores near function entry, and register assignments immediately before calls. All instruction offsets are relative to the containing function. The evidence is limited to directly observed instructions. An assignment can be skipped on another path, a register may be reused, and an indirect or locally resolved call can lack a relocation. Treat the results as leads for C reconstruction. No prototype or body credit follows from these observations.

When a module repeats local names, also compare runs in physical order within a section. Keep the same ownership, occurrence, unique endpoint and non-overlap checks. Public function boundaries can delimit a contiguous group if both anchors have unique Kbuild owners, exact sizes and A32 entries. Every enclosed private function must belong to the left source and have an independently identifiable occurrence. Recheck private table callback slots with the new names. A resolved reference establishes a destination only. The ordinary comparator still checks every function separately.

### Test a compiler control on selected module files

Declare a trial with `compiler_from = "BASE"`, `stage = "group_init"` and an explicit `units` list after the ordinary BASE trial. The source tree, Kbuild, source list and headers must be identical. The workflow generates a fixed set of per-object compiler arguments only for reviewed paths with unique basenames. Both builds must agree. Other variants can supply independent proof for the same stock location.

Module verification retains aliases. Device-table aliases require the exact public spelling and local object, equal extents and complete data. Entry aliases require a unique module descriptor, matching ARM relocations, one owner for both names, a complete section and an independent body comparison. For nested compound literals the parent slot must be unique and the child must pass the full table walk. None of these checks awards credit to another function just because its address appears in a table.

To scout a new compiler stage before including it in a full profile, set `compiler_from`, `stage` and `units` on a separate module trial. Use `group_init`, `power_select` or `store_release`. Leave the trial out of the active module list. Run `kr probe-module PRIMARY TRIAL` twice, the second time with `--check`. The probe verifies the control inputs, rebuilds all participating modules twice, rechecks each body and reports gains and losses relative to the chosen parent. The result does not change the census. Add a successful trial to the ordered list after its parent and rerun the profile to reconcile all evidence by address. After integration, `--check` can still replay the original probe and requires identical integrated module artifacts.

For isolated module controls, set `isolated_from` to a compiler trial and `units = "all"`. Introduce changes separately. `kernel_overflow` restores the kernel signed-overflow flag. A new pinned `donor` requires an exact `changed_units` list. `disabled_config` removes only specified enabled definitions in the staged donor configuration. `diagnostic_headers` pins original header bytes before mapping paths supported by independent stock literals. Keep negative controls. The optional `private_jumps` and `private_lock_keys` checks require a proven private caller and validate the individual table entries or exclusive key references. Existing trials keep their original verifier settings.

### Find donor functions that disappeared during compilation

For supported diagnostic differences, set `diagnostic_edits = true` under `[corpus.inline]`. A single active debug call may be promoted when the stock target and literal establish the edit. Arguments and conversions are preserved. A per-function `unroll` threshold may also be tested. Require compiler evidence of prior inlining, stable repeated builds, and agreement of the whole emitted function. Anonymous constant arrays must be complete, isolated, pointer-free and unique in the bounded stock region. See `inline.json` for the original comparison and the archive of each successful adaptation.

Configure `[corpus.inline]` with the same pinned `alternate` index and compiler switches used for source trials. For an unmapped open stock-only name the profiler searches the inventoried C units for a unique ordinary definition. Each attempt starts with the unedited donor and records inline diagnostics. In a private build, the profiler adds only the `noinline` and `used` attributes to that declaration. It compiles this source twice and requires equal objects, identical header dependencies, repeatable warnings and a complete comparison with stock. Conditional definitions, duplicate definitions and unsupported bodies stay open.

An agreeing emitted function does not verify its callers. A missing symbol may also be due to configuration, optimization or dead code elimination. Consult the recorded call sites before attributing its disappearance to inlining.

Use `kr explain-inline PRIMARY CONTROL` to investigate remaining inline bodies with a diagnostic filename difference. This reruns the original probe and two mapped builds, checks the source hash against the independent linked tree and requires every changed relocation to be explained by one filename. The report in `inline-paths-CONTROL.json` is separate from the published coverage count. Replay it with `--check`.

For integration, list each approved linked control under `[corpus.inline_controls]` with the primary run as the key. The profiler uses its own freshly computed inline probe, the pinned linked diagnostic map and two new compilations. See `inline-control-CONTROL.json` for the results. The inventory credits only complete stock matches at object level.

### Verify calls across changed function layouts

After improving direct verification, a pinned inventory can change even with identical source, objects and compiler commands. Before changing its pin, use `kr review-inventory PRIMARY TRIAL`. It checks the last pinned inventory, recomputes the direct comparison without executing the saved commands, and prints a replacement digest only if the unit list, inputs and function counts are unchanged and no unit loses coverage. Inspect the reported paths before updating the pin. Changed inputs require separate review.

To scan whole Kbuild trials, inspect the primary and linked controls' `objects*.tsv` files and their compiler recipes first. Pin each inventory's SHA-256 under `[corpus.branch_trials.PRIMARY]` with a key per run. Put the preferred compiler build first. The scanner only considers open callers after the ordinary linked comparisons and stops testing a caller after its first proof. The inventory binds every C file, original object and command file. Regenerate and check the corpus after changing the pins.

The branch scanner requires an original object that matches its own linked image and has a complete list of differing words against stock. Each must be an unrelocated direct A32 B or BL pointing at the same unaliased function entry. The original object, split object, linked image and stock must preserve the complete high byte, including the condition and link bit. Reject condition 15, which includes changes of instruction set. Each proof records the numeric condition and whether the instruction writes the link register. It rebuilds the original C file twice in private storage using the pinned compiler and command with `-ffunction-sections`. The rebuilt objects must have identical digests. Each changed call requires a matching named compiler relocation. An internal ABS32 slot must reproduce the original aligned offset in an isolated, uniquely named section. The standard comparator verifies the entire caller against both images. No target or missing word is reconstructed from the expected stock instructions. Treat the result as object evidence and keep the original comparison and whole-file verdict.

Set `[corpus]` with `section_trials = ["panel"]` to rebuild a source trial twice with `-ffunction-sections`. The profiler requires the same pinned toolchain, source archive and headers. A candidate must explain every differing word as a direct branch to the same named entry in the original object and stock. The new compiler relocation must identify that same function. The rebuilt body must independently pass the ordinary A32 comparison. The profiler records object-only evidence and leaves the original mismatch visible in the source trial. A call to a verified address leaves the callee's implementation to be verified independently.

For unresolved local callback addresses, require identical caller instructions, identical relocation sites and a matching MOVW/MOVT pair. The original .text offset and the second object's separate named section must select byte zero of one unaliased function. Check that both objects and stock share its first unrelocated instruction, then verify every caller word and target against stock. Inspect the `callbacks` array for both offsets and extents. The callback itself stays open unless separately verified.

### Port a donor that fails to compile

When the project's kernel headers predate a donor API, record the exact ordered compiler errors and a reviewed local patch in `[source_trial.NAME.backport]`. Set `errors` to an array of diagnostic strings without locations, `patch` to the device-relative unified diff and `sha256` to its LF-normalized digest. Replay requires the original compile failure, exact hunks and two reproducible builds. If the original already compiles, use an independent donor control. Keep this trial separate from source transformations such as inferred fields or alternative function definitions.

## Recover a driver with little or no source

1. Run `kr builtins` to inventory linked ARM text. A filtered run replaces the report. Classic 32-bit little-endian kallsyms needs a token index, sorted absolute or base-relative addresses and a verifiable image anchor. Duplicate names and unknown ends remain open. The tool stops on an unrecognized layout.
2. Select a family with `[drivers.NAME]` in device.toml. Supply `symbols` as shell globs and optionally `config` and `compatible` as lists of exact strings. Run `kr driver NAME`. Read `reports/drivers/NAME.json` beside the annotated `.asm`. These are static clues for ARM-state code. Pointer locations suggest callback tables. Check them against structures in the donor headers. Verify direct calls, MOVW/MOVT and literal references, workqueue callbacks, error paths, resource lifetimes and return values. Inspect possible jump tables manually. Unresolved indirect calls and register flow require review.
3. Write the smallest testable unit in a private source trial. Keep provisional field offsets and signatures documented. Compile an ordinary little-endian ARM object, leaving external calls and globals as references. Test it against the captured kernel. For example, with the private RM330 reader trial in the device folder, run the following.

```sh
clang --target=armv7a-linux-gnueabi -marm -O2 -ffreestanding -fno-pic \
  -c "$device/trials/battery-read.c" -o "$device/trials/battery-read.o"
kr driver battery --object "$device/trials/battery-read.o" --only 'dji_bat_*_show'
```

The trial report checks each selected function's size, non-relocated bytes, and supported A32 MOVW/MOVT pairs and branch targets. Globals must resolve uniquely, and string contents include the terminating NUL. A wrong offset, instruction, label or format string matters. Unknown relocation kinds, missing functions and ambiguous references stay open and return exit code 1. Omit `--only` to expose the full group's remaining work. Agreement here leaves structure layout, inline callers, driver integration, boot and hardware unverified.

## Edit and rebuild

Use the same project name as the pinned base. The following filenames illustrate a new source and its build rules. Confirm the proper subsystem and path for your driver.

```sh
kr builtin-edit msm drivers/power/supply/Kconfig drivers/power/supply/Makefile
kr builtin-edit msm --new drivers/power/supply/dji_primary_battery.c
# Edit the paths printed by the commands.
kr native qualcomm --builtins
```

Edits in `builtins/PROJECT/tree` are tied to the donor revision. The trial applies them in a disposable checkout, seeds the Kbuild output with the explicit stock config or IKCONFIG, runs olddefconfig, and builds the Image or zImage named by `native.compare_kernel`. Configure the matching compiler, cross tools and native paths first using the [workspace guide](workspaces.md). The RM330 banner identifies Clang 8.0.12. Isolated object experiments with another compiler do not establish base parity.

Check `reports/native.json` for config drift and full image comparison. Check `reports/native-builtins.tsv` for the selection in `builtins.symbols`. A successful build can still have differences. Use `kr builtins --trial /path/to/zImage --only 'dji_*'` for an external trial. Offsets are decimal in the decompressed Image, and first_difference is relative to the start of the selected span. An identical span includes all bytes until the next distinct symbol. Different layout, literal pools, addresses, inlining and alignment can cause a difference even for equivalent C. Inspect data and callbacks independently.

After review, set `builtins.integrate = true` to include the edits in normal native builds and assembly. Keep unfinished trials out of the tree. Rebuild the base, run doctor, verify external modules and test `assemble --dry-run`. Use `release-check --require-match` for the final build. With the example settings, changed kernel payload or config fails strict verification. `python3 kr.py compare-kernel STOCK TRIAL` separately reports wrapper-byte equality, Linux payload equality and appended tree equality. It ignores boot ramdisks and separate overlay partitions. Declare any required board hashes under native.artifacts.

The workflow never flashes firmware. The RM330 stock config enforces module signatures. Static agreement does not establish that the device will load rebuilt modules.

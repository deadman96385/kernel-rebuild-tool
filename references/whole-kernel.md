# Recovering a whole legacy ARM kernel

For ARM64 see [arm64-kernel.md](arm64-kernel.md). Trials, memory guard and cleanup described there work for both.

Use this when drivers are built into the kernel image. The order matters. Every step here was once done late or skipped, and that cost hours. Run `next` at the start, after each batch and after a context reset. It reads the reports and names the next command.

## 1. Compiler first

Run `facts`, then `doctor`. If the compiler differs from stock, nothing else matters yet. Follow [compiler.md](compiler.md). Broad commands stay blocked until this is settled.

Changing LLVM to imitate stock is the last resort, after the search for the real compiler has failed and the user agrees.

## 2. One main build

Choose one source tree and keep it as the main build. Its count is the progress to report.

| Number | Meaning |
|---|---|
| Main build | Functions proven in one kernel from one source tree |
| Combined census | Functions proven in any of several kernels. Useful for finding leads. It does not describe a kernel that exists |

Export the tree early with `tool source_bundle`, following [independent-source.md](independent-source.md). Measure it in this order:

```
tool bundle_profile BUNDLE first CHECKPOINT        # direct comparison
tool bundle_supplement BUNDLE first CHECKPOINT     # every proof method on every open function, plus the modules
tool bundle_supplement BUNDLE first CHECKPOINT --with second     # count only what two clean builds prove
tool bundle_supplement BUNDLE first CHECKPOINT --port            # what other builds prove that this tree lacks
```

Do not choose source files by hand for a proof method. `bundle_supplement` tries them all. Move the finds listed by `--port` into the tree with `tool bundle_layer` after each batch, not at the end.

## 3. Shared causes before single functions

1. Run `profile-corpus RUN`, then `explain-drift RUN`. It compares every open function with stock and reports what several functions in a file have in common.
2. Fix the cause with the most functions. Rebuild and repeat.

| Cause | Usual fix |
|---|---|
| `shared-header` | One structure in a header used by several files. Add the missing field or config option |
| `field-shift` | The same, seen in one file |
| `line-shift` | Lines were added above. Use the right revision or a `#line` mapping |
| `extra-call`, `removed-call` | A logging macro, debug option or small donor change |
| `other-revision` | Another revision of the whole file. Search the donor history before editing |
| `constant` | A macro or enum value |

These are leads. Only the function comparison gives credit.

On the RM330 this takes about a minute. It shows, for example, one 4-byte field missing across five GPU driver files, which affects 78 functions.

## 4. Separate source problems from comparison limits

`next` groups open functions by cause. For `unresolved-reference` and `ambiguous-name` the source may already be right, so improve the proof before editing C. For `size-differs` and `code-differs`, work on source or options. `init-data` entries are probably tables, not functions.

After a comparison rule changes, compare the old builds again before making new ones. `next` says when that is due and lists builds that were never compared.

## 5. Finish files

`next` lists files with one to three open functions. Finish those in batches by file. Then work on drivers without source.

### The last few hundred

`tool kernel_report` compares one finished kernel with stock in less than a minute, without a profile or census. It is the same tool for 32-bit ARM and [ARM64](arm64-kernel.md). Source and output come from `device.toml`, or from `--tree` and `--build` for one of several builds. Run it after every incremental build. On ARM it lists:

| Output | What to do |
|---|---|
| `line-numbers` | Only warning or log line numbers differ. Use the release stock was built from, or add a `#line` marker. The `lines` patterns name the file, the first line and how many are missing |
| `addresses`, `references` | The linked layout differs, not the function. Fix the other causes first. A rest that never closes points at the linker version. See [match the final link](independent-source.md#match-the-final-link) |
| `code` | Work on the source with `source_versions` |
| `Settings absent` | Stock knows an option that the tree does not have. Its Kconfig entry and the code behind it are missing, even when the option is off |
| `Symbols linkage` | A function or variable is static on one side only |
| `Symbols stock only`, `built only` | A missing or extra function |
| `Patterns`, `Text`, `Changed data` | One change that explains several functions, texts of one side only, and tables with other contents |

The rows are in `arm-functions.tsv`, `arm-data.tsv` and the other `arm-*.tsv` files of the reports folder. `--show FUNCTION` prints one function as a diff with names in place of addresses.

`tool source_versions FILE.c --repo REPO@--all` compiles every version of a file from a Git source and compares each function with stock, in seconds and without a link. `--open` does it for every file that is open in the last report. `--file VERSION.c` adds a complete file, `--module STOCK.ko` judges a module, and `--tree` and `--build` choose the build. Start with every later release. Single functions often come from another release than the rest of the file. `explained` means equal apart from what the linker fills in. That is a candidate, not proof. A source that keeps the file in another folder is searched by its name. Nothing is written to the source tree.

The former `kr.py -d DEVICE tool open_report TREE BUILD` and `kr.py -d DEVICE tool try_source TREE BUILD FILE.c FUNCTION|all VERSION.c...` still work with their old arguments (`kr.py tool` supplies `DEVICE` automatically from `-d`). `try_source` prints the number of differing words for each version, which helps while editing one function by hand.

Causes that were left at the end on the RM330:

- Clang writes private data in the order of first use. When a table or variable is in another place, compare the order of functions and assignments in the file before changing anything else.
- The proof checks each constant against the relocations of the repeated final link. A word without a relocation is a number, even when it looks like a kernel address. This closed 37 of 84 open functions without a source change.
- Compare the list of proven patches with the joined tree. Several finds had been proven in a trial and never moved into it.
- Replacing a whole file to fix one function moves every other function in it. Combine the versions per function and keep the old numbering with `#line` after the replaced part. Two Wi-Fi files went from 40 open functions to none this way.
- A later release often adds bounds checks that stock lacks. Matching stock removes them. Keep a list of each one so that the user can decide.
- After moving an exported function, compare `Module.symvers` with the previous build. `get_x()` and `get_x(void)` compile to the same code and have different export checksums.
- Code tuned for a substitute compiler can stop matching with the real one. Remove `barrier()`, `WRITE_ONCE()` and joined exits that were added only for order, then compare again.

## 6. Batches and speed

- Screen cheaply, then stage once per batch with `tool stage_queue` and `tool publish_queue`.
- Unchanged builds are reused, so a stage costs only what changed. `--check` recomputes everything. Run it before publishing or release claims, not after each edit.
- On WSL set `reports = "${work}/reports"` in `device.toml` before the first census. Large reports are slow on `/mnt/c`.
- Put each experiment in its own file, `experiments/NAME.toml`. Adding one does not disturb a running stage. `split-config --apply` moves existing recipes. Do not run it while a stage is running.
- Use `scratch NAME --title "question"` for one-off scripts and fill in `Result:`. `scratch` lists them all. When a script is needed a second time, make it a tool with a test.
- `tool` lists every specialised check.

## Techniques by situation

For a clean legacy ARM delivery, use the [independent source workflow](independent-source.md). Keep per-function evidence, clean rebuilds, exact file equality, ABI compatibility and live hardware evidence separate. Publish a staged census only after checking every earlier queue and preserving each prior verification.

When several recovery passes are running, use the [parallel scouting workflow](legacy-arm.md#scout-several-families-in-parallel). Screen archived builds before starting new ones. Rank recurring immediates, check shared headers against multiple consumers, and trace module load order on held-out source files. Deduplicate candidate locations against an immutable checkpoint and keep export conflicts out of the recovery count.

For a whole-kernel progress report after a linked ARM trial, run [profile-corpus RUN](legacy-arm.md#profile-the-whole-stock-image) and open `reports/corpus/RUN/index.html`. Review the largest open areas, stock-only ranges and separate module inventory. Select **One open location per file** to isolate remaining bodies. Run `explain-order RUN` for recurring A32 instruction order differences. Treat those as open leads. For [independent linked builds](legacy-arm.md#compare-independent-linked-builds), use `preserve-genksyms` for tree-wide filename mappings and check the complete export table before combining results. Replay with `--check`. Keep verified function bodies separate from whole-driver readiness.

For [source-backed external modules](legacy-arm.md#rebuild-external-arm-modules-from-source), configure pinned module trials. Use `capture-module-sources TRIAL DIRECTORY STEM` for common legacy Kbuild inputs. The profile builds each trial twice, preserves per-build results and counts overlapping function matches once.

For ARM register save and restore differences, test a whole-build compiler preference on separate known-source controls and replay the holdout. See [compiler calibration](legacy-arm.md#calibrate-arm-compiler-choices). A compiler experiment never changes the comparison rules. Keep the actual stock compiler and integration status explicit.

When packaged modules name a compiler release, [benchmark it in isolation](legacy-arm.md#evaluate-an-external-arm-compiler) on pinned controls, holdouts and archived C revisions. Keep the original reports, map all altered header consumers and check complete callers for inlined behavior. Separate archive and registration evidence from verified function counts.

For I2C devices, check [inline register recovery](legacy-arm.md#recover-i2c-probes-and-inline-register-writes) and `i2c_candidates` in the stock-only inventory. Include interrupt callbacks, inspect the device-tree evidence and replay the probe error paths.

For a partial C donor, use [source-trial](legacy-arm.md#compare-partial-c-donors) to rebuild and compare the full stock selection, including unprefixed helpers. Track inline sites through their enclosing bodies. Keep missing source, short functions and unresolved data explicit.

For a recovered platform, I2C or procfs driver with agreeing header trials, use [linked kernel verification](legacy-arm.md#verify-built-ins-in-a-linked-kernel). Run `link-trial RUN` on a private checkout, then `verify-linked RUN NAME` for each selected driver and `audit-linked RUN` for imported driver objects, initcall order, shared state and module versions. Replay both reports with `--check`. Pass `--preserve-imports EARLIER_RUN` to `audit-linked` to check imported symbol coverage and retain all earlier matches. Use `explain-linked RUN` to trace local branch distances and store order in audited imports. Run `audit-controls RUN` for the whole configured control objects and replay it with `--check`. Keep unresolved callers, hardware behavior and release readiness separate.

For AI-assisted reconstruction, treat proposed C as a hypothesis. Check field accesses against callback owners and donor headers. Turn common observations into bounded rules, test incorrect variants, and replay previously agreeing functions on the available devices. Check the separate kernel trial and table verdicts when present. Emulated samples never close a strict mismatch. See [iterating on open callbacks](legacy-arm.md#iterate-on-open-callbacks).

For dual-supply initializers with a shared success path, try [recover NAME --join-scheduling](legacy-arm.md#replay-shared-success-paths-in-supply-initialization). Review the independent donor controls and replay both builds. Keep unresolved OF table sizes open.

For missing ARM built-ins, begin with [automatic source trials](legacy-arm.md#automatic-source-trials). Run `recover --missing-from IMAGE` against the linked donor, `recover --discover` for unnamed sysfs families, or `recover NAME` for one device group. Repeat with `--check` and record the compiler digest. Read the generated TSV before writing code. Verify accepted field accesses against donor structures and focus manual reconstruction on open functions. Never treat a set of isolated callback matches as an entire driver.

For a driver with little or no source, define a `[drivers.NAME]` group. Run `driver NAME` for annotated ARM instructions, callback pointers, strings, direct calls and device tree evidence. Cross-check against the pinned subsystem headers. Reconstruct a small C unit and compile it separately, then run `driver NAME --object FILE.o --only GLOB`. Check every unresolved relocation and missing function. Move supported changes into the native source tree through `builtin-edit`. Keep evidence, object trials and partial source outside the release. Only a fresh linked build can verify integration.

For a legacy ARM kernel, first read [Recovering built-in drivers](legacy-arm.md). Use `import-ota` for a compatible full update. Run `builtins` to inventory linked text even when no .ko files exist. During base recovery, use `builtins --only GLOB --donor NAME`, `builtin-edit` and `native WORKSPACE --builtins` to find source, apply private edits and compare the linked result. Recover one driver family at a time, including its Kconfig, Kbuild, OF bindings, data and callers. Record unresolved names, input revisions and remaining differences. A named text span can include padding or references. Inlined functions need their callers checked. Review the edits before setting `builtins.integrate` for assembly. Keep base and module verification separate.

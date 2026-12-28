# Mismatch causes

The `hint` column in `reports/targets.tsv` names a section here. A hint is a guess from the shape of the difference. Check it against the function report.

## BASE-MISMATCH
The `module_layout` version differs, so no module will load. Fix the base, not the module.
- Compiler differs from the banner, including the exact Android clang revision.
- Config drift. Tool-derived options change silently: `pahole` version, `rustc` presence, LTO/CFI.
- Android 16 kernels: `KBUILD_GENDWARFKSYMS_STABLE=1` is needed for stable symbol versions. It changes many versions, so set it before the first build.
- Host `libdw` without zstd support breaks `gendwarfksyms`.

These do not affect modules but do change the Image: Rust flags `--remap-path-prefix` and `RUSTC_FORCE_RUSTC_VERSION`, `KGZIP=pigz` for the embedded config, commit date in UTC, and an unset `CLANG_AUTOFDO_PROFILE`.

## SRCVERSION
The code is identical but the hash of the source files is not. Look for a generated header beside the source, a local header missing from the build, a comment or licence change, or objects grouped differently by Bazel. Try those first. If only the hash is left, `adopt --debug-only` accepts it.

## WARN-LINES
Everything is identical except line numbers or file names in `__bug_table`. Only the text of a `WARN` or `BUG` message changes. Restore missing lines or the file path where possible. If only this is left, `adopt --debug-only` accepts it and records it in the recipe.

## PROVIDER-NAME
The `depends` list names another module for the same symbol. The vendor linked against a different provider version. Check which module exports it on the device.

## PROVIDER-CRC
Code is identical, but an imported symbol has another version. The provider's type differs, not this module. Fix the provider's header first; several modules normally follow.

## TYPE-CRC
Code is identical, but an exported symbol has the wrong version, so other modules reject it. This is easy to miss when only code is compared. Causes: a missing field or enum value in a shared header, or a struct visible in one build and only declared in the other.

For upstream modules see the next section.

## Upstream modules in vendor partitions
Vendors also ship modules from the base kernel, such as `cfg80211`, `mac80211`, `reboot-mode` or DRM helpers. List the base as the last donor to find them and check their code. If only versions or options still differ, build them inside the base tree instead: a second output folder, the extra options set to `m`, `KBUILD_MIXED_TREE=<base out>`, and the needed exports added to `abi_symbollist.raw`. Check the result with `kr.py compare`.

## IMPORTS
The import list differs with no code difference. Usually an unused reference or a missing `MODULE_IMPORT_NS`.

## CONFIG-STUB
Stock calls a function that the trial does not. A header turned it into an empty inline because an option is off. `sweep` tries to find the option by itself. If that fails, search the headers for the symbol, find the `#if` around the stub, and add the option to a `[[rule]]`.

## LINK-ORDER
Same functions in another order. Bazel sorts each `glob()`; a Makefile keeps the written order. Reorder the source list in the edit's `recipe.json`.

## DATA-ONLY
Code is identical, a table is not. Look for a missing match-table entry, chip variant or register row. Read the missing bytes from the stock section and turn them into a named entry.

## LINE-NUMBER
Nothing differs except constants loaded into registers. `try` lists each one with its offset and both values. If they feed a log or `WARN` and the shift fits missing lines above, they are `__LINE__`. Restore those lines if you can work them out. If every constant is confirmed, `adopt --debug-only` accepts them. A timeout, size or register value looks the same here and must be fixed.

## CONSTANT
Constants differ, and so does something else such as a table, struct or import. Treat them as real values.

## STRUCT-LAYOUT
Only memory offsets differ. A field was added, removed or resized. The offsets give its position and size. Fix the shared header once: put the corrected copy in `include/<donor name>/<path>` in the device folder. It is then used for every module of that donor. Sweep afterwards to see what it breaks.

A matching module can still contain a wrong struct if no code reads the field. Compare sizes when two modules share the struct.

## MISSING-SOURCE
Whole functions exist only in stock. The recipe lacks a file or an option. Run `leads`, and check the donor's `BUILD.bazel` and Makefile for conditional files.

## SMALL-CODE
A few functions differ. Diff the same file across donors and its history first: another branch often has the exact version. After that, read the stock function.

## CODE
Many functions differ. Probably another driver version. Look for a closer donor before editing.

## Build failures
`sweep` already tries missing headers, Kconfig defaults, options hidden behind stubs, and headers the base hides. The `repairs` column shows what it added. What remains needs a decision:
- **Two headers with the same name:** for example `ged_thread.h` with two prototypes, or `fpsgo_frame_info.h` in two driver versions. Pick the one next to the source the vendor used and add it as a `-I` flag in a rule.
- **Header not found:** if other modules need it too, add it to `[build] includes`.
- **Wrong header, no error:** two headers with the same path or include guard (for example `rpmb.h`, `smi.h`) hide each other. Put `shadow:<path>` in a rule's `flags` to prefer the donor's copy.
- **Undeclared constant:** the donor's own config sets it. Check `defconfig` for that donor.
- **`exported without definition` or `undefined!`:** a source file is missing from the recipe, or a provider is missing from the stock dump.
- **Hypervisor (pKVM) modules:** they also need EL2 objects. A plain module build lacks them. The comparison counts those sections, so it cannot look like a match.

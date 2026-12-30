# Recovering a whole ARM64 kernel

Use this guide for ARM64 kernels with built-in drivers, especially those built with Clang LTO and CFI like the [Essential GEM kernel](#essential-gem-results). Run `next` when unsure.

## 1. Settle what changes every function

| Check | Why it comes first |
|---|---|
| `doctor` shows no config drift and the stock compiler | Otherwise no comparison is reliable |
| The final linker and the binutils that stock used | On the GEM, switching to Android's binutils cut unmatched symbols from 19,218 to 6,992 |
| Debug level | `-g0` and `-gline-tables-only` link faster but changed some functions. `doctor` prints a note when the build uses less than stock |
| `tool kernel_exports` | Missing exports show missing drivers and options |

## 2. Work in one series of trials

```
tool patch_series add base-fixes patches/base-fixes.patch --parent FULL_COMMIT
tool patch_series build base-fixes --configure vendor_defconfig      # the first time only
tool patch_series save panel-order --title "Link the panel before touch"   # records the edits in work/series/tree
tool patch_series build panel-order
kr.py -d device.toml --trial panel-order tool kernel_report
```

- `series.tsv` and `patches/` are all that must be kept. `check` replays them and compares every tree and commit.
- All trials share `work/series/tree` and `work/series/out`. Changing trials rewrites only the files that differ. Do not clone the tree for a trial.
- `--trial NAME` sets source, output and `reports/trials/NAME` for any command. Do not copy `device.toml`. The report refuses an output that holds another trial.
- `kernel_report` lists gains and losses against the closest earlier trial by itself.
- An incremental build is for finding causes. Repeat the final result in an empty output, twice.

Put several independent fixes in one trial. Linking takes most of the time of a trial, so ten small trials cost ten links. If something is lost, the report names the functions and their files.

## 3. Read causes, not byte counts

The `kernel_*` tools and `source_versions` read 32-bit ARM as well. The `arm64_*` modules hold what only makes sense on ARM64. The former names `arm64_report`, `arm64_versions`, `arm64_calls`, `arm64_drift`, `arm64_exports`, `arm64_debug` and `arm64_source` still work, and the report files keep their `arm64-` names.

A raw comparison is misleading. One function of another length moves everything behind it, so on one GEM trial 99,036 of 107,551 functions had different bytes while a few hundred really differed. `tool kernel_report` resolves every address to a symbol or text before it compares. It takes less than a minute.

| Output | Use |
|---|---|
| Patterns, `arm64-patterns.tsv` | The same change in several functions. Start here, see below |
| Text, `arm64-text.tsv` | Texts of only one kernel, or changed ones, and the functions that use them. `--search REPO@REV` looks for the stock texts in a Git source |
| Other shared causes, `arm64-causes.tsv` | Several functions that use another symbol or bit |
| `arm64-functions.tsv` | What still differs, with its source file. `~` marks a guess from neighbouring functions |
| `arm64-data.tsv` | Tables and initializers. `line` rows only have another line number |
| `arm64-moves.tsv` | Where addresses start to move. The first row is the first length or order problem |
| `--show FUNCTION` | One function as a diff with symbols in place of addresses |

For functions of another length, and those with changed code, the columns `only_stock` and `only_built` list the calls, texts and data of one side. When these are equal they list instructions, marked `code`. `ldrb w, [x, #0x38]` only in the build is one more read of that field.

| Pattern | Likely reason |
|---|---|
| `lines` | Line numbers. All are shifted by one distance, so look above the first line that is named |
| `fields` | A structure has another size or order. The lowest offset is the first field that is known to move |
| `flag` | One bit that is set on one side only, as in an option of a call or a register |
| `type` | Another CFI type hash. Compare the prototype of the callback |
| `text` | The same edit in several texts, such as `%lx` to `%pK`. It points to another revision of the driver |
| `number` | Anything else, with no known reason |

| Status | Meaning |
|---|---|
| `different`, `size`, `absent` | A finding |
| `unsure` | An address or a branch could not be followed. Not a match and not a finding. The `reason` column says why |
| `repeated` | Several functions share the name and pairing them in link order did not work |
| `same` | Equal after resolving addresses. A lead only, because layout can still differ |

How an address is settled:

- Every page load (`ADRP`) is followed along all branches, register copies and stack slots to each place that uses it. All loads that can reach a use must lead to the same symbol or text.
- Switch tables are read, so a case that jumps elsewhere is a finding (`switch`). This needs a limit on the index, from a compare or from its bit width.
- A pointer to the start of a symbol that the other kernel has somewhere else is a finding. The end of an array is not.
- Initialization data such as `__setup_str_*` has the symbol class of code. It is compared as data and not counted as functions.

| Reason | Meaning |
|---|---|
| `code without a known way in` | A switch in an unknown form, or assembly with data in it. Read it with `--show` |
| `page address used directly`, `page address without a use` | The page itself is a value, or its use was not found |
| `address or plain offset` | One path brings an address and another a plain value |
| `place without a name` | The target has no symbol and other contents |

Only `tool image_diff` decides whether the kernel equals stock.

## 4. Find the right version of a file

```
tool source_versions drivers/scsi/ufs/ufshcd.c --repo reference/caf-history.git@--all --repo reference/r3-stable.git@--all
```

To judge every open file of the last `kernel_report` at once:

```
tool source_versions --open --repo reference/caf-history.git@--all --limit 12
tool source_versions --open drivers/usb --repo trials/NEXT
```

The second form checks patches that are written but not linked yet. The results go to `arm64-versions.tsv`, one row for each open function.

This builds each distinct version of the file with the recorded command and ranks them. There is no kernel link, so a file takes 5 to 30 seconds. Nothing is written to the source, the output or the Git repositories, and nothing is downloaded.

A file built alone never equals an LTO kernel, because the full link also inlines code of other files. Do not compare it with stock directly. The tool compares changes: does going from the current file to a version change a function as going from the built kernel to stock does?

| Result | Meaning |
|---|---|
| `explained` | The same instructions, calls and texts come and go. Registers and order are not compared |
| `closer` | Part of the change. The rest may come from another commit or file |
| `breaks` | The version changes a function that matches now |
| `wrong` | The version changes the function in another way |
| `gone` | The version has no such function, or it is inlined |

- `Not explained` names helpers that come from other files. Try those files next.
- `[only NAME]` is our file with one function of that version, and `change 2 of 3` is one group of its edits. Stock can combine an old block with newer checks around it.
- `line numbers` means that only the line numbers in log calls differ. One edit higher up in the file closes all of these functions, so look at the other open function of the file first. An edit with the right line count explains them all at once.
- A version is built with our headers, then with the headers beside it, then also with those in `include/` that carry the name of the file or its folder. When all fail, `note` has the error. That does not rule the version out.
- An unmatched version can be right when several commits are missing. Take the best one, build, and run it again.

## 5. Protect the machine

An LTO link needs over 10 GB. Two at once stopped WSL on the GEM.

- `patch_series build` runs under `tool link_guard`. For any other build use `tool link_guard --log build.log -- make ...`.
- It lets one large link run at a time across all guarded builds, writes memory use to `link-memory.tsv` and ends only its own linker when memory runs out.
- Unguarded builds are not seen by the lock, but the memory they use still counts.
- `tool reclaim OUTPUT...` shows what finished outputs would free. Add `--apply` to remove their object files.
- Set `work_mount` if `work` is on a separate disk. Commands then stop when it is not mounted.

## Essential GEM results

At checkpoint 125, the incremental build still differed from stock by 36 bytes in one audio function. A clean standalone build matched all 47,259,660 bytes of the stock `Image`. The kernel configuration and all 11,500 exports also matched.

Both DTB entries, all three overlays and the WLAN module matched byte for byte. The other 30 modules matched after stripping debug data. A repeat comparison confirmed these results. The kernel has not been booted on hardware.

# Recovering a whole ARM64 kernel

Use this for an ARM64 kernel with built-in drivers, above all one built with Clang LTO and CFI. The order comes from the Essential GEM 4.14 rebuild, where several steps were done late. Run `next` when unsure.

## 1. Settle what changes every function

| Check | Why it comes first |
|---|---|
| `doctor` shows no config drift and the stock compiler | Otherwise no comparison is reliable |
| The final linker and the binutils that stock used | On the GEM, switching to Android's binutils cut unmatched symbols from 19,218 to 6,992. This was found late |
| Debug level | `-g0` and `-gline-tables-only` link faster but changed some functions. `doctor` prints a note when the build uses less than stock |
| `tool arm64_exports` | Missing exports show missing drivers and options |

## 2. Work in one series of trials

```
tool patch_series add base-fixes patches/base-fixes.patch --parent FULL_COMMIT
tool patch_series build base-fixes --configure vendor_defconfig      # the first time only
tool patch_series save panel-order --title "Link the panel before touch"   # records the edits in work/series/tree
tool patch_series build panel-order
kr.py -d device.toml --trial panel-order tool arm64_report
```

- `series.tsv` and `patches/` are all that must be kept. `check` replays them and compares every tree and commit.
- All trials share `work/series/tree` and `work/series/out`. Changing trials rewrites only the files that differ. Do not clone the tree for a trial.
- `--trial NAME` sets source, output and `reports/trials/NAME` for any command. Do not copy `device.toml`. The report refuses an output that holds another trial.
- `arm64_report` lists gains and losses against the closest earlier trial by itself.
- An incremental build is for finding causes. Repeat the final result in an empty output, twice.

Put several independent fixes in one trial. Linking takes most of the time of a trial, so ten small trials cost ten links. If something is lost, the report names the functions and their files.

## 3. Read causes, not byte counts

A raw comparison is misleading. One function of another length moves everything behind it, so on one GEM trial 99,036 of 107,551 functions had different bytes while a few hundred really differed. `tool arm64_report` resolves every address to a symbol or text before it compares. It takes less than a minute.

| Output | Use |
|---|---|
| Shared causes, `arm64-causes.tsv` | The same change in several functions. Start here. A flag bit or field offset usually means one header |
| `arm64-functions.tsv` | What still differs, with its source file. `~` marks a guess from neighbouring functions |
| `arm64-data.tsv` | Tables and initializers. `line` rows only have another line number |
| `arm64-moves.tsv` | Where addresses start to move. The first row is the first length or order problem |
| `--show FUNCTION` | One function as a diff with symbols in place of addresses |

Format strings are evidence too. Several functions that print `0x%lx` in stock and `0x%pK` in the build point to another revision of the driver.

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

## 4. Protect the machine

An LTO link needs over 10 GB. Two at once stopped WSL on the GEM.

- `patch_series build` runs under `tool link_guard`. For any other build use `tool link_guard --log build.log -- make ...`.
- It lets one large link run at a time across all guarded builds, writes memory use to `link-memory.tsv` and ends only its own linker when memory runs out.
- Unguarded builds are not seen by the lock, but the memory they use still counts.
- `tool reclaim OUTPUT...` shows what finished outputs would free. Add `--apply` to remove their object files.
- Set `work_mount` if `work` is on a separate disk. Commands then stop when it is not mounted.

# The compiler gate

Settle the compiler before any source work. On the RM330, `doctor` reported the wrong compiler and work went on for more than 14 hours. The first full build with the right one verified 10,890 more built-in functions without a source change.

## Read the name from the modules

`facts` reads the `.comment` section of every stock module. The kernel banner alone is not enough:

| Where | RM330 text |
|---|---|
| Kernel banner | `clang version 8.0.12 for Android NDK` |
| Stock modules | `Snapdragon LLVM ARM Compiler 8.0.12 for Android NDK (based on llvm.org 7.0+)` |

LLVM never released 8.0.12. A version that upstream never released points to a vendor compiler.

## What is blocked

`sweep`, `recover`, `recover-unit`, `recover-adc`, `recover-policy`, `source-trial`, `calibrate-arm`, `link-trial` and `probe-module` stop when the vendor, version or Android build differs from stock. `sweep --only`, every `--check` replay and all read-only commands still run. If either compiler cannot be identified, the tool warns and continues.

Kernel work also opens when the stock compiler has been measured with `compiler-trial` or `compiler_benchmark` and is still present unchanged. `sweep` needs the base itself to be built with it. `link-trial` checks the compiler selected for that run.

## Measure a candidate

```
kr.py -d DEVICE compiler-trial /path/to/clang [/path/to/another] [--run LINKED_RUN] [--prefix /usr/arm-linux-gnueabihf/bin/]
kr.py -d DEVICE compiler-trial
```

This recompiles the same 12 kernel files with the recorded options and compares each function with stock. The second form shows the ranking. It needs an ARM kernel output with its `.cmd` files. For arm64, rebuild the base and run `doctor`.

| Compiler, RM330 sample | Exact | Same size |
|---|---|---|
| Snapdragon LLVM 8.0.12 | 236 of 352 | 352 of 352 |
| Upstream clang 8.0.0 | 85 of 351 | 226 of 351 |

Judge by the size column. Exact matches also need the right source and private data. The result ranks compilers and never verifies a function.

## Find the compiler

1. Search for the exact `.comment` text, then the version with the vendor name.
2. Look in the SoC vendor's SDK, the board support package and other source releases for the same chip.
3. Android builds name a revision such as `r416183b`. Use that prebuilt.

The tool never downloads a compiler. Check the origin and license yourself, get the user's permission first, and record the source and SHA-256. Run a package from an unofficial source in a sandbox without network access. Never commit it or link to it from a release.

## If it cannot be obtained

Record the reason. The exception covers only this pair of compilers:

```toml
[compiler]
accept = "vendor SDK is not available"
stock = "snapdragon 8.0.12"
using = "clang 8.0.0"
```

Only then consider changing LLVM to imitate stock. That is the last resort: 23 modified builds on the RM330 were replaced by the one correct compiler.

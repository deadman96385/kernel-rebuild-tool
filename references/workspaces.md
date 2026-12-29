# Donor workspaces and source releases

The device folder is the recovery record. Store the selected recipes, patches, notes, reports and private paths there. Keep every source checkout outside that folder. Build on a Linux filesystem. A disposable build still executes donor code, so review and trust the source first.

## Record the workspace before comparing modules

Keep the existing `[stock]`, `[base]`, `[build]` and `[vars]` sections described in [device.example.toml](../device.example.toml). Add a workspace for each release family. Project names must be unique across all workspaces. Pins are full Git commit IDs. Paths follow the existing device convention and resolve under `work` unless absolute.

```toml
[[workspace]]
name = "reference"
profile = "mediatek-gki"
root = "donors/reference"
manifest = "manifests/reference.xml"

[release]
workspace = "reference"
directory = "release"
```

The manifest reader handles local includes, pinned project entries and linkfiles. It does not fetch remotes or interpret floating branches. Supply a flattened, pinned manifest for other directives. The reader uses project paths as workspace mounts, and translates slashes in names to underscores when deriving identifiers. To select just the source projects, put one `[[workspace.project]]` entry below that workspace for each, with a unique `name` and an exact `manifest_name`. Local mirrors can override `path`.

Without a manifest, specify each project directly. The example below assumes `kernel_version = "6.12"` in `[vars]`. Replace the example pins before use.

```toml
[[workspace]]
name = "reference"
profile = "mediatek-gki"
root = "donors/reference"

[[workspace.project]]
name = "ack"
role = "base"
rev = "0000000000000000000000000000000000000000"

[[workspace.project]]
name = "devices"
role = "device_modules"
rev = "1111111111111111111111111111111111111111"

[[workspace.project]]
name = "vendor"
role = "vendor_modules"
rev = "2222222222222222222222222222222222222222"
```

Profiles in [profiles](../profiles) propose mounts. Explicit mounts and manifest paths take priority. Check the actual donor build rules before using a profile. The Qualcomm and Exynos profiles are starting points without device validation. For a monolithic checkout, use separate projects sharing the same `path` and revision, with distinct `subdir` and `mount` values. Subtrees transfer as files. Whole seed repositories retain their Git history.

`kr.py layout` records the project pins, mounts, source of each decision, native build files, Bazel packages and shipped objects. A label-derived hint on a legacy donor is advisory. Confirm it with a mount or explicit placement. In an MTK workspace the Kbuild probe can use sibling device and vendor paths. `source_prefix` still overrides the inferred compiler prefix.

## Choose output repositories and resolve conflicts

One selected workspace supplies all seeds by default. With several donors, use `release.workspace` to select the one to reproduce, or declare every destination explicitly.

```toml
[release]
directory = "release"
forbid = ["drivers/platform/example_product"]

[[release.project]]
name = "kernel_soc"
role = "base"
mount = "common"
seed = "ack"

[[release.project]]
name = "kernel_modules_soc"
role = "device_modules"
mount = "kernel_device_modules-6.12"
seed = "devices"

[[release.project]]
name = "vendor_modules"
role = "vendor_modules"
mount = "vendor/mediatek/kernel_modules"
seed = "vendor"

[[placement]]
match = "pri_uhf"
project = "kernel_modules_soc"
directory = "drivers/misc/mediatek/pri/uhf"

[[component]]
donor = "alternate"
source = "include/linux/board.h"
project = "kernel_modules_soc"
destination = "include/linux/board.h"
```

For reconstructed source, register a clean, pinned local project. Use `[[component]]` for a shared header, complete package, corrected parent Makefile, board DTS directory or native glue. A component may declare `modules = ["driver"]`. Each transfer copies only Git-tracked files. Identical shared files merge. Different content fails unless a component explicitly sets `replace = true` to replace a seed file. Two competing transfers must be reconciled first. The destination of a file must include the filename.

An adopted recipe records its donor revision and package, linker order, native rule, labels, declared inputs and destination when known. The longest matching mount wins, followed by a unique role. One explicit placement can override both. Review and re-adopt any stale recipe. Original flat donors and recipes remain usable for comparison.

For native packages the planner reads Kbuild and literal Bazel outputs. An output list selected by a product resolves ambiguity between common and external implementations. Give the **owner** of the compiled modules, which may differ from the project holding the list.

```toml
[[release.outputs]]
donor = "devices"
file = "mt6858_modules.bzl"
variable = "MT6858_DEVICE_MODULES"
project = "kernel_modules_soc"

[release.owners]
bluetooth = "kernel_soc"

[release.provider]
old_provider_name = "actual_provider_name"

[release.binary]
"vendor_modules/package/src/input.o_shipped" = "<reviewed SHA-256>"
```

Only literal lists of module paths are supported. Review computed selections against native builds and use explicit owners when necessary. Stock `depends` entries can carry obsolete provider names. Document evidence for any alias. The verifier checks actual built modules, imports and version checksums independently. A declared owner never supplies missing symbols.

A digest approves one exact file for local assembly. Check provenance and redistribution terms separately. Stock modules, dumps and unapproved objects stay out of release trees. Firmware represented as C data needs manual review. For a kernel without packaged modules, explicitly set `kernel_only = true` under `[release]` and declare at least one artifact.

## Put the result on the donor's real history

Fetch the donors with full history, then rank every commit against the finished source:

```bash
python3 -m krlib.donor_base DONOR_CLONE FINISHED_SOURCE --refs remotes --since 2020-01-01
```

Start the release branch at the closest release merge, not at the newest branch. Check that the kernel and module donors point to the same release date. A later start makes fixes that the vendor never had look like deliberate removals. For a single file that stays far away, compare it with its own older revisions. The vendor may have gone back to one.

Put changes on top by topic. Import a borrowed driver unchanged in one commit and adapt it in the next. Then:

* Build with the donor's own `Kbuild` files in the original folder layout. For a Qualcomm 4.9 tree, that is `O=$OUT/obj/kernel/msm-4.9` and `M=../../vendor/...`, with a link to each `Kbuild` in the output folder.
* If stock warnings contain full paths, mount the sources read-only at the original path in a sandbox. This replaces any path edits in the source.
* Compare first without `#line` markers. Add only the markers that the byte comparison requires, in one last commit that users can drop.

## Build and verify locally

Run the following in the device folder, substituting the path to the kit.

```sh
python3 /path/to/kr.py layout
python3 /path/to/kr.py native reference -j 8
python3 /path/to/kr.py placement
python3 /path/to/kr.py dependencies
python3 /path/to/kr.py assemble --dry-run
python3 /path/to/kr.py assemble
```

`native` is an optional original-workspace trial. The established `sweep`, `edit`, `try` and `adopt` workflow still uses disposable isolated builds. Read the JSON reports on errors. The assembly preview performs real transfers, patch checks and audits in temporary trees. Assembly creates a new directory and refuses to replace an existing one. It never installs generated trial Kbuild files. Manually port any shadow, generated header or trial-only flag change into the corresponding native build files and reconcile the recipe.

Review the staged changes in each output repository. Commit locally when authorized. `assemble --commit` is the explicit opt-in for automatic local commits. A seed must have full history. For a shallow donor, import its required packages into a new unseeded project or obtain a complete local seed.

```sh
python3 /path/to/kr.py manifest
python3 /path/to/kr.py release-check --audit-only
python3 /path/to/kr.py release-check -j 8
python3 /path/to/kr.py release-check --require-match -j 8
```

`manifest` initializes a sibling manifest repository and writes `default.xml` with local project names and exact commits. Use `manifest --commit` if a local commit is desired. Keep the generated release lock in recovery reports. Rerun `manifest` after changing a pin. The verifier clones clean source projects into a fresh workspace, recreates links and checks the audit again. Keep the original workspace metadata and stock captures available. Donor source checkouts can be offline.

The default build check rejects missing or unexpected modules, duplicate providers, incompatible symbol versions, missing kernel exports and failed artifact checks. The separate binary comparison is reported per stock copy. Use `--require-match` to make any difference fail. `--audit-only` skips compilation. These modes never establish hardware behavior.

### Native build settings

```toml
[native]
backend = "kleaf"
target = "//kernel_device_modules-6.12:sn515ar_dist"
outputs = ["out/sn515ar/dist"]
symvers = ["out/sn515ar/dist/mt6858_Module.symvers"]

[native.artifacts]
"out/sn515ar/dist/Image" = "present"
"out/sn515ar/dist/sn515ar.dtbo" = "<SHA-256 of stock board overlay>"
```

Alternatively use the legacy backend. Choose the actual cross compiler and product settings for the donor.

```toml
[native]
backend = "kbuild"
kernel = "kernel-4.19"
defconfig = "mid7021_mq_32_defconfig"
goals = ["zImage", "mt6765.dtb"]
make = ["CC=clang", "CROSS_COMPILE=arm-linux-androideabi-", "LD=ld.lld"]
external = ["vendor/mediatek/kernel_modules/connectivity"]
path = ["prebuilts/clang/bin", "prebuilts/gcc/bin"]
outputs = ["vendor/mediatek/kernel_modules/connectivity"]
symvers = ["out/kernel/Module.symvers"]

[native.artifacts]
"out/kernel/arch/arm/boot/zImage" = "present"
"out/kernel/arch/arm/boot/dts/mt6765.dtb" = "present"
```

For a local Git mirror of an Android tool manifest, set `native.tool_manifest` and `native.tool_root`. This imports projects with an explicit `aosp` remote, or the remote named by `native.tool_remote`. All must have full revision pins. Tool linkfiles are reproduced unless their destinations appear in `native.skip_tool_links`. A non-Git export of the prebuilt files cannot stand in for a pinned repository.

Declare every local tool repository needed for the build, including build rules, prebuilts and Bazel dependencies. For a single tool file use `sha256` in place of `rev`. Use `[[native.link]]` for links absent from the source manifest. These local tool declarations live in recovery configuration. They are separate from the source-only Git manifest.

```toml
[[native.tool]]
path = "tools/kernel-build"
mount = "build/kernel"
rev = "3333333333333333333333333333333333333333"

[[native.link]]
src = "build/kernel/kleaf/bazel.sh"
dest = "tools/bazel"
```

Kleaf runs in batch mode with repository downloads disabled. Kbuild uses a fresh `O=` directory. Host tools on the system path are still required. A build script can execute arbitrary code, so use a trusted checkout and an offline build host when network isolation is required. Neither backend flashes hardware or pushes repositories.

## Legacy device trees

Copy [the Linux 4.18 example](../examples/linux-4.18.toml) to a private device folder as `device.toml`. Put the pinned v4.18 checkout in `work/donors/kernel-4.18` under that folder. Install GNU make, the matching cross compiler, the usual kernel host dependencies including flex and bison, and the host `device-tree-compiler` package. The example passes `HOSTCFLAGS=-fcommon` for the older bundled dtc when built with modern GCC.

```sh
python3 kr.py -d /path/to/device.toml native linux --dtbs-only -j 4
```

Choose the board using its native Kbuild goal. These configurations produced parseable DTBs in local tests.

| Source | ARCH | Defconfig | Goal | Cross prefix used for the DT test |
| --- | --- | --- | --- | --- |
| Linux v4.18 | arm64 | defconfig | `mediatek/mt8173-evb.dtb` | `aarch64-linux-gnu-` |
| Linux v4.18 | arm | multi_v7_defconfig | `mt6580-evbp1.dtb` | `arm-none-eabi-` |
| MID7021 4.19.191 | arm | mid7021_mq_32_defconfig | `mt6765.dtb` | `arm-none-eabi-` |

For ARM, change `base.arch`, `native.defconfig`, `native.goals`, `native.make` and the matching `native.artifacts` path together. The [MID7021 example](../examples/mid7021.toml) uses workspace `tablet` and the Android toolchain for full builds. For the standalone ARM DT test the compiler settings were `CROSS_COMPILE=arm-none-eabi-`, `HOSTCC=gcc` and `HOSTCFLAGS=-fcommon`, with the Android CC and LD overrides omitted. A SoC tree alone does not establish board or overlay equivalence.

The command runs the defconfig and only the `.dtb`, `.dtbo` or `dtbs` entries in `native.goals`. With no DT entry it uses the kernel's aggregate `dtbs` target. Overlay support requires a native rule for that kernel. Kbuild resolves its own includes and generated headers. The kit skips external module builds. It checks for outputs under `out/kernel/arch/<arch>/boot/dts/`, parses them with host `dtc`, and verifies any declared SHA-256 values. Use `"present"` when no reference digest is available. An empty selection, corrupt tree, missing declared target or mismatched digest fails the run.

Read `reports/dtbs.log` for compiler diagnostics and `reports/dtbs.json` for the retained directory and relative paths with SHA-256 values. Each successful trial gets a fresh directory under `work`. Check `fdtget FILE.dtb / compatible` against the intended hardware. Full native and release builds also verify explicitly selected DT targets. Kleaf continues to use its distribution target and declared artifacts.

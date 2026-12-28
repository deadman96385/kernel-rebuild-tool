# kernel-rebuild

A skill for Claude Code and Codex, plus a tool, for rebuilding a phone or tablet's stock kernel and vendor modules from source when the maker's source is missing or incomplete.

It builds each vendor module from similar devices' published source ("donors"), compares the result with the stock binary, and ranks what is left. The AI agent handles what needs judgment: finding donors, explaining differences and writing the missing code.

## Preserve the donor layout

Keep recovery files in a separate device folder. Record each donor workspace, Git pin and native mount before selecting modules. The [workspace guide](references/workspaces.md) covers multi-repository GKI trees, legacy Kbuild, mixed donors, binary review and offline release checks.

| Phase | Commands | Evidence |
| --- | --- | --- |
| Discovery | `facts`, `layout`, `doctor` | Stock inventory, project roles and pins |
| Recovery | `native`, `sweep`, `edit`, `try`, `adopt` | Native trial, isolated comparisons and patches |
| Planning | `placement`, `dependencies` | Owner, package, dependencies and conflicts |
| Assembly | `assemble --dry-run`, `assemble`, `manifest` | New local repos and pinned Android manifest |
| Verification | `release-check`, `release-check --require-match` | Clean build and per-copy differences |

A successful native build can still differ from stock. Hardware testing is recorded separately. No command publishes a repository.

For a standalone Kbuild device tree build, start with the [Linux 4.18 example](examples/linux-4.18.toml) and run `python3 kr.py -d device.toml native linux --dtbs-only`. The [workspace guide](references/workspaces.md#legacy-device-trees) covers ARM, ARM64, artifact checks and output paths.

## What to expect

- On one MediaTek Android 16 device, the first automatic pass over 421 modules matched 170 exactly in about 6.5 minutes on a fast desktop. The rest needs agent work, which can take many hours and a lot of tokens.
- A match means the binary equals stock. It is **not** a hardware test. Nothing made with this kit has been booted yet.
- Tested on MediaTek with kernels 6.12 (ARM64, full workflow) and 4.19 (ARM32, checks and comparison only). Other chips and versions may need fixes.

## You need

- Linux, or Windows with WSL. macOS is not supported.
- Python 3.10 or newer, `git`, `make`, `patch`, and the usual kernel build packages.
- The device's firmware: at least the boot image and all vendor `.ko` files.
- Tens of GB of free space on a Linux filesystem. Donor sources can sit on a slower disk.
- Claude Code or Codex. Ghidra helps for modules without source.

## Install

1. Install the Python packages inside Linux or WSL, from this folder:

   ```
   python3 -m pip install --user -r requirements.txt
   ```

   If pip refuses with "externally-managed-environment", use your distribution's packages, for example `sudo apt install python3-pyelftools`.

2. Copy this whole `kernel-rebuild` folder into the skills folder of your tool, then restart it:

   | Tool | Linux or WSL | Windows |
   | --- | --- | --- |
   | Claude Code | `~/.claude/skills/` | `%USERPROFILE%\.claude\skills\` |
   | Codex | `~/.codex/skills/` | `%USERPROFILE%\.codex\skills\` |

   Use the column for where the tool itself runs. Regular Claude or ChatGPT chats cannot use it, because it needs your files and compilers.

3. Optional check. It needs `clang` and `gcc-aarch64-linux-gnu`, and skips the parts whose compiler is missing:

   ```
   python3 -m unittest discover -s tests -v
   ```

## Start

Open [STARTER.md](STARTER.md), fill in the lines at the top, and paste the prompt into a new session in an empty project folder.

To use the tool by hand, copy [device.example.toml](device.example.toml) to `device.toml`, edit it, and run `python3 kr.py --help`.

## Local integration tests

Start with the [SN515AR](examples/sn515ar.toml) or [MID7021](examples/mid7021.toml) example and adapt the paths to your own captures. The offline suite creates temporary Git projects. The four device checks in [test_devices.py](tests/test_devices.py) are opt-in. They read local device configurations and prepared build outputs. Keep the captures and source trees outside this repository.

- Set `KR_SN515AR` to a split workspace device TOML with the selected module lists and provider mappings. Set `KR_SN515AR_BUILD` to the build root containing `out/sn515ar/dist`. The stock folder must include base, overlay and merged captures for slots a and b.
- Set `KR_MID7021` to a base-only ARM workspace with the 4.19 vendor defconfig and complete vendor stock inventory. Set `KR_MID7021_BUILD` to a build root with `out/kernel` and `vendor/mediatek/kernel_modules/connectivity`. The test checks that the two known omissions are reported.

Run `python3 tests/test_devices.py -v` after setting the variables. Only run probes against trusted build rules.

## Safety

- The tool never flashes or changes a device. If you flash a result yourself, keep a way back to stock and know your device's unlock and rollback rules.
- Building a donor runs its build files on your computer. Only use sources you trust.
- Firmware dumps can contain personal data and the maker's proprietary files. Do not publish them, and check what you may share before publishing a result.

## Files

| File | Purpose |
| --- | --- |
| `SKILL.md` | The workflow the agent follows |
| `STARTER.md` | Prompt for a new device |
| `kr.py`, `krlib/` | The tool |
| `profiles/` | Reviewable platform mount defaults |
| `references/` | How to find donors, and what each kind of mismatch means |
| `device.example.toml` | Settings for one device |

## Feedback that helps

Send the chip, kernel version, the `doctor` output and the last lines of `sweep`. Check them for private paths first.

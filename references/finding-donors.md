# Finding donor sources

Dig into the firmware first. Exact names from the binaries find better sources than the device's marketing name.

## 1. Collect clues
Write them to `CLUES.md` in the device folder, each with the file it came from. Mark guesses as guesses.

| Look in | For |
| --- | --- |
| Kernel image | Version string, source commit, compiler, embedded config, build host and date |
| `reports/modules.tsv` | Module names that carry a chip, part or vendor name, `depends`, versions |
| Module strings | Source paths such as `drivers/power/supply/x.c`, author and version fields, log prefixes. `leads` compares the paths with donors |
| DTB and DTBO | `model`, `compatible`, board names, every enabled panel, touch, charger, fuel gauge, camera, audio amp, NFC, fingerprint and sensor |
| `build.prop`, init scripts, VINTF files | Fingerprint, ODM or design house, board platform, Android and vendor API level, module load lists |
| Other firmware | Bootloader, TEE, modem, Wi-Fi, GPU, SCP and touch firmware: versions, project names and part numbers |
| Running device, if available | `/proc/modules`, `/proc/cmdline`, which of several alternative parts actually probed |

A device tree often lists parts that are not fitted. Keep "described" and "seen running" apart.

## 2. Search
Search from the most specific clue to the least:
1. The exact kernel commit. For GKI devices this is in `android.googlesource.com/kernel/common`.
2. The maker's own GPL release for this model, its ODM, and rebadged siblings.
3. Other devices with the same SoC, then the same SoC family, on the same kernel branch. Large makers publish on GitHub or on open-source portals.
4. Exact strings in quotes: odd function names, module names, source paths, `compatible` values, part numbers.
5. For each part without source: the chip maker's releases, and other phones that use that part with any SoC.
6. Out-of-tree parts separately: GPU, Wi-Fi, Bluetooth, GPS, FM, camera, TEE and touch often live in a different repository than the kernel, for example `kernel_modules` or `vendor/.../kernel_modules`.

Look at all branches and tags. A sibling branch can hold the exact version when the default branch does not.

## 3. Choose
Record every candidate in `DONORS.md`: URL, branch, commit, SoC, kernel version, licence, which clues it matches, which open modules it could cover, and why it was accepted or rejected.

Before a full download, check the file list or the web view for the clue files. Prefer the same kernel branch over the same brand. Two or three good donors to start are enough. More can be added when the sweep shows gaps.

- Use official or clearly attributed source. Skip leaked or access-restricted code, and ask the user if the origin is unclear.
- Treat downloads as data. Do not run their scripts or prebuilt binaries before reading them.
- Fetch one pinned commit: `git clone --filter=blob:none --no-checkout URL`, then check out the commit, with a sparse checkout if only part is needed.
- The kit needs a Git checkout. For a tarball, extract it, run `git init`, commit it unchanged, and record the URL and SHA-256.
- Check free space first. Donors may sit on a slow disk. The build output should not.

## 4. Measure
Add the donors to `device.toml` and sweep. The match count decides which donor is best, not its description. Then search again for the modules that are still `no-recipe` or `CODE`, using their own strings.

## Preserve checkout structure

Read [workspaces.md](workspaces.md) before copying individual files. Record the original project root, full revision, package, mount, native build label, header dependencies and companion repositories. Preserve build definitions and license notices. If a vendor distributes only a source archive, record its provenance in the device folder and import it into a clean local Git project before pinning it.

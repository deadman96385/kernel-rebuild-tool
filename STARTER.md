# Starter prompt

Fill in the six lines at the top, then paste the block into a new Codex or Claude Code session opened in an empty project folder.

```text
Device: <brand, model, SoC if known>
Firmware: <path to the dump, OTA or extracted partitions>
Running device: <none, or how to reach it, e.g. adb read-only>
Large storage: <path for donor sources, or "none">
Work folder: <Linux path with space for builds, e.g. ~/kernel-work/device>
Embedding extracted firmware or binary parts in the result: <allowed / ask me first / no>

Goal: rebuild this device's stock kernel and every vendor module from source, so the result matches stock. Use the kernel-rebuild skill throughout. Read its SKILL.md first, and follow its phases and rules.

1. Dig into the firmware before searching for anything. Work on copies and leave my dump unchanged. Extract the kernel image, device trees, ramdisks and all vendor modules. Set up device.toml and run `kr.py facts`. Then go through the supporting firmware, build properties, init scripts and module strings for clues. Record them in CLUES.md.

2. Use those clues to search the web for the exact base kernel commit and for donor kernel sources, following the skill's references/finding-donors.md. Include out-of-tree modules such as GPU, Wi-Fi and camera. Record accepted and rejected candidates in DONORS.md. Read references/workspaces.md. Group related projects, inspect the manifests and native build rules, pin the mounts, and run kr.py layout before adopting drivers. You may download public source and the matching toolchains.

3. Build the base kernel with the exact compiler and config until `kr.py doctor` passes. Then package it with the stock modules and tell me how to boot test it. Continue while you wait for my result.

4. Run `kr.py sweep` over all modules and all donors before working on any single module. Fix shared causes first, adopt the matches, search for more donors for what is left, and sweep again.

5. Finish every remaining module with `edit`, `try` and `adopt`. Do not stop at 99%. A module is done only when it matches stock or differs only in debug text. If one resists, change the method or switch to another module and come back.

6. Keep recovery scripts, reports and stock captures outside the release repositories. Preserve native subsystem paths, Kconfig, Kbuild, Kleaf and board DTS organization. Run placement and dependencies, reconcile shared inputs, preview with assemble --dry-run, then assemble separate local repositories. Review the tree, create a pinned manifest and run release-check from a fresh checkout. Report build success separately from stock equivalence.

Use agents for separate module families once the first sweep is done. Keep NOTES.md current so a context reset loses nothing. Make small commits in this project's Git repository, and do not push. Follow my embedding choice above, list anything embedded separately, and keep raw dumps and personal or device-specific data out of Git and out of web searches.

Do not flash anything, unlock anything or change security settings on the device. I will do any boot tests myself.

Ask me only if you need something that only I can provide. In each progress report, say how many modules match, how many are still open, and whether anything has been tested on hardware.
```

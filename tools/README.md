# `tools/` — Optional Legacy ARM32 LLVM 8 Calibration Helpers

Everything in this directory is **optional** and only relevant when reproducing a legacy 32-bit ARM kernel whose exact vendor LLVM 8 compiler cannot be obtained (see `references/compiler.md` and `references/legacy-arm.md`).

For standard vendor-module rebuilds, GKI/Kleaf builds, and ARM64 kernels, you do **not** need anything in `tools/`.

- `build-arm-llvm8.sh` & `*.cpp.patch` — opt-in LLVM 8 codegen flags (all disabled by default; governed by `LICENSE-LLVM.txt`).
- `isolated-clang` — sandbox wrapper for running candidate compilers without leaking host paths.
- `find-boolean.py`, `join-controls.py`, `supply-initializers.py`, `test-call-phi.py`, `retry.c` — standalone calibration test fixtures.

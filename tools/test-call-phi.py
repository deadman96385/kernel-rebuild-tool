#!/usr/bin/env python3
"""Compiler-only control, run with path to the --call-phi compiler and --store-release parent."""
from pathlib import Path
import re
import subprocess
import sys

source = Path(__file__).with_name("retry.c").resolve()
child, parent = (Path(arg).resolve(strict=True) for arg in sys.argv[1:])


def compile_retry(compiler, *flags, ir=False):
    options = ["--target=armv7a-linux-gnueabi", "-O2", "-marm", "-ffreestanding",
               "-fno-builtin", "-S", "-o", "-"]
    if ir:
        options += ["-emit-llvm"]
    for flag in flags:
        options += ["-mllvm", "-" + flag]
    return subprocess.check_output([compiler, *options, source], text=True)


def count_inputs(*flags):
    ir = compile_retry(child, *flags, ir=True)
    calls = re.findall(r"(%\d+) = .*call .*@emit\(", ir)
    merges = re.findall(r" = phi i32 (.+)", ir)
    if len(calls) != 1 or len(merges) != 1:
        raise AssertionError("retry loop no longer has a single call and exit PHI")
    return len(re.findall(r"\[\s+" + re.escape(calls[0]) + r",", merges[0]))


def main():
    cvp = "keep-call-phi"
    gvn = "keep-gvn-call-phi"
    expected = [1, 1, 1, 2]
    actual = [count_inputs(*opts) for opts in [(), (cvp,), (gvn,), (cvp, gvn)]]
    if actual != expected:
        raise AssertionError(f"unexpected shared call counts {actual}")
    control = compile_retry(parent)
    explicit = (cvp+"=false", gvn+"=false", "global-load-bias=0",
                "local-factor=2", "remat-cost-percent=50")
    if control != compile_retry(child) or control != compile_retry(child, *explicit):
        raise AssertionError("default assembly changed")
    enabled = (cvp, gvn, "global-load-bias=2", "local-factor=4",
               "pre-RA-sched=source", "remat-cost-percent=80")
    if compile_retry(child, *enabled) != compile_retry(child, *enabled):
        raise AssertionError("non-repeatable enabled assembly")
    print(f"PASS. Shared PHI counts for default, CVP, GVN, both are {actual}.")
    print("Default assembly equals the parent and explicit defaults. Enabled output repeats.")


if __name__ == "__main__":
    main()

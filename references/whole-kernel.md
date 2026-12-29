# Recovering a whole legacy ARM kernel

Use this when drivers are built into the kernel image. The order matters. Every step here was once done late or skipped, and that cost hours. Run `next` at the start, after each batch and after a context reset. It reads the reports and names the next command.

## 1. Compiler first

Run `facts`, then `doctor`. If the compiler differs from stock, nothing else matters yet. Follow [compiler.md](compiler.md). Broad commands stay blocked until this is settled.

Changing LLVM to imitate stock is the last resort, after the search for the real compiler has failed and the user agrees.

## 2. One main build

Choose one source tree and keep it as the main build. Its count is the progress to report.

| Number | Meaning |
|---|---|
| Main build | Functions proven in one kernel from one source tree |
| Combined census | Functions proven in any of several kernels. Useful for finding leads. It does not describe a kernel that exists |

Export the tree early with `tool source_bundle`, following [independent-source.md](independent-source.md). Measure it with `tool bundle_profile`, then `tool bundle_supplement`, which adds the syscall and trace proofs. Move finds from other builds into it with `tool bundle_layer` after each batch, not at the end.

## 3. Shared causes before single functions

1. Run `profile-corpus RUN`, then `explain-drift RUN`. It compares every open function with stock and reports what several functions in a file have in common.
2. Fix the cause with the most functions. Rebuild and repeat.

| Cause | Usual fix |
|---|---|
| `shared-header` | One structure in a header used by several files. Add the missing field or config option |
| `field-shift` | The same, seen in one file |
| `line-shift` | Lines were added above. Use the right revision or a `#line` mapping |
| `extra-call`, `removed-call` | A logging macro, debug option or small donor change |
| `other-revision` | Another revision of the whole file. Search the donor history before editing |
| `constant` | A macro or enum value |

These are leads. Only the function comparison gives credit.

On the RM330 this takes about a minute. It shows, for example, one 4-byte field missing across five GPU driver files, which affects 78 functions.

## 4. Separate source problems from comparison limits

`next` groups open functions by cause. For `unresolved-reference` and `ambiguous-name` the source may already be right, so improve the proof before editing C. For `size-differs` and `code-differs`, work on source or options. `init-data` entries are probably tables, not functions.

After a comparison rule changes, compare the old builds again before making new ones. `next` says when that is due and lists builds that were never compared.

## 5. Finish files

`next` lists files with one to three open functions. Finish those in batches by file. Then work on drivers without source.

## 6. Batches and speed

- Screen cheaply, then stage once per batch with `tool stage_queue` and `tool publish_queue`.
- Unchanged builds are reused, so a stage costs only what changed. `--check` recomputes everything. Run it before publishing or release claims, not after each edit.
- On WSL set `reports = "${work}/reports"` in `device.toml` before the first census. Large reports are slow on `/mnt/c`.
- Put each experiment in its own file, `experiments/NAME.toml`. Adding one does not disturb a running stage. `split-config --apply` moves existing recipes. Do not run it while a stage is running.
- Use `scratch NAME --title "question"` for one-off scripts and fill in `Result:`. `scratch` lists them all. When a script is needed a second time, make it a tool with a test.
- `tool` lists every specialised check.

## Techniques by situation


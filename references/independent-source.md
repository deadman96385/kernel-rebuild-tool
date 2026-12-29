# Independent source builds

Use a fresh output directory on a Linux filesystem. A verified body in a cumulative inventory can come from any earlier build. A complete source release needs one selected source tree that builds from clean inputs. Keep these checks separate.

## Replaying supplemental callers

Run `python3 -m krlib.control_evidence DEVICE NAME` and repeat with `--check`. Each opt-in recipe under `[control_evidence.NAME]` selects the primary, source checkpoint and pinned controls. Earlier direct control reports stay unchanged.

* `callback-users` proves references to previously established repeated local function entries. Require the same source, symbol, layout and complete prior body proof. Check each destination, wrong same-name alternatives and interior addresses.
* `named-constants` requires exact section ownership, bounds and contents of compiler-local constants. Reject ambiguous ownership and check the complete caller against each image.
* `mov-halves` checks redundant ARM MOVW relocations when a normal MOVW/MOVT pair in the same register survives. Require independently unique targets and verify every extra instruction with its actual relocation, predicate, register and immediate. Reject repeated string copies and unmatched high halves. Repeat both images and the negative controls.
* `standalone-pair` requires two separate clean runs of one source bundle. Pin the audit and both profile summaries. Require identical deliverable hashes, kernel artifacts, linked export versions and classes, inputs, proof reports and selected objects. The two compile commands must come from distinct build paths. Select only unambiguous, previously open direct and local callers and pin the resulting set. Replay each profile before merging.
* `diagnostic-regions` takes half-open logical line ranges and explicit holdout caller names. Pin headers that define diagnostic macros. Require support from at least two distinct training lines per interval, a held-out caller and no contradictory accepted site. Compile unedited and mapped C twice in both regular and split layouts under each SDK control. Recompute private bindings, whole bodies, relocation targets and export versions. Report other changed functions separately. A line directive documents an observed diagnostic location. It cannot establish the history of the original source.

For external module recipes, start from an isolated all-unit SDK control. Test `kernel_overflow` separately before enabling `private_constants`. The latter binds only exact, uniquely owned, mapped read-only literals. `paired_numbering` additionally needs matching reference sets and two independently identified compiler suffix changes. `kernel_header_witness` requires a unique, identical full path in both the named module set and the stock kernel. These rules only supply data identities to the existing whole-body and table comparisons.

## Publication

Prepare an immutable checkpoint and its queue as described in [legacy ARM](legacy-arm.md). Use a fresh stage name. Keep the live settings and inventory unchanged during staging.

```bash
python3 -m krlib.stage_queue "$device" "$primary" "$checkpoint" "$stage"
python3 -m krlib.publish_queue "$device" "$primary" "$checkpoint" "$stage" --expected "$total"
```

Review the resulting counts against the expected stock locations. Use the same publication command with `--apply` to install the reviewed stage. It recomputes the allowed configuration edit, checks the report set, historical identities, evidence strength, module artifacts and queues, and rolls back file replacements if the live verification fails. Keep the private stage and previous checkpoints for replay.

## Export and build

Select a pinned SDK control, its wrapper, a matching module probe per module group, an optional diagnostic overlay and an optional source overlay in `[source_bundle.NAME]`. The module map must cover every stock module exactly once. Overlay records pin the input and result for each C, header or Kbuild file. A peripheral firmware dependency needs its own explicit name, exact initialized data extent and hash. Never give it kernel function credit. A public test certificate identifies the local build. No signing keys or compiler binaries are exported.

```bash
python3 -m krlib.source_bundle "$device" "$name"
base="$work/source-bundles/$name"
python3 "$base/rebuild.py" --sdk "$sdk" --output "$work/independent/$name/first" -j6
python3 "$base/rebuild.py" --sdk "$sdk" --output "$work/independent/$name/second" -j6
python3 -m krlib.bundle_audit "$device" "$name" first second
python3 -m krlib.bundle_audit "$device" "$name" first second --check
```

The standalone builder requires Python 3.10+, kernel host dependencies, the cross tools and the isolated SDK specified by its manifest. It checks source bytes, symlinks, executable bits and SDK hashes. It uses no Git history or stock image during compilation. Preserve all diagnostics and investigate path differences before claiming cross-directory determinism.

For a compiler using GNU as, set `stable_debug_paths` and `map_assembler_paths` to map both compiler and assembler debug paths. Verify the resulting build ID as part of the complete file. A source overlay can supply an exact unified patch and pin both the original and result hashes. Keep provider-only filename mappings explicitly separate from paths witnessed by stock.

Audit the actual module import graph with `python3 -m krlib.bundle_dependencies "$device" "$name" first --output "$folder"` and repeat with `--check`. The report separates auxiliary providers, unversioned imports, changed checksums, missing providers and declared dependency sets. It does not promote mismatched modules.

### Match the final link

Function comparisons hide the linker. Once most functions agree, repeat the build with stock's own binary utilities and compare the whole image:

```bash
python3 "$base/rebuild.py" --sdk "$sdk" --binutils "$folder" --output "$output" -j6
python3 -m krlib.image_diff "$stock_image" "$output/linked/rebuild/out/kernel/arch/arm/boot/Image"
```

`image_diff` names every differing place by stock symbol. It exits with 0 only when nothing outside the GNU build ID differs. Optional bundle settings:

| Setting | Use |
|---|---|
| `[source_bundle.NAME.binutils]` | Make variables such as `LD`, each with a `file` below the folder given to `--binutils` and its `sha256`. Android 4.9 kernels used GNU ld.bfd 2.27 from `arm-linux-androideabi-4.9`. The plain `ld` in that package is gold |
| `build_env` | Replaces `KBUILD_BUILD_USER` and similar values with those in the stock banner |
| `stock_certificate = true` | Embeds the public certificate found in the stock image, with its hash in `public_certificate`. The result trusts modules signed by the vendor. You cannot sign modules for it |
| `[[source_bundle.NAME.module_steps.LABEL]]` | Builds the modules of one package in ordered parts, each with a `name`, its `files` and the earlier parts it `sees`. Use it when stock modules lack version records or `depends` entries for imports from sibling modules: the vendor built those folders separately |

The section order of a stock module identifies the linker. Compile one module with each candidate and compare.

These differences remain visible only in a whole image: string order (the compiler emits strings in the order functions are emitted, so move the definition or the `module_init` line), line numbers in the bug table (`#line`), missing entries in tables, and built-in data such as `net/wireless/db.txt`.

Compare modules the same way. This removes our debug data and stock's appended signature first:

```bash
python3 -m krlib.module_diff "$device" "$name" first --strip "$folder/bin/arm-linux-androideabi-strip"
```

The build ID is a hash of the unstripped kernel including debug data. It differs unless every path and debug record equals the vendor's. Report it as different. Do not copy the stock value.

Compare complete files first. The audit records SHA-256, lengths and the first differing byte, checks compressed and raw images, the actual embedded configuration and initramfs, and compares every module. A semantic ELF match can still have a different container. Compare the names, addresses, classes and versions of exports in each image against its actual tables. Raw stock equality also requires matching packaging and signatures.

## Compare one build with previous trials

Keep the historical linked control and the cumulative checkpoint fixed while comparing multiple source selections.

```bash
python3 -m krlib.bundle_profile "$device" "$name" first "$checkpoint"
python3 -m krlib.bundle_profile "$device" "$name" first "$checkpoint" --check
```

Use `changes.tsv` to investigate losses and gains relative to the configured linked control. Its previous column is the cumulative status before this experiment. The standalone profile checks C inputs against the exported tree, requires the same stock identities and runs both whole-body comparisons. Its scope excludes the external modules and supplemental proofs. It cannot publish new matches.

Use `python3 -m krlib.bundle_registration "$device" "$name" first` followed by `--check` to inspect startup order. Compare every level, slot, and named destination from each image's own addresses. Count the matched registrations separately from function coverage.

## Find and test changes shared by many callers

Run `python3 -m krlib.scout_diagnostics "$device" "$primary" "$control" "$checkpoint"` and repeat with `--check`. The ranking groups ARM-state observations by source file, destination or format, and direction of change. Inspect the individual instruction offsets in `sites.json`. A single macro can change the number of calls, the log level or the loaded data. Check all three and hold back callers for independent tests. A linear disassembly may include inline data. Never credit matches from this scan.

For a complete contiguous unit with externally established section anchors, use `python3 -m krlib.unit_relink "$device" "$recipe"` and repeat with `--check`. Pin the input command, unmodified object, launcher, linker and each source patch. For exported functions also pin genksyms and its generated version script. Require an unchanged control, two independent compilations per layout, complete code and initialized tables, BSS bounds and export versions. The optional word alignment rule only permits the gap between a one-byte field and the following naturally aligned four-byte field. Inspect actual object sizes separately from the distances between addresses.

For an overlay with self-referential data, the `overlay-locals` evidence method first replays its parent overlay. Supply the source, proof digest, data object sizes and explicit callers. Validate both layouts against stock. Keep repeated labels private to the proven interval. Verify the whole section when relying on an anonymous leading constant or an interior repeated BSS object. For duplicate imported function names, require the unique global text definition, the exact export record and class, and failure of each alternative target. Reject a callback whose extent changes even if its starting address appears correct.

Use `python3 -m krlib.replay_supplement "$device" "$supplement" "$recipe"` to check new recipes against an archived checkpoint during another replay. This reads a TOML supplement from the device's trials folder and rejects replacement of existing selections. For a source bundle append its archived run names. Preserve the original configuration until the running stage has completed.

The module variant `unit_donor` takes the name of a pinned revision of the same repository and a mapping from complete compiled C files to raw SHA-256 hashes. The parent supplies headers, build commands, compiler and diagnostic filenames. Verify the parent before selecting inputs. Append the primary run to the supplement replay command for this variant. Compare against the nearest compiler control as well as the cumulative inventory. Keep the original revision available when switching files.

Run `python3 -m krlib.scout_queue "$device" "$primary" "$checkpoint" --supplement "$supplement"` and repeat with `--check`. This writes a separate scheduling report, includes the frozen queue, and deduplicates by stock image, section and offset. The preview only reads reports. Replay each proof separately before giving credit.

To assemble the next build, create `trials/<layer>/selection.json` with the previous bundle name in `base`, its `manifest_sha256`, the original per-file hashes in `before` and a map of device-relative report paths and hashes in `proofs`. Use `python3 -m krlib.bundle_layer "$device" "$layer"` and repeat with `--check`. The command checks source ownership against the pinned build, reconstructs the exact source edits from archived outputs, re-applies each unified diff and rejects collisions. Review the resulting patch files and select the layer by digest in a fresh source bundle. Profile the combined build again.

## Read-only hardware observations

Set `[hardware_observation].product` to the confirmed Android model or device name. Only use a selected physical device and a reference image already booted through the owner's normal process. This command does not install software or flash the device.

```bash
python3 -m krlib.hardware_observe "$device" "$serial" stock-observation
python3 -m krlib.hardware_observe "$device" "$serial" candidate-observation --baseline stock-observation --bundle "$name" --run first
```

The identity and banner gates run before collecting state. Compare module names, sizes and state and the enumerated input, power, network, display and sound classes. Preserve errors and unexpected missing entries. A banner alone cannot prove which image bytes are running. Hardware equivalence still needs independent boot provenance and repeatable functional tests for each device, including cold boot, interrupts, suspend and resume, and cleanup.

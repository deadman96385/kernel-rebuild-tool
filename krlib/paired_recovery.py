"""Build a pair of cooperating C units and an overriding header in isolation."""
from collections import defaultdict
from pathlib import Path
import struct
import subprocess

from . import build, builtins, corpus_diagnostics, link_audit, linked, native, policy_attr, source_infer, stock
from .corpus_profile import checked_file, require
from .unit_recovery import agreements


def compile_versioned(root, out, work, args, cc, unit, output):
    """Replicate the little-endian ARM CONFIG_MODVERSIONS step in scripts/Makefile.build."""
    def execute(cmd, stdin=None):
        proc = subprocess.run(cmd, cwd=out, input=stdin, capture_output=True,
                              env=dict(KR_TRIAL_CC=str(cc), TMPDIR=str(work), PATH="/usr/bin:/bin", LC_ALL="C"))
        require(proc.returncode == 0, f"compilation failed for {unit}: {proc.stderr[-600:]!r}")
        return proc.stdout
    wrapper = root/"bin/kr-trial-cc"
    raw = work/"raw.o"
    execute([wrapper, *args, "-c", "-o", raw, unit])
    pp = execute([wrapper, "-E", "-D__GENKSYMS__", *args, unit])
    version = output.with_suffix(".ver")
    version.write_bytes(execute(["scripts/genksyms/genksyms", "-r", "/dev/null"], pp))
    execute(["arm-linux-gnueabihf-ld", "-EL", "-r", "-o", output, raw, "-T", version])
    return policy_attr.versions(version.read_text())


def exports(data, table, before, after):
    require(before.keys() <= after.keys(), "lost exported symbols")
    expected = {}
    for n in sorted(after):
        start, end = source_infer.unique(table, "__kcrctab_"+n, "rR")
        require(0 <= start < end <= len(data) and end-start == 4 and not start % 4,
                "invalid stock version record")
        expected[n], = struct.unpack_from("<I", data, start)
    lost = [n for n in before if before[n] == expected[n] != after[n]]
    require(not lost, f"lost stock export versions: {lost}")
    return dict(stock=expected, control=before, candidate=after,
                differences=sorted(n for n in after if after[n] != expected[n]))


def inputs(dev, cfg):
    run = cfg["run"]
    settings, manifest, out, _ = linked.artifacts(dev, run)
    root = linked.location(dev, run)
    override = dict(settings, compiler_stages={run: cfg["stage"]})
    _, _, base, _, flags = linked.settings(dev)
    cc, current = linked.compiler_for_run(dev, override, run, base, flags)
    original = manifest["flags"]
    require(current[:len(original)] == original, "compiler stage must extend the pinned flags")
    header = native.relative(cfg["header"])
    require(header.startswith("include/") and header.endswith(".h"), "expected an include header")
    checked_file(root/"tree"/header, cfg["header_sha256"])
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, table = builtins.symbol_table(data)
    addresses = defaultdict(set)
    for pos, _, name in table:
        addresses[name].add(pos+origin)
    return root, out, manifest, cc, current[len(original):], data, origin, table, addresses


def compare(pins, context, work, source, stem, extra=True):
    root, out, manifest, cc, flags, data, origin, table, addresses = context
    rel = native.relative(pins["source"])
    src = root/"tree"/rel
    obj = Path(rel).with_suffix(".o")
    original = out/obj
    checked_file(src, pins["source_sha256"])
    checked_file(original, pins["object_sha256"])
    command = original.with_name("."+original.name+".cmd")
    args = corpus_diagnostics.arguments(command.read_bytes(), pins["command_sha256"], src, obj)
    control = work/("base-"+stem+".o")
    versions = compile_versioned(root, out, work, args, manifest["compiler"], src, control)
    checked_file(control, pins["object_sha256"])
    candidate = work/(stem+".o")
    unit = work/(stem+".c")
    unit.write_text(source)
    options = ["-I"+str(work/"include"), *args, *(flags if extra else [])]
    previous = None
    for _ in range(2):
        proposed = compile_versioned(root, out, work, options, cc, unit, candidate)
        current = (build.digest(candidate), build.digest(candidate.with_suffix(".ver")))
        if previous is None:
            previous = current
            candidate.unlink()
            candidate.with_suffix(".ver").unlink()
        else:
            require(current == previous, f"unstable {rel}")
    result = link_audit.imported_functions(data, origin, addresses, table,
                                          dict(control=control, candidate=candidate), check_bss=True)
    before, after = result["control"], result["candidate"]
    for group in ("functions", "tables"):
        lost = agreements(before[group])-agreements(after[group])
        require(not lost, f"lost {group} in {rel}: {sorted(lost)}")
    after["exports"] = exports(data, table, versions, proposed)
    after["preserved"] = sorted(agreements(before["functions"]))
    after["gained"] = sorted(agreements(after["functions"])-agreements(before["functions"]))
    return after

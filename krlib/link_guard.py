"""Run a build, record how much memory its linker uses, and stop only that linker before the machine runs out.

A linker that grows large waits while another guarded build has a large link running, because two LTO links rarely fit.
"""
import argparse
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time

LINKER = re.compile(r"(?:.*-)?(?:ld(?:\.(?:gold|bfd|lld))?|lld)(?:\.real|-\d+)?")
FLOOR, HEAVY = 1600, 2048                                  # MiB that must stay available, MiB that make a link large
FIELDS = "seconds linker rss_mib available_mib state".split()


def available():
    text = Path("/proc/meminfo").read_text()
    return int(re.search(r"^MemAvailable:\s+(\d+)", text, re.M)[1])//1024


def descendants(root):
    """Every process below this one."""
    children = {}
    for path in Path("/proc").glob("[0-9]*/stat"):
        try:
            children.setdefault(int(path.read_text().rpartition(")")[2].split()[1]), []).append(int(path.parent.name))
        except (OSError, IndexError, ValueError):
            pass                                           # it ended while we looked
    found, todo = [], [root]
    while todo:
        new = children.get(todo.pop(), [])
        found += new
        todo += new
    return found


def linkers(root):
    """[(resident MiB, process id)] of the linkers of this build, largest first."""
    found = []
    for pid in descendants(root):
        try:
            if LINKER.fullmatch(os.path.basename(os.readlink(f"/proc/{pid}/exe"))):
                rss = re.search(r"^VmRSS:\s+(\d+)", Path(f"/proc/{pid}/status").read_text(), re.M)
                if rss:                                    # an ended process has none
                    found.append((int(rss[1])//1024, pid))
        except OSError:
            pass
    return sorted(found, reverse=True)


def tell(pid, number):
    try:
        os.kill(pid, number)
    except ProcessLookupError:
        pass


def run(command, log=None, table=None, env=None, floor=FLOOR, heavy=HEAVY, lock=None, every=2.0, say=print):
    """Exit code of the build. `log` takes its output, `table` the memory samples."""
    import fcntl
    lock = Path(lock or Path(tempfile.gettempdir())/"kr-large-link.lock")
    output = open(log, "wb") if log else None
    samples = open(table, "w", encoding="utf-8") if table else None
    if samples:
        samples.write("\t".join(FIELDS)+"\n")
    start, paused, held, peak, stopped = time.time(), None, False, 0, False
    with lock.open("a") as gate:
        build = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=output,
                                 stderr=subprocess.STDOUT if output else None)
        try:
            while build.poll() is None:
                found = linkers(build.pid)
                large = [(rss, pid) for rss, pid in found if rss >= heavy]
                if paused and paused not in [pid for _, pid in found]:
                    paused = None
                if large and not held:
                    try:
                        fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        held = True
                        if paused:
                            tell(paused, signal.SIGCONT)
                            say(f"Large link {paused} continues.")
                            paused = None
                    except BlockingIOError:
                        if not paused:
                            paused = large[0][1]
                            tell(paused, signal.SIGSTOP)
                            say(f"Large link {paused} waits for the link of another build.")
                elif held and not large:
                    fcntl.flock(gate, fcntl.LOCK_UN)
                    held = False
                free, state = available(), "waiting" if paused else "running"
                if held and free < floor:
                    say(f"Stopped linker {large[0][1]} at {large[0][0]:,} MiB: only {free:,} MiB was left on this machine.")
                    tell(large[0][1], signal.SIGTERM)
                    state, stopped = "stopped", True
                if found:
                    peak = max(peak, found[0][0])
                    if samples:
                        samples.write(f"{time.time()-start:.0f}\t{found[0][1]}\t{found[0][0]}\t{free}\t{state}\n")
                        samples.flush()
                try:
                    build.wait(every)
                except subprocess.TimeoutExpired:
                    pass
        finally:
            if paused:
                tell(paused, signal.SIGCONT)
            if build.poll() is None:                       # interrupted
                build.terminate()
                build.wait()
            for stream in (output, samples):
                if stream:
                    stream.close()
    say(f"Build ended with {build.returncode} after {(time.time()-start)/60:.1f} minutes. Largest linker: {peak:,} MiB.")
    return build.returncode or int(stopped)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("device")
    p.add_argument("--log", type=Path, help="write the build output here")
    p.add_argument("--samples", type=Path, help="write memory use over time here, as TSV")
    p.add_argument("--floor", type=int, default=FLOOR, help="MiB that must stay available")
    p.add_argument("--heavy", type=int, default=HEAVY, help="MiB from which a link counts as large")
    p.add_argument("command", nargs=argparse.REMAINDER, help="-- make ...")
    args = p.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        p.error("name the build command after --")
    sys.exit(run(command, args.log, args.samples, floor=args.floor, heavy=args.heavy))


if __name__ == "__main__":
    main()

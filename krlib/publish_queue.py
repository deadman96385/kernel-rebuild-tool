"""Validate a completed stage and optionally publish its exact, replayed files."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import tempfile

from . import build, corpus_delta as delta, corpus_view, experiments, scout_reconcile, stage_queue
from .config import Device
from .corpus_profile import require, checked_file
from .workspace import identifier


def replacement(path, data):
    with tempfile.TemporaryDirectory(dir=path.parent) as root:
        fresh = Path(root)/path.name
        fresh.write_bytes(data)
        fresh.replace(path)


@contextmanager
def install(entries):
    """Preflight every destination before the first write. Roll back a failed live check."""
    changed = []
    for path, prior, _ in entries:
        require(not path.is_symlink() and
                (path.read_bytes() == prior if prior is not None else not path.exists()),
                f"destination changed since staging: {path}")
    try:
        for path, prior, candidate in entries:
            if prior != candidate:
                replacement(path, candidate)
                changed.append((path, prior))
        yield
    except BaseException:
        for path, data in reversed(changed):
            if data is None:
                path.unlink()
            else:
                replacement(path, data)
        raise


def plan(dev, run, checkpoint, root):
    """Reconstruct the allowed config change from the checked queue."""
    original = (root/"original.toml").read_bytes()
    require(dev.file.read_bytes() == original, "live configuration changed")
    pins = root/"experiments.json"
    require(experiments.unchanged(dev.file.parent, json.loads(pins.read_text()) if pins.is_file() else {}),
            "an experiment changed since staging")
    queue = dev.raw["scout_queue"][checkpoint]
    _, dest = delta.basis(dev, run, checkpoint)
    controls = {}
    for rel in queue.get("linked", []):
        from .native import relative
        doc = json.loads((dest/relative(rel)).with_suffix(".json").read_bytes())
        for trial, item in doc["inputs"].items():
            require(trial not in controls, "repeated linked control")
            controls[trial] = item["hashes"]["objects-"+trial+".tsv"]
    draft = stage_queue.draft((root/"original.toml").read_text(), run, queue, controls)
    require((root/"draft.toml").read_text() == draft, "unexpected configuration edits")
    return original, draft.encode()


def publish(dev, run, checkpoint, name, expected, *, apply=False):
    import kr
    run, checkpoint, name = map(identifier, (run, checkpoint, name))
    live = dev.reports/"corpus"/run
    root = dev.work/"tmp"/name
    stage, backup = root/"profile", root/"baseline"
    require(root.resolve() == root and stage.resolve() == stage and backup.resolve() == backup,
            "unexpected stage path")
    with kr.locked(dev):
        original, draft = plan(dev, run, checkpoint, root)
        trial = Device(dev.file)
        trial.raw = dev.parse(draft.decode())
        prior = delta.checkpoint(dev, run, checkpoint)
        corpus_view.write(live, dev.name, run, True)
        corpus_view.write(stage, dev.name, run, True)
        raw, summary, current = delta.read(stage)
        checked_file(dev.stock_kernel, summary["stock_sha256"])
        require(summary["overall"]["verified"] == expected and summary["device"] == dev.name,
                "unexpected total or device")
        snapshots = sorted(prior.parent.iterdir())
        queues = [p.name for p in snapshots if p.name in dev.raw["scout_queue"]]
        for folder in snapshots:
            _, _, before = delta.read(folder)
            delta.changes(before, current)
        reviews = {q: scout_reconcile.run(trial, run, q, stage, True) for q in queues}
        review = reviews[checkpoint]
        checked_file(live/"summary.json", review["before"])
        files = set(summary["reports"]) | {"summary.md", "summary.json", "index.html"}
        if summary.get("paired_modules"):
            # corpus_view independently recomputes this derived table on both sides.
            files.add("module-callbacks.tsv")
        files.update(f"replay-{q}.json" for q in queues)
        require(all(Path(f).name == f for f in files) and files == {p.name for p in stage.iterdir()}
                and all(p.is_file() and not p.is_symlink() for p in stage.iterdir()), "unexpected staged files")
        dest = "verified-"+str(expected)
        if (prior.parent/dest).exists():
            require(all((prior.parent/dest/k).read_bytes() == data for k, data in raw.items()),
                    "checkpoint label already taken")
        if not apply:
            return review
        entries = [(live/f, (backup/f).read_bytes() if (backup/f).is_file() else None,
                    (stage/f).read_bytes()) for f in sorted(files, key=lambda f: (f in ("index.html", "summary.json"), f))]
        entries.append((dev.file, original, draft))
        with install(entries):
            fresh = Device(dev.file)
            require(fresh.raw == trial.raw, "configuration failed round trip")
            corpus_view.write(live, dev.name, run, True)
            for q in queues:
                scout_reconcile.run(fresh, run, q, check=True)
        for folder in snapshots:
            delta.compare(fresh, run, folder.name)
            delta.compare(fresh, run, folder.name, True)
        delta.checkpoint(fresh, run, dest)
        if "module-trials.json" in summary["reports"]:
            delta.attachment(fresh, run, dest, summary, "module-trials.json", False)
        return review


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("device", "primary", "checkpoint", "stage"):
        parser.add_argument(key)
    parser.add_argument("--expected", required=True, type=int)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    print(publish(Device(args.device), args.primary, args.checkpoint, args.stage, args.expected, apply=args.apply))

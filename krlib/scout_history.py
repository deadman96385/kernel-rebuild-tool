"""Find archived linked trials absent from the current comparison list."""
import argparse
from pathlib import Path

from . import build, corpus_delta, corpus_profile as cp, linked
from .config import ConfigError, Device
from .workspace import identifier


def screen(dev, before, base, name):
    """Check provenance and complete exports before granting a slot in the scan queue."""
    root = linked.location(dev, name)
    result = dict(run=name, status="excluded", exports=0, reason="", manifest=build.digest(root/"linked.json"))
    try:
        _, other, out, _ = linked.artifacts(dev, name)
        result["exports"] = cp.check_control(base, out, before, other)
    except (ConfigError, FileNotFoundError, KeyError) as exc:
        result["reason"] = str(exc).replace(str(Path(dev.work)), "<work>")
    else:
        result.update(status="eligible", reason="requires complete function scan")
    return result


def run(dev, primary, checkpoint, check=False):
    primary, checkpoint = identifier(primary), identifier(checkpoint)
    _, meta, _ = corpus_delta.read(dev.work/"corpus-snapshots"/primary/checkpoint)
    cp.require(meta["device"] == dev.name and meta["run"] == primary, "wrong checkpoint")
    _, before, base, _ = linked.artifacts(dev, primary)
    cp.checked_file(linked.location(dev, primary)/"linked.json", meta["inputs"]["linked.json"])
    included = {primary, *(r["run"] for r in meta["linked_controls"])}
    todo = sorted(p.parent.name for p in (dev.work/"linked").glob("*/linked.json")
                  if p.parent.name not in included)
    rows = [screen(dev, before, base, name) for name in todo]
    cp.save(dev.reports/"corpus"/primary/"scouts"/checkpoint,
            {"history.tsv": cp.tsv(rows, "run status exports reason manifest".split())}, check)
    return [(r["run"], r["status"], r["reason"]) for r in rows]


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("device")
    p.add_argument("primary")
    p.add_argument("checkpoint")
    p.add_argument("--check", action="store_true")
    a = p.parse_args()
    print(run(Device(a.device), a.primary, a.checkpoint, a.check))

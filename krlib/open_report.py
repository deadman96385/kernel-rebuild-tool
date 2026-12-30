"""The former name of `tool kernel_report DEVICE --tree TREE --build BUILD`. Kept for existing scripts."""
import argparse
import json
from pathlib import Path

from . import kernel_report


def former(result):
    """The JSON that this tool always wrote."""
    return dict(agree=result["functions"]["same"], open=result["groups"], symbols=result["symbols"], note=result["note"],
                config=result["settings"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("tree", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--json", type=Path, help="also write the complete result here")
    args = parser.parse_args(argv)
    result = kernel_report.main([args.device, "--tree", str(args.tree), "--build", str(args.build)])
    if args.json:
        args.json.write_text(json.dumps(former(result), indent=2)+"\n")


if __name__ == "__main__":
    main()

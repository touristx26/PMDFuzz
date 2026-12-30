"""``pmdfuzz profile ...``: show the PMD profile the mutators use."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict

from .profiles import get_profile_by_name


def main(command: str, argv) -> int:
    if command != "profile":
        print(f"unknown command {command!r}", file=sys.stderr)
        return 2
    ap = argparse.ArgumentParser(prog="pmdfuzz profile")
    ap.add_argument("name", nargs="?", default="hinic3", choices=("hinic3", "generic"))
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    profile = get_profile_by_name(args.name)
    if args.json:
        print(json.dumps(asdict(profile), indent=1))
    else:
        print(profile.describe())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2:]))

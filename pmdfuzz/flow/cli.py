"""``pmdfuzz flow``: generate, mutate and inspect rte_flow rules."""

from __future__ import annotations

import argparse
import json
import random
import sys

from .gen import random_rule
from .model import describe, from_blob, rule_from_dict, to_blob
from .mut import mutate_rule


def _json_default(obj):
    if isinstance(obj, (bytes, bytearray)):
        return obj.hex()
    return str(obj)


def _dump(rule) -> str:
    return json.dumps(describe(rule), indent=1, default=_json_default, sort_keys=True)


def _load(path: str):
    """Read a rule from JSON (``describe`` output) or from a hex blob."""
    text = sys.stdin.read() if path == "-" else open(path, encoding="utf-8").read()
    text = text.strip()
    if text.startswith("{"):
        return rule_from_dict(json.loads(text))
    return from_blob(bytes.fromhex(text))


def main(command: str, argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="pmdfuzz flow")
    sub = parser.add_subparsers(dest="sub", required=True)

    p = sub.add_parser("random", help="print random rules as JSON")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--count", type=int, default=1)
    p.add_argument("--invalid", action="store_true", help="deliberately broken rules")
    p.add_argument("--blob", action="store_true", help="also print the wire blob as hex")

    p = sub.add_parser("mutate", help="mutate a rule read from JSON or a hex blob")
    p.add_argument("file", help="rule file, or - for stdin")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--count", type=int, default=1)

    p = sub.add_parser("show", help="decode a rule and print its fields")
    p.add_argument("file", help="rule file, or - for stdin")

    args = parser.parse_args(argv)
    if args.sub == "random":
        rng = random.Random(args.seed)
        for _ in range(args.count):
            rule = random_rule(rng, valid=not args.invalid)
            print(_dump(rule))
            if args.blob:
                print(to_blob(rule).hex())
        return 0
    if args.sub == "mutate":
        rng = random.Random(args.seed)
        rule = _load(args.file)
        for _ in range(args.count):
            rule = mutate_rule(rule, rng)
        print(_dump(rule))
        return 0
    print(_dump(_load(args.file)))
    return 0

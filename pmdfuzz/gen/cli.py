"""``pmdfuzz seeds ...`` and ``pmdfuzz case ...``."""

from __future__ import annotations

import argparse
import json
import os
import random
import sys

from .. import proto as P, wire
from ..model import Case, TxSpec, next_case_id, offload, serialize
from . import seeds as seeds_mod
from . import templates as T


def _profile(name):
    """(profile, caps) for a profile name; (None, None) for "none"."""
    if not name or name == "none":
        return None, None
    from ..mut.profiles import caps_from_profile, get_profile_by_name
    profile = get_profile_by_name(name)
    return profile, caps_from_profile(profile)


def _parse_segs(text):
    if text is None:
        return None
    if text.isdigit():
        return int(text)
    if "," in text:
        return [int(x) for x in text.split(",")]
    return text


def _cmd_seeds(args) -> int:
    profile, caps = _profile(args.profile)
    if args.action == "list":
        templates = T.templates_for(caps, profile)
        if args.json:
            print(json.dumps([{"name": t.name, "kind": t.kind,
                               "offloads": list(t.offloads),
                               "description": t.description} for t in templates],
                             indent=1))
        else:
            for t in templates:
                print(T.describe(t))
            print(f"{len(templates)} of {len(T.TEMPLATES)} templates"
                  f"{' for ' + args.profile if caps else ''}")
        return 0
    cases = seeds_mod.build_seed_corpus(caps, profile, seed=args.seed)
    paths = seeds_mod.write_seeds(args.out, cases)
    print(f"wrote {len(paths)} seeds to {args.out}")
    return 0


def _cmd_case(args) -> int:
    if args.action == "new":
        profile, caps = _profile(args.profile)
        rng = random.Random(args.seed)
        pkt = T.build_pkt(args.template, rng, caps=caps, profile=profile,
                          payload_len=args.payload_len, segs=_parse_segs(args.segs),
                          overrides=args.set or None)
        case = Case(case_id=next_case_id(), cfg=T.port_cfg_for(pkt, caps),
                    pkts=(pkt,), role=P.Role.TX, tx=TxSpec(),
                    name=f"{T._resolve(args.template).name}/cli",
                    provenance={"origin": "cli", "template": args.template,
                                "seed": args.seed})
        text = serialize.dumps(case, caps.abi if caps else None,
                               "yaml" if args.out and args.out.endswith((".yaml", ".yml"))
                               else "json")
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(text)
            print(f"wrote {args.out}")
        else:
            print(text)
        return 0

    if not os.path.exists(args.file):
        print(f"no such file: {args.file}", file=sys.stderr)
        return 2
    case = serialize.load(args.file)
    if args.action == "show":
        if args.wire:
            print(wire.encode_batch([case]).hex())
        else:
            print(serialize.dumps(case))
        return 0

    # validate
    problems = 0
    for i, pkt in enumerate(case.pkts):
        violations = offload.check_tx(pkt, case.cfg)
        for v in violations:
            print(f"pkt[{i}] {v.severity}: {v.code}: {v.detail}")
            problems += v.severity == "error"
    if not case.pkts:
        print("no packets in the case")
    print(f"{problems} error-severity violation(s)")
    return 1 if problems else 0


def main(command: str, argv) -> int:
    if command == "seeds":
        ap = argparse.ArgumentParser(prog="pmdfuzz seeds")
        ap.add_argument("action", choices=("list", "gen"))
        ap.add_argument("--out", default="corpus/seeds")
        ap.add_argument("--seed", type=int, default=1)
        ap.add_argument("--profile", default="hinic3",
                        help="hinic3 | generic | none (none: no capability filter)")
        ap.add_argument("--json", action="store_true")
        args = ap.parse_args(argv)
        return _cmd_seeds(args)
    if command == "case":
        ap = argparse.ArgumentParser(prog="pmdfuzz case")
        ap.add_argument("action", choices=("new", "show", "validate"))
        ap.add_argument("file", nargs="?", help="case file (show, validate)")
        ap.add_argument("--template", default="ipv4-tcp")
        ap.add_argument("--out")
        ap.add_argument("--seed", type=int, default=1)
        ap.add_argument("--payload-len", type=int)
        ap.add_argument("--segs", help="single | split | many | zero | tail-zero | "
                                       "tiny-first | N | comma separated lengths")
        ap.add_argument("--set", action="append", metavar="FIELD=VALUE",
                        help="override an MbufMeta field (repeatable)")
        ap.add_argument("--profile", default="hinic3")
        ap.add_argument("--wire", action="store_true", help="show the wire bytes")
        args = ap.parse_args(argv)
        if args.action != "new" and not args.file:
            ap.error(f"{args.action} needs a case file")
        overrides = {}
        for item in args.set or ():
            if "=" not in item:
                ap.error(f"--set expects FIELD=VALUE, got {item!r}")
            key, value = item.split("=", 1)
            overrides[key] = int(value, 0)
        args.set = overrides
        return _cmd_case(args)
    print(f"unknown command {command!r}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2:]))

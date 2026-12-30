"""``pmdfuzz replay`` and ``pmdfuzz minimize``.

Both commands take a case file (the JSON or YAML form of a case, as written
by ``pmdfuzz case``, a corpus or a crash bundle) and run it against a link
group of the inventory.
"""

from __future__ import annotations

import argparse
import os
import sys

from ..model import serialize
from .minimize import minimize as minimize_case
from .replay import findings_of, reproduces


def _describe(case) -> str:
    segments = sum(p.n_segs for p in case.pkts)
    data = sum(p.pkt_len for p in case.pkts)
    return (f"{len(case.ops)} op(s), {len(case.pkts)} packet(s), {segments} segment(s), "
            f"{data} packet byte(s), {len(case.hw)} hardware descriptor(s)")


def _open_session(args):
    from ..agent.inventory import ENV_VAR, Inventory
    from ..sched.session import Session
    path = args.inventory or os.environ.get(ENV_VAR)
    if not path:
        raise SystemExit(f"no inventory: pass --inventory or set {ENV_VAR}")
    inventory = Inventory.load(path)
    if args.group not in inventory.groups:
        raise SystemExit(f"no group {args.group!r} in the inventory")
    session = Session(inventory, args.group, timeout=args.timeout)
    session.open()
    return session


def _common(parser) -> None:
    parser.add_argument("case", help="case file (JSON or YAML)")
    parser.add_argument("--inventory", help="inventory file (default: $PMDFUZZ_INVENTORY)")
    parser.add_argument("--group", required=True, help="link group in the inventory")
    parser.add_argument("--kind", action="append", default=[],
                        help="only count findings of this kind (repeatable)")
    parser.add_argument("--timeout", type=float, default=10.0,
                        help="seconds to wait for a worker's answer")


def _replay_once(session, case, kinds, caps, log) -> bool:
    """Run the case once, print what came back, and say whether it reproduced."""
    from ..sched.session import WorkerFault
    try:
        outcome = session.run_sync(case)
    except WorkerFault as fault:
        log(f"  [{fault.kind}] {fault.port}: {fault.text[:300]}")
        for action in session.recover_all():
            log(f"  recovery: {action}")
        return kinds is None or fault.kind in kinds
    findings = findings_of(outcome, kinds, caps)
    for f in findings:
        log(f"  [{f.severity}] {f.kind} on {f.worker}: {f.detail[:300]}")
    if not findings:
        log("  nothing to report")
    return any(f.is_problem for f in findings)


def _replay(argv) -> int:
    parser = argparse.ArgumentParser(
        prog="pmdfuzz replay",
        description="run a case several times in sync mode and report what it shows")
    _common(parser)
    parser.add_argument("--n", type=int, default=3, help="number of runs (default 3)")
    args = parser.parse_args(argv)
    if args.n < 1:
        parser.error("--n must be at least 1")
    case = serialize.load(args.case)
    kinds = set(args.kind) if args.kind else None
    try:
        session = _open_session(args)
    except SystemExit:
        raise
    except Exception as exc:                    # noqa: BLE001 - reported, not raised
        print(f"cannot open the session: {exc}", file=sys.stderr)
        return 2
    try:
        caps = session.caps_of()
        print(f"case {case.case_id} ({case.name or 'unnamed'}): {_describe(case)}")
        reproduced = 0
        for i in range(1, args.n + 1):
            print(f"run {i}/{args.n}:")
            reproduced += _replay_once(session, case, kinds, caps, print)
    finally:
        session.close()
    if reproduced == args.n:
        print(f"reproduced in {reproduced}/{args.n} run(s)")
        return 0
    print(f"reproduced in {reproduced}/{args.n} run(s): not a reliable reproducer")
    return 1


def _minimize(argv) -> int:
    parser = argparse.ArgumentParser(
        prog="pmdfuzz minimize",
        description="shrink a case while it keeps reproducing its problem")
    _common(parser)
    parser.add_argument("-o", "--output", help="write the minimized case here")
    parser.add_argument("--n", type=int, default=2,
                        help="runs a candidate must survive (default 2)")
    parser.add_argument("--max-steps", type=int, default=200,
                        help="candidates to try at most (default 200)")
    args = parser.parse_args(argv)
    if args.n < 1 or args.max_steps < 1:
        parser.error("--n and --max-steps must be at least 1")
    case = serialize.load(args.case)
    kinds = set(args.kind) if args.kind else None
    try:
        session = _open_session(args)
    except SystemExit:
        raise
    except Exception as exc:                    # noqa: BLE001 - reported, not raised
        print(f"cannot open the session: {exc}", file=sys.stderr)
        return 2
    try:
        caps = session.caps_of()
        print(f"before: {_describe(case)}")
        if not reproduces(session, case, n=1, kinds=kinds, caps=caps):
            print("the case does not reproduce; nothing to minimize")
            return 1
        small = minimize_case(session, case, n=args.n, max_steps=args.max_steps,
                              kinds=kinds, caps=caps)
    finally:
        session.close()
    print(f"after:  {_describe(small)}")
    if args.output:
        serialize.save(args.output, small)
        print(f"written to {args.output}")
    return 0


def main(command: str, argv: list) -> int:
    if command == "replay":
        return _replay(argv)
    if command == "minimize":
        return _minimize(argv)
    print(f"unknown command {command!r}", file=sys.stderr)
    return 2

"""``pmdfuzz probe`` and ``pmdfuzz run``."""

from __future__ import annotations

import argparse
import importlib
import json
import os
import signal
import sys

from .campaign import Campaign
from .config import MODES, STRATEGIES, CampaignConfig, load_campaign
from .session import Session


def _import_first(candidates):
    """First importable (module, attribute) pair, or None."""
    for module_name, attr in candidates:
        try:
            module = importlib.import_module(module_name)
        except ImportError:
            continue
        obj = getattr(module, attr, None)
        if obj is not None:
            return obj
    return None


def _inventory(path):
    Inventory = _import_first([("pmdfuzz.agent.inventory", "Inventory")])
    if Inventory is None:
        raise SystemExit("pmdfuzz.agent is not available")
    path = path or os.environ.get("PMDFUZZ_INVENTORY")
    if not path:
        raise SystemExit("no inventory: pass --inventory or set PMDFUZZ_INVENTORY")
    return Inventory.load(path)


def _make_engine(cfg: CampaignConfig, session: Session, log):
    Engine = _import_first([("pmdfuzz.mut.engine", "MutationEngine"),
                            ("pmdfuzz.mut", "MutationEngine")])
    if Engine is None:
        log("pmdfuzz.mut is not available: running the seeds unchanged")
        return None
    get_profile = _import_first([("pmdfuzz.mut.profiles.hinic3", "get_profile"),
                                 ("pmdfuzz.mut.profiles", "get_profile"),
                                 ("pmdfuzz.mut", "get_profile")])
    profile = None
    caps = next((p.caps for p in session.ports.values()), None)
    if cfg.profile:
        by_name = _import_first([("pmdfuzz.mut.profiles", "get_profile_by_name"),
                                 ("pmdfuzz.mut", "get_profile_by_name")])
        if by_name is None:
            log("pmdfuzz.mut is not available: no mutator profile")
        else:
            try:
                profile = by_name(cfg.profile)
            except KeyError as exc:
                log(f"unknown mutator profile: {exc}")
    elif get_profile is not None and caps is not None:
        try:
            profile = get_profile(caps)
        except Exception as exc:                # noqa: BLE001
            log(f"no mutator profile: {exc}")
    # a mock port also takes cases whose input is a list of completion
    # entries, which need mutators of their own
    mutators = None
    if any(getattr(p, "mock", False) for p in session.ports.values()):
        mock_mutators = _import_first([("pmdfuzz.mut.engine", "mock_mutators"),
                                       ("pmdfuzz.mut", "mock_mutators")])
        if mock_mutators is not None:
            mutators = mock_mutators()
    if cfg.strategy == "control":
        # port settings and operation sequences only: no packet bytes, no
        # mbuf metadata
        control = _import_first([("pmdfuzz.mut", "CONFIG_MUTATORS"),
                                 ("pmdfuzz.mut.config", "CONFIG_MUTATORS")])
        seq = _import_first([("pmdfuzz.mut", "SEQ_MUTATORS"),
                             ("pmdfuzz.mut.seq", "SEQ_MUTATORS")])
        if control is None or seq is None:
            log("pmdfuzz.mut is not available: running the seeds unchanged")
            return None
        pool = list(control) + list(seq)
        if mutators is not None:
            hw = _import_first([("pmdfuzz.mut", "HW_MUTATORS"),
                                ("pmdfuzz.mut.hw", "HW_MUTATORS")])
            pool += list(hw or ())
        mutators = pool
    try:
        return Engine(seed=cfg.seed, profile=profile, mutators=mutators)
    except TypeError:
        return Engine(cfg.seed)


def _make_store(path):
    Store = _import_first([("pmdfuzz.store.db", "Store"), ("pmdfuzz.store", "Store")])
    if Store is None:
        return None
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    return Store(path)


def _make_corpus(path):
    Corpus = _import_first([("pmdfuzz.store.corpus", "Corpus"),
                            ("pmdfuzz.store", "Corpus")])
    return None if Corpus is None else Corpus(path)


def _make_crashes(path):
    CrashStore = _import_first([("pmdfuzz.store.crashes", "CrashStore"),
                                ("pmdfuzz.store", "CrashStore")])
    return None if CrashStore is None else CrashStore(path)


def _probe(argv) -> int:
    parser = argparse.ArgumentParser(prog="pmdfuzz probe",
                                     description="measure which ports of a group reach each other")
    parser.add_argument("--inventory")
    parser.add_argument("--group", required=True)
    parser.add_argument("--n", type=int, default=1000, help="probe frames per port")
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)
    inventory = _inventory(args.inventory)
    if args.group not in inventory.groups:
        print(f"no group {args.group!r} in the inventory", file=sys.stderr)
        return 2
    session = Session(inventory, args.group)
    session.open()
    try:
        result = session.group.probe(args.n, args.timeout)
    finally:
        session.close()
    print(result.describe())
    return 0 if any(received for _sent, received in result.matrix.values()) else 1


def _run(argv) -> int:
    parser = argparse.ArgumentParser(prog="pmdfuzz run", description="run a fuzzing campaign")
    parser.add_argument("campaign", help="campaign file (YAML or JSON)")
    parser.add_argument("--inventory")
    parser.add_argument("--group")
    parser.add_argument("--mode", choices=MODES)
    parser.add_argument("--strategy", choices=STRATEGIES)
    parser.add_argument("--seed", type=int)
    parser.add_argument("--duration", type=float, help="seconds; 0 = no limit")
    parser.add_argument("--max-cases", type=int)
    parser.add_argument("--batch-size", type=int)
    parser.add_argument("--seeds", action="append", help="case file or directory (repeatable)")
    parser.add_argument("--no-minimize", action="store_true")
    parser.add_argument("--no-replay", action="store_true")
    parser.add_argument("--store", default=os.path.join("runs", "pmdfuzz.sqlite"))
    parser.add_argument("--corpus", default="corpus")
    parser.add_argument("--crashes", default="crashes")
    parser.add_argument("--dry-run", action="store_true",
                        help="print the resolved configuration and exit")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    cfg = load_campaign(args.campaign)
    for name in ("group", "mode", "strategy", "seed", "duration", "max_cases", "batch_size"):
        value = getattr(args, name)
        if value is not None:
            setattr(cfg, name, value)
    if args.seeds:
        cfg.seeds = list(args.seeds)
    if args.no_minimize:
        cfg.minimize = False
    if args.no_replay:
        cfg.replay_on_fault = False
    problems = cfg.validate()
    if problems:
        for problem in problems:
            print(problem, file=sys.stderr)
        return 2
    inventory = _inventory(args.inventory)
    if args.group and args.group not in inventory.groups:
        print(f"no group {args.group!r} in the inventory", file=sys.stderr)
        return 2
    if args.dry_run:
        print(json.dumps(cfg.to_dict(), indent=1, default=str))
        group = inventory.groups.get(cfg.group)
        print(f"group {cfg.group!r}: "
              f"{[getattr(p, 'name', p) for p in getattr(group, 'ports', [])]}")
        return 0

    def log(message):
        if not args.quiet:
            print(message, flush=True)

    session = Session(inventory, cfg.group, rx_window_us=cfg.rx_window_us)
    session.open()
    try:
        engine = _make_engine(cfg, session, log)
        campaign = Campaign(cfg, session, engine,
                            store=_make_store(args.store),
                            corpus=_make_corpus(args.corpus),
                            crashes=_make_crashes(args.crashes), log=log)
        previous = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGINT, lambda *_a: campaign.stop())
        try:
            summary = campaign.run()
        finally:
            signal.signal(signal.SIGINT, previous)
    finally:
        session.close()
    log(summary.describe())
    return 0


def main(command: str, argv: list) -> int:
    if command == "probe":
        return _probe(argv)
    if command == "run":
        return _run(argv)
    print(f"unknown command {command!r}", file=sys.stderr)
    return 2

"""Command line entry point: ``pmdfuzz <command> [args]``.

Each subpackage owns a group of commands and provides ``<pkg>.cli.main(command,
argv) -> int``. Modules are imported only when their command is used, so a
missing or broken optional package affects only its own commands.
"""

from __future__ import annotations

import importlib
import sys

# command -> (module, one-line help)
COMMANDS = (
    ("hosts", "pmdfuzz.agent.cli", "hosts in the inventory and their supervisors"),
    ("ports", "pmdfuzz.agent.cli", "PCI network devices and DPDK port capabilities"),
    ("deploy", "pmdfuzz.agent.cli", "build and install the agent on a host"),
    ("selftest", "pmdfuzz.agent.cli", "run the console end to end against the fake agent"),
    ("seeds", "pmdfuzz.gen.cli", "list or generate seed cases"),
    ("case", "pmdfuzz.gen.cli", "create, show or validate a case file"),
    ("profile", "pmdfuzz.mut.cli", "show the PMD profile the mutators use"),
    ("probe", "pmdfuzz.sched.cli", "measure connectivity between the ports of a group"),
    ("run", "pmdfuzz.sched.cli", "run a fuzzing campaign"),
    ("replay", "pmdfuzz.triage.cli", "replay a case and confirm a finding"),
    ("minimize", "pmdfuzz.triage.cli", "shrink a case while it still reproduces"),
    ("corpus", "pmdfuzz.store.cli", "inspect a corpus directory"),
    ("crashes", "pmdfuzz.store.cli", "list crash bundles"),
    ("findings", "pmdfuzz.store.cli", "list findings recorded by runs"),
    ("cov", "pmdfuzz.store.cli", "coverage map statistics"),
    ("flow", "pmdfuzz.flow.cli", "generate or mutate rte_flow rules"),
    ("mock", "pmdfuzz.mock.cli", "mock backend helpers (CQE model)"),
)


def _print_help(stream=None) -> None:
    stream = stream if stream is not None else sys.stdout
    print("usage: pmdfuzz <command> [args]\n", file=stream)
    print("commands:", file=stream)
    width = max(len(name) for name, _m, _h in COMMANDS)
    for name, _module, help_text in COMMANDS:
        print(f"  {name:<{width}}  {help_text}", file=stream)
    print("\nRun 'pmdfuzz <command> --help' for a command's options.", file=stream)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        _print_help()
        return 0
    name = argv[0]
    table = {n: (m, h) for n, m, h in COMMANDS}
    if name not in table:
        print(f"unknown command {name!r}\n", file=sys.stderr)
        _print_help(sys.stderr)
        return 2
    module_name = table[name][0]
    try:
        module = importlib.import_module(module_name)
    except ImportError as exc:
        print(f"command {name!r} is not available: {exc}", file=sys.stderr)
        return 1
    return int(module.main(name, argv[1:]))


if __name__ == "__main__":
    sys.exit(main())

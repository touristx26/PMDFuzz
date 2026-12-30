#!/usr/bin/env bash
# Run the supervisor in the foreground.
#
#   scripts/run_supervisor.sh [supervisor options...]
#
# Environment:
#   PMDFUZZ_SUPERVISOR       binary to run (default: <repo>/build/pmdfuzz-supervisor)
#   PMDFUZZ_SUPERVISOR_CONF  configuration file (default: <repo>/build/supervisor.conf,
#                            written with the binaries next to it when missing)
#
# Options given on the command line are passed to the supervisor and override
# the configuration file.
set -euo pipefail

die() {
	echo "run_supervisor: $*" >&2
	exit 1
}

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${PMDFUZZ_SUPERVISOR:-$ROOT/build/pmdfuzz-supervisor}
CONF=${PMDFUZZ_SUPERVISOR_CONF:-$ROOT/build/supervisor.conf}

[ -x "$BIN" ] || die "not built: $BIN (run scripts/build_agent.sh, or set PMDFUZZ_SUPERVISOR)"
BINDIR=$(cd "$(dirname "$BIN")" && pwd)

if [ ! -f "$CONF" ]; then
	mkdir -p "$(dirname "$CONF")"
	{
		echo "listen = 0.0.0.0:5199"
		echo "default_build = rel"
		if [ -x "$BINDIR/pmdfuzz-worker" ]; then
			echo "build rel $BINDIR/pmdfuzz-worker"
		fi
		if [ -x "$BINDIR/pmdfuzz-mock" ]; then
			echo "build mock $BINDIR/pmdfuzz-mock"
		fi
	} >"$CONF"
	echo "run_supervisor: wrote $CONF" >&2
fi

exec "$BIN" --config "$CONF" "$@"

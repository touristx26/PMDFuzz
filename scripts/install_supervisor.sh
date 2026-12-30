#!/usr/bin/env bash
# Install the agent binaries, a default configuration and a systemd unit.
#
#   scripts/install_supervisor.sh <install-prefix> [--bin-dir <dir>]
#
#   <install-prefix>  e.g. /opt/pmdfuzz
#   --bin-dir <dir>   where the binaries are now (default: <repo>/build)
#
# Nothing outside <install-prefix> is touched and no service is enabled; the
# commands to do that are printed at the end.
set -euo pipefail

usage() {
	echo "usage: $0 <install-prefix> [--bin-dir <dir>]" >&2
	exit 2
}

die() {
	echo "install_supervisor: $*" >&2
	exit 1
}

[ $# -ge 1 ] || usage
PREFIX=$1
shift
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN_SRC="$ROOT/build"
while [ $# -gt 0 ]; do
	case "$1" in
	--bin-dir)
		[ $# -ge 2 ] || usage
		BIN_SRC=$2
		shift 2
		;;
	*) usage ;;
	esac
done

[ -x "$BIN_SRC/pmdfuzz-supervisor" ] || die "no pmdfuzz-supervisor in $BIN_SRC"
mkdir -p "$PREFIX/bin" "$PREFIX/etc" "$PREFIX/lib/systemd/system"
PREFIX=$(cd "$PREFIX" && pwd)

install -m 0755 "$BIN_SRC/pmdfuzz-supervisor" "$PREFIX/bin/"
for binary in pmdfuzz-worker pmdfuzz-mock; do
	if [ -x "$BIN_SRC/$binary" ]; then
		install -m 0755 "$BIN_SRC/$binary" "$PREFIX/bin/"
	else
		echo "note: $binary is not in $BIN_SRC, not installed"
	fi
done

CONF="$PREFIX/etc/supervisor.conf"
if [ ! -f "$CONF" ]; then
	cat >"$CONF" <<EOF
# pmdfuzz-supervisor configuration
listen = 0.0.0.0:5199

# lcores the workers may run on; default is every online CPU except the first
# lcores = 2-7

# build <id> <path> [dpdk_version=X] [flags=N]
default_build = rel
build rel $PREFIX/bin/pmdfuzz-worker dpdk_version=24.11
EOF
	if [ -x "$PREFIX/bin/pmdfuzz-mock" ]; then
		echo "build mock $PREFIX/bin/pmdfuzz-mock" >>"$CONF"
	fi
	cat >>"$CONF" <<EOF

# where DPDK keeps its runtime files
runtime_dir = /var/run/dpdk
# driver used by a rebind when the device has none bound
rebind_driver = vfio-pci

# a worker may take this long to reach READY before it counts as hung
startup_grace_ms = 60000
# more than restart_limit restarts within restart_window_s stops the session
restart_limit = 5
restart_window_s = 60

max_sessions = 64
# send the qpool / bifur findings of LIST_PCI as HOST_LOG frames too
host_log = 0
verbose = 0
EOF
	echo "wrote $CONF"
else
	echo "kept the existing $CONF"
fi

UNIT="$PREFIX/lib/systemd/system/pmdfuzz-supervisor.service"
cat >"$UNIT" <<EOF
[Unit]
Description=PMDFuzz supervisor
After=network.target

[Service]
Type=simple
ExecStart=$PREFIX/bin/pmdfuzz-supervisor --config $CONF
Restart=on-failure
RestartSec=2
LimitMEMLOCK=infinity
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

echo
echo "installed under $PREFIX"
echo "to run it as a service:"
echo "  sudo cp $UNIT /etc/systemd/system/"
echo "  sudo systemctl daemon-reload"
echo "  sudo systemctl enable --now pmdfuzz-supervisor"

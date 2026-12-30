#!/usr/bin/env bash
# Build the supervisor and the real-NIC worker against a DPDK build.
#
#   scripts/build_agent.sh <dpdk-pkgconfig-dir> <out-dir> [--asan] [--cov]
#
#   <dpdk-pkgconfig-dir>  the DPDK_PKGCONFIG_DIR that scripts/build_dpdk.sh
#                         printed (the directory holding libdpdk.pc)
#   <out-dir>             where pmdfuzz-supervisor and pmdfuzz-worker go
#   --asan / --cov        must match how that DPDK build was configured
set -euo pipefail

usage() {
	echo "usage: $0 <dpdk-pkgconfig-dir> <out-dir> [--asan] [--cov]" >&2
	exit 2
}

die() {
	echo "build_agent: $*" >&2
	exit 1
}

[ $# -ge 2 ] || usage
PC=$1
OUT=$2
shift 2
MAKE_ARGS=()
for arg in "$@"; do
	case "$arg" in
	--asan) MAKE_ARGS+=("SANITIZE=1") ;;
	--cov) MAKE_ARGS+=("COVERAGE=1") ;;
	*) usage ;;
	esac
done

ROOT=$(cd "$(dirname "$0")/.." && pwd)
[ -f "$PC/libdpdk.pc" ] || die "no libdpdk.pc in $PC"
PC=$(cd "$PC" && pwd)
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

make -C "$ROOT" DPDK_PKGCONFIG_DIR="$PC" OUT="$OUT" \
	${MAKE_ARGS[@]+"${MAKE_ARGS[@]}"} supervisor worker

for binary in pmdfuzz-supervisor pmdfuzz-worker; do
	[ -x "$OUT/$binary" ] || die "$binary was not produced"
done
echo
echo "built:"
ls -l "$OUT/pmdfuzz-supervisor" "$OUT/pmdfuzz-worker"

#!/usr/bin/env bash
# Build a DPDK tree with the hinic3 PMD installed in it.
#
#   scripts/build_dpdk.sh <dpdk-src-dir> <hinic3-repo-dir> <build-dir> [--asan] [--cov]
#
#   <dpdk-src-dir>     unpacked DPDK 24.11 source (it is modified in place:
#                      the driver is copied into drivers/net/hinic3)
#   <hinic3-repo-dir>  clone of the hinic3 PMD repository (its install.sh is
#                      run as shipped; it is never modified)
#   <build-dir>        meson build directory to create or reuse
#   --asan             build with AddressSanitizer and UBSan
#   --cov              build with trace-pc-guard coverage instrumentation
#
# Prints the DPDK_PKGCONFIG_DIR to pass to scripts/build_agent.sh.
set -euo pipefail

usage() {
	echo "usage: $0 <dpdk-src-dir> <hinic3-repo-dir> <build-dir> [--asan] [--cov]" >&2
	exit 2
}

die() {
	echo "build_dpdk: $*" >&2
	exit 1
}

[ $# -ge 3 ] || usage
DPDK_SRC=$1
HINIC3=$2
BUILD=$3
shift 3
ASAN=0
COV=0
for arg in "$@"; do
	case "$arg" in
	--asan) ASAN=1 ;;
	--cov) COV=1 ;;
	*) usage ;;
	esac
done

[ -d "$DPDK_SRC" ] || die "no DPDK source directory: $DPDK_SRC"
[ -f "$DPDK_SRC/meson.build" ] || die "$DPDK_SRC does not look like a DPDK source tree"
[ -f "$HINIC3/install.sh" ] || die "no install.sh in $HINIC3 (is it the hinic3 repository?)"
for tool in meson ninja; do
	command -v "$tool" >/dev/null 2>&1 || die "$tool is not installed"
done

DPDK_SRC=$(cd "$DPDK_SRC" && pwd)
HINIC3=$(cd "$HINIC3" && pwd)
mkdir -p "$BUILD"
BUILD=$(cd "$BUILD" && pwd)
[ "$BUILD" != "$DPDK_SRC" ] || die "the build directory must not be the DPDK source directory"
[ "$BUILD" != "$HINIC3" ] || die "the build directory must not be the hinic3 repository"

# 1. The vendor script copies hinic3/ to drivers/net/hinic3 and registers it
#    in drivers/net/meson.build. It rewrites the driver's meson.build, so any
#    build flags have to go through the top-level meson options below.
echo "== installing the hinic3 PMD into $DPDK_SRC"
bash "$HINIC3/install.sh" "$DPDK_SRC" install

# 2. Configure. Only the libraries the PMD needs are built.
MESON_ARGS=(-Ddisable_drivers=true -Denable_drivers=mempool/ring,net/hns3,net/hinic3)
FLAVOUR=release
if [ "$ASAN" = 1 ] || [ "$COV" = 1 ]; then
	FLAVOUR="asan=$ASAN cov=$COV"
	MESON_ARGS+=(-Dbuildtype=debugoptimized -Db_lundef=false)
	# frame pointers keep sanitizer and coverage reports readable
	EXTRA_C="-fno-omit-frame-pointer"
	if [ "$ASAN" = 1 ]; then
		MESON_ARGS+=(-Db_sanitize=address,undefined)
	fi
	if [ "$COV" = 1 ]; then
		# the agent provides __sanitizer_cov_trace_pc_guard*
		EXTRA_C="$EXTRA_C -fsanitize-coverage=trace-pc-guard"
	fi
	MESON_ARGS+=("-Dc_args=$EXTRA_C")
else
	MESON_ARGS+=(-Dbuildtype=release)
fi

# A change of flavour needs a clean build directory. Only a directory that
# already holds a meson build of ours is removed.
MARKER="$BUILD/.pmdfuzz-flavour"
if [ -f "$MARKER" ] && [ "$(cat "$MARKER")" != "$FLAVOUR" ] &&
	[ -d "$BUILD/meson-private" ]; then
	echo "== flavour changed, removing $BUILD"
	rm -rf "$BUILD"
	mkdir -p "$BUILD"
fi

if [ -d "$BUILD/meson-private" ]; then
	echo "== meson setup --reconfigure $BUILD"
	meson setup --reconfigure "$BUILD" "$DPDK_SRC" "${MESON_ARGS[@]}"
else
	echo "== meson setup $BUILD"
	meson setup "$BUILD" "$DPDK_SRC" "${MESON_ARGS[@]}"
fi
printf '%s' "$FLAVOUR" >"$MARKER"

# 3. Build.
echo "== ninja -C $BUILD"
ninja -C "$BUILD"

PC="$BUILD/pkgconfig"
[ -f "$PC/libdpdk.pc" ] || die "meson did not produce $PC/libdpdk.pc"

echo
echo "DPDK_PKGCONFIG_DIR=$PC"
AGENT_FLAGS=""
[ "$ASAN" = 1 ] && AGENT_FLAGS="$AGENT_FLAGS --asan"
[ "$COV" = 1 ] && AGENT_FLAGS="$AGENT_FLAGS --cov"
echo "next: scripts/build_agent.sh $PC <out-dir>$AGENT_FLAGS"

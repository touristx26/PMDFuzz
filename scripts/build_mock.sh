#!/usr/bin/env bash
# Build pmdfuzz-mock, the no-hardware backend, and the DPDK build it needs.
#
#   scripts/build_mock.sh <dpdk-src-dir> <hinic3-repo-dir> <build-dir> [--asan] [--cov]
#
#   <dpdk-src-dir>     unpacked DPDK 24.11 source. It is modified in place: the
#                      driver is copied into drivers/net/hinic3 (by the
#                      repository's own install.sh) and one cflag line is
#                      added to the driver's meson.build.
#   <hinic3-repo-dir>  clone of the hinic3 PMD repository. install.sh is run
#                      as shipped and never modified.
#   <build-dir>        meson build directory to create or reuse.
#   --asan / --cov     build DPDK and the harness with ASan+UBSan / with
#                      trace-pc-guard coverage.
#
# What it does, mirroring install_ut.sh and test/meson.build of the driver
# repository:
#
#   1. install.sh <dpdk> install -f      the driver, without the git
#                                        bookkeeping the plain mode does
#   2. -fno-inline for the driver        so static functions survive for
#                                        objcopy (install_ut.sh:43-44)
#   3. meson setup, static libraries     --wrap only works when the driver is
#                                        linked statically (test/meson.build:4-7)
#   4. ninja, objcopy --globalize-symbol the five static symbols the unit
#                                        tests expose (install_ut.sh:50-77),
#                                        then re-archive
#   5. make mock                         agent/mock/sources.mk compiles the
#                                        harness and test_hinic3_mock.c and
#                                        links them with the --wrap flags
#
# Nothing here has been run on a DPDK host yet: see docs/MOCK_DESIGN.md,
# "What is not verified".
set -euo pipefail

usage() {
	echo "usage: $0 <dpdk-src-dir> <hinic3-repo-dir> <build-dir> [--asan] [--cov]" >&2
	exit 2
}

die() {
	echo "build_mock: $*" >&2
	exit 1
}

step() {
	echo
	echo "== $*"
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
[ -f "$HINIC3/test/test_hinic3_mock.c" ] || die "no test/test_hinic3_mock.c in $HINIC3"
for tool in meson ninja objcopy nm pkg-config make python3; do
	command -v "$tool" >/dev/null 2>&1 || die "$tool is not installed"
done

ROOT=$(cd "$(dirname "$0")/.." && pwd)
DPDK_SRC=$(cd "$DPDK_SRC" && pwd)
HINIC3=$(cd "$HINIC3" && pwd)
mkdir -p "$BUILD"
BUILD=$(cd "$BUILD" && pwd)
[ "$BUILD" != "$DPDK_SRC" ] || die "the build directory must not be the DPDK source directory"
[ "$BUILD" != "$HINIC3" ] || die "the build directory must not be the hinic3 repository"
OUT=${OUT:-$BUILD/agent}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

# ---- 1. the driver -----------------------------------------------------------
step "installing the hinic3 PMD into $DPDK_SRC (install.sh install -f)"
# -f skips the git init / stash / commit the plain mode performs in the DPDK
# tree; the copy and the meson registration are the same.
bash "$HINIC3/install.sh" "$DPDK_SRC" install -f

DRIVER_MESON="$DPDK_SRC/drivers/net/hinic3/meson.build"
[ -f "$DRIVER_MESON" ] || die "install.sh did not create $DRIVER_MESON"

# ---- 2. keep the static functions ---------------------------------------------
step "adding -fno-inline to $DRIVER_MESON"
if grep -q "fno-inline" "$DRIVER_MESON"; then
	echo "already present"
else
	# install_ut.sh:44 inserts the same line after the stack-protector cflag.
	if grep -q "cflags += \['-fstack-protector-strong'\]" "$DRIVER_MESON"; then
		sed -i "/cflags += \['-fstack-protector-strong'\]/a cflags += ['-fno-inline']" \
			"$DRIVER_MESON"
	else
		echo "cflags += ['-fno-inline']" >>"$DRIVER_MESON"
	fi
	grep -n "fno-inline" "$DRIVER_MESON"
fi

# ---- 3. meson ------------------------------------------------------------------
step "meson setup $BUILD (static libraries)"
MESON_ARGS=(
	-Ddisable_drivers=true
	-Denable_drivers=mempool/ring,net/hns3,net/hinic3
	-Ddefault_library=static
)
FLAVOUR="static"
if [ "$ASAN" = 1 ] || [ "$COV" = 1 ]; then
	FLAVOUR="static asan=$ASAN cov=$COV"
	MESON_ARGS+=(-Dbuildtype=debugoptimized -Db_lundef=false)
	# frame pointers keep sanitizer and coverage reports readable
	EXTRA_C="-fno-omit-frame-pointer"
	if [ "$ASAN" = 1 ]; then
		MESON_ARGS+=(-Db_sanitize=address,undefined)
	fi
	if [ "$COV" = 1 ]; then
		# the harness provides __sanitizer_cov_trace_pc_guard*
		EXTRA_C="$EXTRA_C -fsanitize-coverage=trace-pc-guard"
	fi
	MESON_ARGS+=("-Dc_args=$EXTRA_C")
else
	MESON_ARGS+=(-Dbuildtype=release)
fi

MARKER="$BUILD/.pmdfuzz-mock-flavour"
if [ -f "$MARKER" ] && [ "$(cat "$MARKER")" != "$FLAVOUR" ] &&
	[ -d "$BUILD/meson-private" ]; then
	echo "flavour changed, removing $BUILD"
	rm -rf "$BUILD"
	mkdir -p "$BUILD"
fi

if [ -d "$BUILD/meson-private" ]; then
	meson setup --reconfigure "$BUILD" "$DPDK_SRC" "${MESON_ARGS[@]}"
else
	meson setup "$BUILD" "$DPDK_SRC" "${MESON_ARGS[@]}"
fi
printf '%s' "$FLAVOUR" >"$MARKER"

# ---- 4. build, globalize, re-archive -------------------------------------------
step "ninja -C $BUILD"
ninja -C "$BUILD"

step "globalizing the driver's static symbols with objcopy"
OBJ=$(find "$BUILD/drivers" -name '*hinic3_pmd_ethdev*.o' 2>/dev/null | head -1)
[ -n "$OBJ" ] || die "hinic3_pmd_ethdev object not found under $BUILD/drivers"
echo "object: $OBJ"
SYMBOLS="hinic3_pmd_ops hinic3_pmd_vf_ops hinic3_xstats_calc_num hinic3_find_vlan_filter hinic3_store_vlan_filter"
GLOBALIZE=()
for sym in $SYMBOLS; do
	# only the symbols that really are in the object: objcopy warns about
	# the others, and a missing hinic3_pmd_ops is a link error later
	if nm "$OBJ" 2>/dev/null | grep -q -E " [tTdDrRbB] $sym\$"; then
		GLOBALIZE+=("--globalize-symbol=$sym")
	else
		echo "note: $sym is not in the object, skipped"
	fi
done
[ ${#GLOBALIZE[@]} -gt 0 ] || die "none of the symbols to globalize was found in $OBJ"
REF=$(mktemp)
touch -r "$OBJ" "$REF"
objcopy "${GLOBALIZE[@]}" "$OBJ"
# the original mtime back, so ninja does not recompile the object
touch -r "$REF" "$OBJ"
rm -f "$REF"

step "re-archiving the driver"
rm -f "$BUILD/drivers/libtmp_rte_net_hinic3.a" "$BUILD/drivers/librte_net_hinic3.a"
if [ -f "$BUILD/.ninja_log" ]; then
	sed -i '/libtmp_rte_net_hinic3\.a$/d; /librte_net_hinic3\.a$/d' "$BUILD/.ninja_log"
fi
ninja -C "$BUILD"
[ -f "$BUILD/drivers/librte_net_hinic3.a" ] || die "librte_net_hinic3.a was not produced"

# ---- 5. the harness -------------------------------------------------------------
step "checking MOCK_WRAP_SYMS against test_hinic3_mock.c"
DEFINED=$(grep -o '__wrap_[a-z_0-9]*' "$HINIC3/test/test_hinic3_mock.c" |
	sed 's/__wrap_//' | sort -u)
LISTED=$(sed -n '/^MOCK_WRAP_SYMS := /,/^$/p' "$ROOT/agent/mock/sources.mk" |
	tr ' \\\n\t' '\n\n\n\n' | grep -E '^[a-z_0-9]+$' | sort -u)
if [ "$DEFINED" != "$LISTED" ]; then
	echo "warning: agent/mock/sources.mk does not list the same symbols as"
	echo "         test_hinic3_mock.c defines __wrap_* for:"
	diff <(echo "$DEFINED") <(echo "$LISTED") || true
else
	echo "$(echo "$DEFINED" | wc -l) symbols, in sync"
fi

step "make mock (OUT=$OUT)"
PC="$BUILD/pkgconfig"
[ -f "$PC/libdpdk.pc" ] || die "meson did not produce $PC/libdpdk.pc"
# The static link needs the system libraries that only --static reports.
DPDK_LIBS=$(PKG_CONFIG_PATH="$PC" pkg-config --static --libs libdpdk)
MAKE_ARGS=(
	"DPDK_PKGCONFIG_DIR=$PC"
	"DPDK_SRC=$DPDK_SRC"
	"HINIC3_REPO=$HINIC3"
	"OUT=$OUT"
	"DPDK_LIBS=$DPDK_LIBS"
)
[ "$ASAN" = 1 ] && MAKE_ARGS+=("SANITIZE=1")
[ "$COV" = 1 ] && MAKE_ARGS+=("COVERAGE=1")
make -C "$ROOT" mock "${MAKE_ARGS[@]}"

[ -x "$OUT/pmdfuzz-mock" ] || die "pmdfuzz-mock was not produced"
echo
echo "built: $OUT/pmdfuzz-mock"
echo "DPDK_PKGCONFIG_DIR=$PC"
echo "the supervisor needs this path as the worker binary of a build whose"
echo "sessions are opened with FZ_OPEN_F_MOCK"

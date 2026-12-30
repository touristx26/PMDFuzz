# PMDFuzz agent build.
#
#   make supervisor     pmdfuzz-supervisor        no DPDK needed
#   make worker         pmdfuzz-worker            needs a DPDK build with hinic3
#   make mock           pmdfuzz-mock              needs the DPDK build that
#                                                 scripts/build_mock.sh makes
#   make all            supervisor + worker
#   make clean
#
# Variables (override on the command line or in the environment):
#   DPDK_DIR             DPDK tree                  (default /opt/dpdk)
#   DPDK_PKGCONFIG_DIR   directory with libdpdk.pc  (default $(DPDK_DIR)/build/pkgconfig)
#   OUT                  output directory           (default build)
#   CC CFLAGS LDFLAGS
#   SANITIZE=1           -fsanitize=address,undefined (use with an ASan DPDK build)
#   COVERAGE=1           -fsanitize-coverage=trace-pc-guard (use with a coverage DPDK build)
#
# agent/worker/sources.mk and agent/mock/sources.mk define WORKER_SRCS, MOCK_SRCS
# and the optional WORKER_CFLAGS, WORKER_LDFLAGS, MOCK_CFLAGS, MOCK_LDFLAGS.

CC ?= cc
DPDK_DIR ?= /opt/dpdk
DPDK_PKGCONFIG_DIR ?= $(DPDK_DIR)/build/pkgconfig
OUT ?= build
CFLAGS ?= -O2 -g

WARNINGS := -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare
CPPFLAGS += -D_GNU_SOURCE -Iproto -Iagent/include
ALL_CFLAGS = $(CFLAGS) $(WARNINGS) -std=gnu11
ALL_LDFLAGS = $(LDFLAGS)
SUP_LDLIBS ?= -lrt

ifeq ($(SANITIZE),1)
ALL_CFLAGS += -fsanitize=address,undefined -fno-omit-frame-pointer -DFZ_SANITIZE
ALL_LDFLAGS += -fsanitize=address,undefined
endif
ifeq ($(COVERAGE),1)
ALL_CFLAGS += -fsanitize-coverage=trace-pc-guard -DFZ_COVERAGE
endif

COMMON_SRCS := $(wildcard agent/common/*.c)
SUP_SRCS := $(wildcard agent/supervisor/*.c)

-include agent/worker/sources.mk
-include agent/mock/sources.mk

DPDK_CFLAGS := $(shell PKG_CONFIG_PATH=$(DPDK_PKGCONFIG_DIR) pkg-config --cflags libdpdk 2>/dev/null)
DPDK_LIBS := $(shell PKG_CONFIG_PATH=$(DPDK_PKGCONFIG_DIR) pkg-config --libs libdpdk 2>/dev/null)

SUP_OBJS := $(patsubst %.c,$(OUT)/obj/supervisor/%.o,$(SUP_SRCS) $(COMMON_SRCS))
WORKER_OBJS := $(patsubst %.c,$(OUT)/obj/worker/%.o,$(WORKER_SRCS) $(COMMON_SRCS))
MOCK_OBJS := $(patsubst %.c,$(OUT)/obj/mock/%.o,$(MOCK_SRCS) $(COMMON_SRCS))

.PHONY: all supervisor worker mock clean check-dpdk

all: supervisor worker

supervisor: $(OUT)/pmdfuzz-supervisor
worker: $(OUT)/pmdfuzz-worker
mock: $(OUT)/pmdfuzz-mock

check-dpdk:
	@test -n "$(strip $(DPDK_CFLAGS))" || { \
		echo "libdpdk.pc not found in $(DPDK_PKGCONFIG_DIR)"; \
		echo "build DPDK first (scripts/build_dpdk.sh) or set DPDK_PKGCONFIG_DIR"; \
		exit 1; }

$(OUT)/obj/supervisor/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(ALL_CFLAGS) -Iagent/supervisor -MMD -MP -c -o $@ $<

$(OUT)/obj/worker/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(ALL_CFLAGS) $(DPDK_CFLAGS) $(WORKER_CFLAGS) -Iagent/worker -MMD -MP -c -o $@ $<

$(OUT)/obj/mock/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(ALL_CFLAGS) $(DPDK_CFLAGS) $(MOCK_CFLAGS) -Iagent/mock -MMD -MP -c -o $@ $<

$(OUT)/pmdfuzz-supervisor: $(SUP_OBJS)
	$(CC) $(ALL_LDFLAGS) -o $@ $^ $(SUP_LDLIBS)

$(OUT)/pmdfuzz-worker: $(WORKER_OBJS) | check-dpdk
	@test -n "$(strip $(WORKER_SRCS))" || { echo "agent/worker/sources.mk is missing"; exit 1; }
	$(CC) $(ALL_LDFLAGS) -o $@ $^ $(WORKER_LDFLAGS) $(DPDK_LIBS)

$(OUT)/pmdfuzz-mock: $(MOCK_OBJS) | check-dpdk
	@test -n "$(strip $(MOCK_SRCS))" || { echo "agent/mock/sources.mk is missing"; exit 1; }
	$(CC) $(ALL_LDFLAGS) -o $@ $^ $(MOCK_LDFLAGS) $(DPDK_LIBS)

clean:
	rm -rf $(OUT)

-include $(SUP_OBJS:.o=.d) $(WORKER_OBJS:.o=.d) $(MOCK_OBJS:.o=.d)

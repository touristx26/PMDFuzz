# Sources and flags of pmdfuzz-mock, the no-hardware backend.
#
# The top-level Makefile includes this file and builds
#
#   $(OUT)/pmdfuzz-mock: $(MOCK_SRCS) $(COMMON_SRCS)
#       $(CC) ... $(DPDK_CFLAGS) $(MOCK_CFLAGS) -Iagent/mock -c
#       $(CC) ... -o $@ $^ $(MOCK_LDFLAGS) $(DPDK_LIBS)
#
# The DPDK build it needs is the one scripts/build_mock.sh makes: a static
# build (default_library=static) with the hinic3 PMD installed, and with the
# driver's static symbols globalized. scripts/build_mock.sh runs this Makefile
# with the right variables; by hand:
#
#   make mock DPDK_PKGCONFIG_DIR=<build>/pkgconfig DPDK_SRC=<dpdk-src-dir> \
#             HINIC3_REPO=<hinic3-repo-dir> OUT=<out-dir> \
#             DPDK_LIBS="$(PKG_CONFIG_PATH=<build>/pkgconfig pkg-config --static --libs libdpdk)"
#
# Variables (all overridable):
#   DPDK_PKGCONFIG_DIR  directory with libdpdk.pc            (from the Makefile)
#   DPDK_SRC            DPDK source tree the build belongs to
#   HINIC3_REPO         clone of the hinic3 PMD repository (test/test_hinic3_mock.c)

# Where the driver was installed. The build directory knows its source tree;
# the prefix in libdpdk.pc is the fallback.
DPDK_SRC ?= $(shell python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['source_dir'])" \
	"$(DPDK_PKGCONFIG_DIR)/../meson-info/intro-projectinfo.json" 2>/dev/null)
ifeq ($(strip $(DPDK_SRC)),)
DPDK_SRC := $(shell sed -n 's/^prefix=//p' "$(DPDK_PKGCONFIG_DIR)/libdpdk.pc" 2>/dev/null)
endif

HINIC3_REPO ?= $(abspath $(CURDIR)/../dpdk-hinic3_master)
HINIC3_REPO_ABS := $(abspath $(HINIC3_REPO))
DPDK_DRIVER_DIR := $(DPDK_SRC)/drivers/net/hinic3

MOCK_SRCS := \
	agent/mock/fz_mock_main.c \
	agent/mock/fz_mock_dev.c \
	agent/mock/fz_mock_mbuf.c \
	agent/mock/fz_mock_tx.c \
	agent/mock/fz_mock_rx.c \
	agent/mock/fz_mock_ops.c \
	agent/mock/fz_mock_cov.c \
	$(HINIC3_REPO_ABS)/test/test_hinic3_mock.c

# The harness includes the driver's private headers, so it needs the driver's
# include path and the vendor test directory. The macros the driver is built
# with (-DDPDK_24_11 ..., -DHW_CONVERT_ENDIAN) are set in agent/mock/fz_mock.h
# itself, from RTE_VERSION.
MOCK_CFLAGS := \
	-I$(DPDK_DRIVER_DIR) \
	-I$(DPDK_DRIVER_DIR)/base \
	-I$(DPDK_SRC)/lib/ethdev \
	-I$(HINIC3_REPO_ABS)/test \
	-DALLOW_EXPERIMENTAL_API

# The hardware functions test/test_hinic3_mock.c replaces. The list is the set
# of __wrap_* definitions in that file (50 of them); the driver's calls to
# these names are redirected to the mock at link time, which only works when
# the driver is linked statically into the binary.
MOCK_WRAP_SYMS := \
	hinic3_get_bifur_enable hinic3_bifur_is_shared_dev l2nic_msg_to_mgmt_sync \
	hinic3_add_tcam_rule hinic3_del_tcam_rule hinic3_alloc_tcam_block \
	hinic3_free_tcam_block hinic3_set_fdir_tcam_rule_filter hinic3_flush_tcam_rule \
	hinic3_mgmt_get_rss_id hinic3_fdir_cfg_sec_tcam hinic3_fdir_alloc_sec_tcam_block \
	hinic3_fdir_sec_tcam_block_free hinic3_fdir_add_sec_tcam_rule \
	hinic3_fdir_del_sec_tcam_rule hinic3_fdir_set_fdir_sec_tcam_rule_filter \
	hinic3_update_rss_config hinic3_cmdq_set_rss_queue_type hinic3_global_func_id \
	hinic3_mgmt_cfg_qgrp_id hinic3_rss_template_alloc hinic3_rss_template_free \
	hinic3_rss_get_indir_tbl hinic3_rss_set_indir_tbl hinic3_rss_set_indir_tbl_qpool \
	hinic3_rss_queue_set_indir_tbl hinic3_rss_cfg hinic3_flow_query_fdir_filter \
	tcam_translate_key_y_local tcam_translate_key_x_local tcam_key_calculate_local \
	tcam_key_calculate hinic3_add_vlan hinic3_del_vlan hinic3_set_port_mtu \
	hinic3_set_rx_mode hinic3_func_type hinic3_physical_port_id \
	hinic3_msg_to_mgmt_sync hinic3_mbox_to_pf hinic3_bifur_get_default_mac \
	hinic3_set_link_status_follow hinic3_set_tm_hierarchy_do_commit \
	hinic3_set_tm_config_tc_rate hinic3_set_qos_port_trust hinic3_update_mac \
	hinic3_set_mac hinic3_del_mac hinic3_set_vlan_fliter hinic3_set_rx_vlan_offload

# The driver archive, with the globalized symbols, and the wrap flags. It has
# to come before the DPDK libraries (DPDK_LIBS); pass the --static pkg-config
# output as DPDK_LIBS, the plain --libs output lacks the system libraries a
# static DPDK needs.
MOCK_LDFLAGS := \
	-L$(dir $(DPDK_PKGCONFIG_DIR))drivers -lrte_net_hinic3 \
	$(addprefix -Wl,--wrap=,$(MOCK_WRAP_SYMS))

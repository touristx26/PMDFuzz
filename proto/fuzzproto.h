/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * PMDFuzz wire protocol, version 1.
 *
 * This header is the single source of truth for the byte layout shared by
 * the C agent (agent/) and the Python console (pmdfuzz/proto.py). The Python
 * codec mirrors every struct below with struct.Struct and the unit tests
 * cross-check the sizes against the FZ_ASSERT_SIZE lines.
 *
 * Rules:
 *   - little endian on the wire, no implicit padding (every struct is packed
 *     and padded explicitly), 64-bit aligned
 *   - frames are: struct fz_frame_hdr followed by `len` payload bytes
 *   - variable-length parts are arrays of fixed structs or {len, bytes} blobs
 */
#ifndef FZ_PROTO_H
#define FZ_PROTO_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FZ_MAGIC            0x5A464D50u  /* "PMFZ" */
#define FZ_PROTO_VERSION    1
#define FZ_MAX_FRAME        (32u * 1024u * 1024u)
#define FZ_MAX_SEGS         64
#define FZ_MAX_DYN          8
#define FZ_MAX_PKTS         1024
#define FZ_MAX_OPS          256
#define FZ_COV_MAP_SIZE     65536u
#define FZ_COV_MAX_IDS      4096u
#define FZ_TAG_LEN          16
#define FZ_TAG_MAGIC        0x47545A46u  /* "FZTG" */
#define FZ_NO_TAG_OFF       0xFFFFu      /* tag_off / data_off: "not set" */
#define FZ_NO_DATA_LEN      0xFFFFu

#if defined(__GNUC__) || defined(__clang__)
#define FZ_WIRE __attribute__((packed))
#else
#define FZ_WIRE
#endif

#define FZ_ASSERT_SIZE(st, n) \
	_Static_assert(sizeof(struct st) == (n), #st " must be " #n " bytes")

/* ------------------------------------------------------------------ */
/* Framing                                                             */
/* ------------------------------------------------------------------ */

struct FZ_WIRE fz_frame_hdr {
	uint32_t magic;    /* FZ_MAGIC */
	uint16_t version;  /* FZ_PROTO_VERSION */
	uint16_t type;     /* enum fz_msg_type */
	uint32_t len;      /* payload bytes following this header */
	uint32_t seq;      /* request id; replies echo it; 0 = unsolicited */
};
FZ_ASSERT_SIZE(fz_frame_hdr, 16);

enum fz_msg_type {
	FZ_MSG_NONE = 0,

	/* host session: console <-> supervisor */
	FZ_MSG_HOST_HELLO = 1,     /* c->s: struct fz_host_hello */
	FZ_MSG_HOST_INFO = 2,      /* s->c: JSON text */
	FZ_MSG_LIST_PCI = 3,       /* c->s: empty */
	FZ_MSG_PCI_LIST = 4,       /* s->c: array of struct fz_pci_dev */
	FZ_MSG_RECOVER = 5,        /* c->s: struct fz_recover_req */
	FZ_MSG_RECOVER_ACK = 6,    /* s->c: struct fz_recover_ack */
	FZ_MSG_HOST_LOG = 7,       /* s->c: text */
	FZ_MSG_HOST_BYE = 8,       /* c->s: empty; supervisor exits */

	/* worker session: console <-> supervisor <-> worker */
	FZ_MSG_OPEN = 10,          /* c->s: struct fz_open_req */
	FZ_MSG_OPEN_ACK = 11,      /* s->c: struct fz_open_ack */
	FZ_MSG_CLOSE = 12,         /* c->s: empty */
	FZ_MSG_HELLO = 13,         /* c->w: struct fz_hello */
	FZ_MSG_HELLO_ACK = 14,     /* w->c: struct fz_worker_info + tables */
	FZ_MSG_PING = 15,          /* either way: empty */
	FZ_MSG_PONG = 16,
	FZ_MSG_CONFIGURE = 17,     /* c->w: struct fz_port_cfg */
	FZ_MSG_CONFIGURE_ACK = 18, /* w->c: struct fz_configure_ack [+ xstats] */
	FZ_MSG_CASE_BATCH = 19,    /* c->w: struct fz_batch_hdr + cases */
	FZ_MSG_CASE_RESULT = 20,   /* w->c: struct fz_case_result + parts */
	FZ_MSG_BATCH_DONE = 21,    /* w->c: struct fz_batch_done */
	FZ_MSG_EVENT = 22,         /* w/s->c: struct fz_event + text */
	FZ_MSG_COV_SYNC = 23,      /* c->w: bitmap (cov_map_size bytes) */
	FZ_MSG_COV_SYNC_ACK = 24,  /* w->c: empty */
	FZ_MSG_COV_GET = 25,       /* c->w: empty */
	FZ_MSG_COV_DATA = 26,      /* w->c: bitmap (cov_map_size bytes) */
};

/* ------------------------------------------------------------------ */
/* Host session                                                        */
/* ------------------------------------------------------------------ */

struct FZ_WIRE fz_host_hello {
	uint32_t version;   /* FZ_PROTO_VERSION */
	uint32_t flags;
};
FZ_ASSERT_SIZE(fz_host_hello, 8);

/* FZ_MSG_HOST_INFO payload is UTF-8 JSON:
 *   {"hostname": "...", "kernel": "...", "hugepages_free": N,
 *    "builds": [{"id": "rel", "worker": "/path/pmdfuzz-worker",
 *                "dpdk_version": "24.11.7", "flags": N}], "numa_nodes": N}
 */

struct FZ_WIRE fz_pci_dev {
	char     bdf[16];               /* "0000:3b:00.0" */
	uint16_t vendor_id;
	uint16_t device_id;
	uint16_t subsystem_vendor_id;
	uint16_t subsystem_device_id;
	uint8_t  numa_node;
	uint8_t  is_huawei;             /* vendor 0x19e5 */
	uint8_t  dpdk_bound;            /* bound to vfio-pci / uio_pci_generic */
	uint8_t  has_netdev;            /* a kernel netdev exists for it */
	char     driver[16];            /* bound kernel driver, "" if none */
	char     netdev[16];            /* kernel netdev name, "" if none */
	uint8_t  mac[6];
	uint8_t  link_up;
	uint8_t  pad0;
	uint32_t speed_mbps;
	char     iommu_group[16];       /* "" if none */
	char     reserved[8];           /* reserved[0]: FZ_PCIDEV_F_* */
};
FZ_ASSERT_SIZE(fz_pci_dev, 96);

/* fz_pci_dev.reserved[0]: side channels that select the hinic3 PMD's mode */
#define FZ_PCIDEV_F_NIC_CDEV   0x1  /* /sys/class/nic_cdev/nic_cdev!<BDF> exists */
#define FZ_PCIDEV_F_BIFUR_CDEV 0x2  /* /sys/class/bifur_cdev/bifur_cdev!<BDF> exists */

enum fz_recover_level {
	FZ_RECOVER_NONE = 0,     /* nothing; just report */
	FZ_RECOVER_RESTART = 1,  /* restart the worker process */
	FZ_RECOVER_FLR = 2,      /* PCI function-level reset, then restart */
	FZ_RECOVER_REBIND = 3,   /* unbind + bind the driver, then restart */
};

struct FZ_WIRE fz_recover_req {
	char     bdf[16];
	uint32_t level;          /* enum fz_recover_level */
	uint32_t session_id;     /* 0 = not tied to a session */
};
FZ_ASSERT_SIZE(fz_recover_req, 24);

struct FZ_WIRE fz_recover_ack {
	uint32_t status;         /* 0 = ok */
	uint32_t level_done;     /* highest level that succeeded */
	char     message[232];
};
FZ_ASSERT_SIZE(fz_recover_ack, 240);

/* ------------------------------------------------------------------ */
/* Worker session: open / hello                                        */
/* ------------------------------------------------------------------ */

#define FZ_OPEN_F_AUTO_RESTART 0x1  /* respawn the worker after crash/hang */
#define FZ_OPEN_F_NO_HUGE      0x2  /* EAL --no-huge (sanitizer-friendly) */
#define FZ_OPEN_F_NO_PCI       0x4  /* EAL --no-pci (virtual ports only) */
#define FZ_OPEN_F_VDEV         0x8  /* port is a virtual device: see eal_extra */
#define FZ_OPEN_F_MOCK         0x10 /* no-hardware backend; port_bdf is a label */

struct FZ_WIRE fz_open_req {
	uint32_t flags;            /* FZ_OPEN_F_* */
	uint32_t watchdog_ms;      /* no progress for this long => hang; 0 = off */
	uint32_t lcore;            /* lcore for the worker; 0 = pick */
	uint32_t mempool_mbufs;    /* 0 = default */
	uint32_t mempool_cache;    /* 0 = default */
	uint16_t data_room_size;   /* 0 = default */
	uint16_t priv_size;
	char     port_bdf[16];
	char     build_id[64];     /* which build from HOST_INFO */
	char     eal_extra[256];   /* extra EAL arguments, space separated */
};
FZ_ASSERT_SIZE(fz_open_req, 360);

struct FZ_WIRE fz_open_ack {
	uint32_t status;           /* 0 = ok */
	uint32_t session_id;
	uint32_t epoch;            /* bumped on every worker (re)start */
	uint32_t worker_pid;
	char     message[144];
};
FZ_ASSERT_SIZE(fz_open_ack, 160);

#define FZ_HELLO_F_WANT_COV 0x1

struct FZ_WIRE fz_hello {
	uint32_t flags;
	uint32_t reserved;
	uint64_t tag_key;          /* shared by every worker in a link group */
};
FZ_ASSERT_SIZE(fz_hello, 16);

/* build_flags in fz_worker_info */
#define FZ_BUILD_ASAN          0x1
#define FZ_BUILD_UBSAN         0x2
#define FZ_BUILD_COV           0x4   /* trace-pc-guard instrumentation */
#define FZ_BUILD_MBUF_DEBUG    0x8   /* RTE_LIBRTE_MBUF_DEBUG */
#define FZ_BUILD_MEMPOOL_DEBUG 0x10  /* RTE_LIBRTE_MEMPOOL_DEBUG */
#define FZ_BUILD_POISON        0x20  /* ASan manual poisoning available */

/* flags in fz_worker_info */
#define FZ_WF_HAS_COV          0x1
#define FZ_WF_HAS_INDIRECT     0x2   /* worker can build indirect mbufs */
#define FZ_WF_HAS_EXTBUF       0x4   /* worker can build extbuf mbufs */
#define FZ_WF_HAS_CLONE        0x8
#define FZ_WF_HAS_CANARY       0x10
#define FZ_WF_HAS_LOG_CAPTURE  0x20  /* PMD log lines are captured per case */
#define FZ_WF_HAS_FLOW         0x40  /* FZ_OP_FLOW_* implemented */
#define FZ_WF_MOCK             0x80  /* backend simulates the device in memory */
#define FZ_WF_HAS_INJECT       0x100 /* FZ_ROLE_INJECT implemented */

struct FZ_WIRE fz_worker_info {
	uint32_t dpdk_version;     /* RTE_VERSION (numeric) */
	uint32_t build_flags;      /* FZ_BUILD_* */
	uint32_t flags;            /* FZ_WF_* */
	uint32_t cov_map_size;     /* 0 = no coverage */
	uint32_t max_rx_queues;
	uint32_t max_tx_queues;
	uint32_t min_rx_desc;
	uint32_t max_rx_desc;
	uint32_t min_tx_desc;
	uint32_t max_tx_desc;
	uint32_t max_mtu;
	uint32_t min_mtu;
	uint32_t max_lro_pkt_size;
	uint32_t rx_burst_max;     /* 0 = unknown */
	uint32_t tx_burst_max;     /* 0 = unknown */
	uint32_t reta_size;
	uint32_t n_ptypes;         /* entries used in ptypes[] */
	uint32_t n_flags;          /* struct fz_kv_u64 entries that follow */
	uint32_t n_xstats;         /* struct fz_xstat_name entries follow the flags */
	uint32_t port_id;
	uint32_t mempool_mbufs;
	uint32_t mempool_cache;
	uint32_t data_room_size;
	uint32_t priv_size;
	uint32_t headroom;
	uint32_t reserved0;
	uint64_t rx_offload_capa;  /* RTE_ETH_RX_OFFLOAD_* */
	uint64_t tx_offload_capa;  /* RTE_ETH_TX_OFFLOAD_* */
	uint64_t rss_offload_capa; /* RTE_ETH_RSS_* */
	uint64_t tag_key;          /* echo of fz_hello.tag_key */
	char     dpdk_version_str[32];
	char     pmd_name[32];     /* dev_info.driver_name */
	char     bdf[16];
	char     git_hash[48];     /* DPDK tree commit, "" if unknown */
	uint8_t  mac[6];
	uint16_t reserved1;
	uint32_t ptypes[32];       /* RTE_PTYPE_* */
};
FZ_ASSERT_SIZE(fz_worker_info, 400);

/* name -> value table (offload flags, mbuf flags, RSS types, VLAN flags ...) */
struct FZ_WIRE fz_kv_u64 {
	uint64_t value;
	char     name[56];
};
FZ_ASSERT_SIZE(fz_kv_u64, 64);

struct FZ_WIRE fz_xstat_name {
	uint32_t id;
	char     name[60];
};
FZ_ASSERT_SIZE(fz_xstat_name, 64);

/* ------------------------------------------------------------------ */
/* Port configuration                                                  */
/* ------------------------------------------------------------------ */

#define FZ_CFG_F_FORCE       0x1  /* reconfigure even if identical */
#define FZ_CFG_F_NEW_POOL    0x2  /* recreate the mbuf pool */
/* adv_flags: which rte_eth_rx_adv_conf / rte_eth_tx_adv_conf members to set */
#define FZ_ADV_F_RX_RSS      0x1
#define FZ_ADV_F_RX_SCTP_CKSUM 0x2
#define FZ_ADV_F_TX_QINQ     0x4

struct FZ_WIRE fz_port_cfg {
	uint32_t flags;            /* FZ_CFG_F_* */
	uint32_t mtu;
	uint64_t rx_offloads;      /* RTE_ETH_RX_OFFLOAD_* */
	uint64_t tx_offloads;      /* RTE_ETH_TX_OFFLOAD_* */
	uint16_t nb_rx_q;
	uint16_t nb_tx_q;
	uint16_t nb_rx_desc;
	uint16_t nb_tx_desc;
	uint16_t rx_free_thresh;
	uint16_t tx_free_thresh;
	uint16_t tx_rs_thresh;
	uint16_t reserved0;        /* was vlan_flags: on 24.11+ VLAN strip /
	                            * filter / extend are rx_offloads bits */
	uint16_t lpbk_mode;        /* rte_eth_conf.lpbk_mode, PMD specific */
	uint16_t adv_flags;        /* FZ_ADV_F_* */
	uint16_t pvid;             /* ignored if the DPDK version lacks txmode.pvid */
	uint16_t inner_vlan_tpid;  /* ignored if the version lacks it */
	uint16_t rx_drop_en;       /* ignored if the version lacks it */
	uint16_t reserved;
	uint32_t rss_hf;           /* RTE_ETH_RSS_*, 0 = leave */
	uint32_t max_lro_pkt_size;
	uint32_t reserved2;
};
FZ_ASSERT_SIZE(fz_port_cfg, 64);

#define FZ_CFGACK_F_XSTATS 0x1  /* a fresh xstats name table follows */

struct FZ_WIRE fz_configure_ack {
	uint32_t status;           /* 0 = ok */
	int32_t  err;              /* rte_errno when status != 0 */
	uint32_t reconfigured;     /* 1 if the port was actually reconfigured */
	uint32_t flags;            /* FZ_CFGACK_F_* */
	uint32_t n_xstats;         /* struct fz_xstat_name entries that follow */
	uint32_t reserved;
	struct fz_port_cfg applied; /* what the port ended up with */
	char     message[80];
};
FZ_ASSERT_SIZE(fz_configure_ack, 168);

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

enum fz_role {
	FZ_ROLE_NONE = 0,   /* ops only, no packet work */
	FZ_ROLE_TX = 1,     /* build + transmit */
	FZ_ROLE_RX = 2,     /* receive window for tags in [tag_lo, tag_hi] */
	FZ_ROLE_TX_RX = 3,  /* transmit, then receive window (loopback) */
	FZ_ROLE_ECHO = 4,   /* receive window, then transmit what was received */
	FZ_ROLE_INJECT = 5, /* backend-specific hardware injection (mock RX):
	                     * write the case's hw descriptors, then run the
	                     * receive path */
};

/* fz_case_hdr.flags */
#define FZ_CASE_F_CAPTURE_FULL   0x1  /* include payload bytes in RX snapshots */
#define FZ_CASE_F_STOP_ON_ANOMALY 0x2 /* end the batch after this case on anomaly */
#define FZ_CASE_F_SKIP_COV       0x4  /* do not reset / report coverage */
#define FZ_CASE_F_NO_CANARY      0x8  /* skip headroom/tailroom canaries */
#define FZ_CASE_F_ECHO_SWAP_MAC  0x10 /* ECHO: swap Ethernet addresses */
#define FZ_CASE_F_NO_DRAIN       0x20 /* TX: do not wait for mbuf reclaim */
#define FZ_CASE_F_NO_SANITY      0x40 /* skip rte_mbuf_sanity_check */
#define FZ_CASE_F_KEEP_MBUFS     0x80 /* TX: do not free leftovers (leak test) */

/* fz_case_hdr.tx_flags */
#define FZ_TX_F_CLONE_SEND  0x1  /* send clones instead of the originals */
#define FZ_TX_F_NO_FREE     0x2  /* never free mbufs the PMD did not take */
#define FZ_TX_F_DUMMY_TAIL  0x4  /* append a dummy packet to force reclaim */

struct FZ_WIRE fz_tx_spec {
	uint16_t queue;
	uint16_t cycles;     /* send the packet list this many times */
	uint32_t gap_us;     /* pause between cycles */
	uint32_t drain_us;   /* max wait for the PMD to return all mbufs; 0 = default */
	uint32_t reserved;
};
FZ_ASSERT_SIZE(fz_tx_spec, 16);

struct FZ_WIRE fz_case_hdr {
	uint64_t case_id;
	uint64_t tag_lo;     /* RX/ECHO: lowest accepted tag case id */
	uint64_t tag_hi;     /* RX/ECHO: highest accepted tag case id */
	uint32_t flags;      /* FZ_CASE_F_* */
	uint32_t timeout_us; /* RX window length; TX: overall budget; 0 = default */
	uint32_t expect_pkts;/* RX: stop early after this many tagged packets; 0 = no */
	uint16_t role;       /* enum fz_role */
	uint16_t n_ops;
	uint16_t n_pkts;
	uint16_t tx_flags;   /* FZ_TX_F_* */
	struct fz_tx_spec tx;
	uint16_t n_hw;       /* struct fz_hw_desc entries that follow the packets */
	uint16_t hw_flags;   /* FZ_HW_F_* */
	struct fz_port_cfg cfg; /* applied before the case runs if it differs from
	                         * what the port currently has */
};
FZ_ASSERT_SIZE(fz_case_hdr, 128);

/* fz_case_hdr.hw_flags */
#define FZ_HW_F_VERBATIM 0x1  /* do not fix up owner / phase bits of injected
                               * descriptors: write the bytes exactly as given */

struct FZ_WIRE fz_batch_hdr {
	uint32_t n_cases;
	uint32_t flags;
	uint64_t first_case_id; /* informational */
};
FZ_ASSERT_SIZE(fz_batch_hdr, 16);

/* ---- control-plane and mbuf-library operations ---- */

enum fz_opcode {
	FZ_OP_NOP = 0,
	FZ_OP_DEV_START = 1,
	FZ_OP_DEV_STOP = 2,
	FZ_OP_DEV_RESET = 3,
	FZ_OP_MTU_SET = 4,             /* u32 mtu */
	FZ_OP_MAC_SET = 5,             /* u8 mac[6] */
	FZ_OP_MAC_ADD = 6,             /* u8 mac[6]; u32 pool (0xffffffff = max) */
	FZ_OP_MAC_REMOVE = 7,          /* u8 mac[6] */
	FZ_OP_VLAN_FILTER_SET = 8,     /* u16 vlan_id; u8 on */
	FZ_OP_VLAN_OFFLOAD_SET = 9,    /* u16 flags: RTE_ETH_VLAN_*_OFFLOAD bits */
	FZ_OP_VLAN_TPID_SET = 10,      /* u16 tpid; u8 inner */
	FZ_OP_RSS_RETA_UPDATE = 11,    /* u16 reta_size; u16 reta[reta_size] */
	FZ_OP_RSS_HASH_UPDATE = 12,    /* u64 rss_hf */
	FZ_OP_FLOW_VALIDATE = 13,      /* flow blob */
	FZ_OP_FLOW_CREATE = 14,        /* flow blob; returns u64 handle */
	FZ_OP_FLOW_DESTROY = 15,       /* u64 handle */
	FZ_OP_FLOW_FLUSH = 16,
	FZ_OP_FLOW_QUERY = 17,         /* u64 handle; u32 action_type */
	FZ_OP_UDP_TUNNEL_PORT_ADD = 18,/* u16 port; u8 proto */
	FZ_OP_UDP_TUNNEL_PORT_DEL = 19,/* u16 port; u8 proto */
	FZ_OP_PRIORITY_FLOW_CTRL_SET = 20, /* u8 priority; u8 tx; u16 pause_time */
	FZ_OP_EEPROM_READ = 22,        /* u32 offset; u32 length; returns bytes */
	FZ_OP_EEPROM_WRITE = 23,       /* u32 offset; bytes */
	FZ_OP_READ_CLOCK = 24,         /* returns u64 */
	FZ_OP_RX_BURST_MODE_GET = 25,  /* u16 queue; returns text */
	FZ_OP_TX_BURST_MODE_GET = 26,  /* u16 queue; returns text */
	FZ_OP_STATS_GET = 27,          /* returns text */
	FZ_OP_LINK_GET = 28,           /* returns u8 up; u32 speed; u8 duplex */
	FZ_OP_QUEUE_STATE = 29,        /* u8 dir (0 rx, 1 tx); u16 queue; returns u8 off */
	FZ_OP_HARDWARE_RESET = 30,     /* PMD-specific reset hook if any */

	/* mbuf library operations; handles are indices into the worker's
	 * scratch table of mbufs; a handle is valid until freed. */
	FZ_OP_MBUF_ALLOC = 40,         /* u32 n; returns u64 handle of the first */
	FZ_OP_MBUF_CLONE = 41,         /* u64 handle; u32 n; returns first new handle */
	FZ_OP_MBUF_ATTACH = 42,        /* u64 handle; u64 other */
	FZ_OP_MBUF_ATTACH_EXTBUF = 43, /* u64 handle; u32 size */
	FZ_OP_MBUF_FREE = 44,          /* u64 handle */
	FZ_OP_MBUF_FREE_SEG = 45,      /* u64 handle */
	FZ_OP_MBUF_READ = 46,          /* u64 handle; u32 off; u32 len; returns bytes */
	FZ_OP_MBUF_COPY = 47,          /* u64 handle; returns new handle */
	FZ_OP_MBUF_LINEARIZE = 48,     /* u64 handle */
	FZ_OP_MBUF_CONTIGUOUS = 49,    /* u64 handle; returns u8 */
	FZ_OP_MBUF_PREPEND = 50,       /* u64 handle; u16 len; returns u8 */
	FZ_OP_MBUF_APPEND = 51,        /* u64 handle; u16 len; returns u8 */
	FZ_OP_MBUF_ADJ = 52,           /* u64 handle; u16 len; returns u8 */
	FZ_OP_MBUF_TRIM = 53,          /* u64 handle; u16 len; returns u8 */
	FZ_OP_MBUF_SANITY = 54,        /* u64 handle; returns text on failure */
	FZ_OP_MBUF_DUMP = 55,          /* u64 handle; returns text */
	FZ_OP_MBUF_REALLOC = 56,       /* u64 handle; u16 size; ENOTSUP on 24.11 */
	FZ_OP_MBUF_CHAIN = 57,         /* u64 head; u64 tail */
	FZ_OP_MBUF_DYNFIELD_REGISTER = 58, /* u32 size; char name[]; returns u16 off */
	FZ_OP_MBUF_DYNFIELD_GET = 59,  /* u64 handle; u16 off; u8 size; returns u64 */
	FZ_OP_MBUF_DYNFIELD_SET = 60,  /* u64 handle; u16 off; u8 size; u64 value */
};

struct FZ_WIRE fz_op_hdr {
	uint16_t opcode;   /* enum fz_opcode */
	uint16_t flags;
	uint32_t arg_len;  /* argument bytes that follow */
};
FZ_ASSERT_SIZE(fz_op_hdr, 8);

struct FZ_WIRE fz_op_result {
	uint16_t opcode;
	uint16_t status;   /* 0 = ok, else errno-style code */
	uint32_t len;      /* result bytes that follow */
};
FZ_ASSERT_SIZE(fz_op_result, 8);

/* rte_flow blob carried by FZ_OP_FLOW_VALIDATE / FZ_OP_FLOW_CREATE */
struct FZ_WIRE fz_flow_hdr {
	uint32_t n_items;
	uint32_t n_actions;
	uint16_t group;
	uint16_t priority;
	uint8_t  ingress;
	uint8_t  egress;
	uint8_t  transfer;
	uint8_t  reserved;
};
FZ_ASSERT_SIZE(fz_flow_hdr, 16);

struct FZ_WIRE fz_flow_item {
	uint16_t type;     /* RTE_FLOW_ITEM_TYPE_* */
	uint16_t flags;
	uint32_t spec_len; /* raw struct bytes, may be 0 for "any" */
	uint32_t mask_len; /* raw struct bytes, may be 0 for "any" */
};
FZ_ASSERT_SIZE(fz_flow_item, 12);

struct FZ_WIRE fz_flow_action {
	uint16_t type;     /* RTE_FLOW_ACTION_TYPE_* */
	uint16_t flags;
	uint32_t conf_len; /* raw conf struct bytes, 0 when the action has none */
};
FZ_ASSERT_SIZE(fz_flow_action, 8);

/* ---- packets ---- */

enum fz_topology {
	FZ_TOPO_DIRECT = 0,    /* plain mbuf(s) */
	FZ_TOPO_CLONE = 1,     /* the chain is sent as clone(s) (refcnt > 1) */
	FZ_TOPO_INDIRECT = 2,  /* segments are indirect mbufs attached to a parent */
	FZ_TOPO_EXTBUF = 3,    /* segments use an external buffer with a free callback */
};

enum fz_seg_kind {
	FZ_SEG_DATA = 0,       /* payload bytes follow */
	FZ_SEG_EMPTY = 1,      /* zero-length segment, no payload */
};

/* fz_pkt_hdr.flags */
#define FZ_PKT_F_TAG      0x1  /* patch a tag at tag_off before sending */
#define FZ_PKT_F_NO_SANITY 0x2 /* do not sanity-check this chain */

/* fz_mbuf_meta.set_mask: fields whose value is forced instead of derived */
#define FZ_M_PKT_LEN   0x1
#define FZ_M_DATA_LEN  0x2
#define FZ_M_NB_SEGS   0x4
#define FZ_M_REFCNT    0x8
#define FZ_M_PORT      0x10
#define FZ_M_PRIV_SIZE 0x20
#define FZ_M_DATA_OFF  0x40
#define FZ_M_BUF_LEN   0x80
#define FZ_M_ALL       0xFFu

struct FZ_WIRE fz_mbuf_meta {
	uint64_t set_mask;       /* FZ_M_* */
	uint64_t ol_flags;       /* RTE_MBUF_F_* */
	uint64_t timestamp;
	uint64_t userdata;
	uint64_t userdata2;
	uint32_t packet_type;
	uint32_t rss;
	uint32_t fdir_lo;
	uint32_t fdir_hi;
	uint16_t l2_len;
	uint16_t l3_len;
	uint16_t l4_len;
	uint16_t tso_segsz;
	uint16_t outer_l2_len;
	uint16_t outer_l3_len;
	uint16_t vlan_tci;
	uint16_t vlan_tci_outer;
	uint32_t pkt_len;          /* struct rte_mbuf.pkt_len is 32 bits */
	uint16_t data_len;
	uint16_t nb_segs;
	uint16_t refcnt;
	uint16_t port;
	uint16_t priv_size;
	uint16_t data_off;
	uint16_t buf_len;
	uint32_t reserved;
	uint32_t reserved2;
	uint32_t reserved3;
	uint16_t reserved4;
};
FZ_ASSERT_SIZE(fz_mbuf_meta, 104);

struct FZ_WIRE fz_dynfield {
	uint16_t off;      /* offset in struct rte_mbuf */
	uint8_t  size;     /* 1, 2, 4 or 8 */
	uint8_t  reserved0;
	uint32_t reserved1;
	uint64_t value;
};
FZ_ASSERT_SIZE(fz_dynfield, 16);

struct FZ_WIRE fz_pkt_hdr {
	struct fz_mbuf_meta meta;
	uint16_t tag_off;      /* offset in the packet where the tag is patched */
	uint16_t repeat;       /* send this packet this many times (0 = once) */
	uint8_t  topology;     /* enum fz_topology */
	uint8_t  n_segs;
	uint8_t  n_dyn;        /* struct fz_dynfield entries that follow */
	uint8_t  flags;        /* FZ_PKT_F_* */
	uint32_t clone_count;  /* FZ_TOPO_CLONE: number of clones to send */
	uint32_t reserved[5];
};
FZ_ASSERT_SIZE(fz_pkt_hdr, 136);

struct FZ_WIRE fz_seg_hdr {
	uint32_t len;       /* payload bytes that follow */
	uint16_t data_off;  /* FZ_NO_TAG_OFF = pool headroom */
	uint16_t buf_len;   /* 0 = pool data room size */
	uint16_t data_len;  /* FZ_NO_DATA_LEN = len */
	uint8_t  kind;      /* enum fz_seg_kind */
	uint8_t  flags;
};
FZ_ASSERT_SIZE(fz_seg_hdr, 12);

/*
 * Hardware descriptors carried by a case. Only backends that inject into a
 * simulated or mocked device use them (FZ_ROLE_INJECT); a real NIC ignores
 * them. The bytes are opaque to the protocol: the console's backend model
 * knows the layout, the worker copies them into the device ring.
 */
enum fz_hw_kind {
	FZ_HW_CQE = 0,   /* one completion entry */
	FZ_HW_FILL = 1,  /* pattern to pre-fill receive buffers with */
	FZ_HW_RAW = 2,   /* backend-specific blob */
};

struct FZ_WIRE fz_hw_desc {
	uint32_t len;    /* bytes that follow */
	uint16_t kind;   /* enum fz_hw_kind */
	uint16_t flags;
};
FZ_ASSERT_SIZE(fz_hw_desc, 8);

/* the 16-byte tag patched at fz_pkt_hdr.tag_off */
struct FZ_WIRE fz_tag {
	uint32_t magic;     /* FZ_TAG_MAGIC ^ (uint32_t)tag_key */
	uint64_t case_id;
	uint32_t seq;       /* packet index inside the case */
};
FZ_ASSERT_SIZE(fz_tag, 16);

/* ---- results ---- */

enum fz_status {
	FZ_ST_OK = 0,
	FZ_ST_BUILDER_REJECTED = 1, /* the case could not be turned into mbufs */
	FZ_ST_TX_PARTIAL = 2,       /* tx_burst accepted fewer than offered */
	FZ_ST_TIMEOUT = 3,          /* drain or RX window timed out */
	FZ_ST_ANOMALY = 4,          /* an anomaly was recorded */
	FZ_ST_ERROR = 5,            /* internal error (allocation, bad case ...) */
	FZ_ST_SKIPPED = 6,          /* not run (batch stopped earlier) */
};

/* fz_case_result.flags */
#define FZ_RES_F_COV_TRUNC   0x1  /* more new coverage ids than were sent */
#define FZ_RES_F_RX_TRUNC    0x2  /* more RX snapshots than were sent */
#define FZ_RES_F_RECONFIGURED 0x4 /* the port was reconfigured for this case */

struct FZ_WIRE fz_case_result {
	uint64_t case_id;
	uint32_t status;        /* enum fz_status */
	uint32_t flags;         /* FZ_RES_F_* */
	uint32_t elapsed_us;
	uint32_t tx_sent;       /* mbufs accepted by tx_burst */
	uint32_t tx_not_sent;   /* mbufs tx_burst refused */
	uint32_t tx_freed;      /* mbufs the PMD returned to the pool */
	uint32_t rx_count;      /* packets received (matched + unmatched) */
	uint32_t n_op_results;
	uint32_t n_anomalies;
	uint32_t n_xstats;      /* nonzero deltas */
	uint32_t n_cov;         /* new coverage ids (u32 each) */
	uint32_t n_rx;          /* struct fz_rx_snap entries */
	uint32_t reserved[3];
};
FZ_ASSERT_SIZE(fz_case_result, 68);

/*
 * fz_case_result is followed, in this order, by:
 *   n_op_results * { struct fz_op_result; u8 data[len]; }
 *   n_anomalies  * { struct fz_anomaly;  u8 data[len]; }
 *   n_xstats     * struct fz_xstat_delta
 *   n_cov        * u32
 *   n_rx         * { struct fz_rx_snap; n_segs * struct fz_rx_seg;
 *                   [payload_len bytes if FZ_CASE_F_CAPTURE_FULL] }
 */

enum fz_anomaly_code {
	FZ_ANOM_NONE = 0,
	FZ_ANOM_BUILD_REJECTED = 1,    /* text: why the builder refused */
	FZ_ANOM_MBUF_LEAK = 2,         /* i32: mbufs not returned to the pool */
	FZ_ANOM_POOL_AUDIT = 3,        /* text: mempool audit / cookie failure */
	FZ_ANOM_SANITY_TX = 4,         /* text: rte_mbuf_sanity_check before TX */
	FZ_ANOM_SANITY_RX = 5,         /* text: rte_mbuf_sanity_check after RX */
	FZ_ANOM_CANARY = 6,            /* text: which region, offset, expected, found */
	FZ_ANOM_STRUCT_MODIFIED = 7,   /* text: field, before, after */
	FZ_ANOM_XSTAT = 8,             /* text: name and delta */
	FZ_ANOM_QUEUE_OFF = 9,         /* text: queue */
	FZ_ANOM_LINK_DOWN = 10,
	FZ_ANOM_DEV_REMOVED = 11,
	FZ_ANOM_TX_TIMEOUT = 12,       /* text: mbufs still held by the PMD */
	FZ_ANOM_TX_REJECT = 13,        /* text: offered vs accepted */
	FZ_ANOM_OP_ERROR = 14,         /* text: opcode and errno */
	FZ_ANOM_PMD_LOG = 15,          /* text: log line emitted by the PMD */
	FZ_ANOM_INTERNAL = 16,         /* text: agent-side failure */
};

enum fz_severity {
	FZ_SEV_INFO = 0,
	FZ_SEV_WARN = 1,
	FZ_SEV_ERROR = 2,
	FZ_SEV_CRIT = 3,
};

struct FZ_WIRE fz_anomaly {
	uint16_t code;     /* enum fz_anomaly_code */
	uint16_t severity; /* enum fz_severity */
	uint32_t len;      /* text bytes that follow (UTF-8, not terminated) */
};
FZ_ASSERT_SIZE(fz_anomaly, 8);

struct FZ_WIRE fz_xstat_delta {
	uint32_t id;       /* index into the xstats name table */
	uint32_t reserved;
	int64_t  delta;
};
FZ_ASSERT_SIZE(fz_xstat_delta, 16);

struct FZ_WIRE fz_rx_seg {
	uint16_t data_off;
	uint16_t data_len;
	uint16_t buf_len;
	uint16_t reserved;
};
FZ_ASSERT_SIZE(fz_rx_seg, 8);

struct FZ_WIRE fz_rx_snap {
	struct fz_mbuf_meta meta; /* set_mask = FZ_M_ALL */
	uint64_t tag_case;        /* 0 if no tag was found */
	uint64_t rx_ns;           /* CLOCK_REALTIME ns at receive */
	uint32_t tag_seq;
	uint32_t payload_len;     /* sum of segment data_len */
	uint32_t payload_hash;    /* FNV-1a 32 over all segment bytes */
	uint32_t n_segs;
	uint16_t tag_off;         /* FZ_NO_TAG_OFF if no tag was found */
	uint16_t flags;           /* FZ_RX_F_* */
	uint32_t queue;
	uint32_t reserved[2];
};
FZ_ASSERT_SIZE(fz_rx_snap, 152);

#define FZ_RX_F_TAG_OK     0x1
#define FZ_RX_F_SANITY_BAD 0x2
#define FZ_RX_F_TRUNCATED  0x4  /* payload bytes omitted (no CAPTURE_FULL) */

struct FZ_WIRE fz_batch_done {
	uint64_t first_case_id;
	uint32_t n_cases;     /* cases actually run */
	uint32_t n_anomalies;
	uint32_t flags;
	uint32_t reserved;
};
FZ_ASSERT_SIZE(fz_batch_done, 24);

enum fz_event_code {
	FZ_EV_WORKER_CRASH = 1,     /* text: signal, exit status, log tail */
	FZ_EV_WORKER_HANG = 2,      /* text: watchdog details */
	FZ_EV_WORKER_RESTARTED = 3, /* text: new pid */
	FZ_EV_WORKER_EXIT = 4,      /* text: exit status (clean or not) */
	FZ_EV_LINK = 5,             /* text: "up"/"down" */
	FZ_EV_DEV_REMOVED = 6,
	FZ_EV_LOG = 7,              /* text: worker stderr line(s) */
	FZ_EV_RECOVER = 8,          /* text: recovery result */
};

struct FZ_WIRE fz_event {
	uint32_t code;     /* enum fz_event_code */
	uint32_t epoch;
	uint64_t case_id;  /* case in flight when the event happened, 0 if none */
	uint32_t len;      /* text bytes that follow */
	uint32_t reserved;
};
FZ_ASSERT_SIZE(fz_event, 24);

#ifdef __cplusplus
}
#endif

#endif /* FZ_PROTO_H */

/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * pmdfuzz-mock: the no-hardware backend.
 *
 * It drives the hinic3 PMD against the vendor's unit-test mock (the
 * __wrap_* hardware functions of test/test_hinic3_mock.c and the static
 * symbols that scripts/build_mock.sh globalizes with objcopy), so the
 * transmit path, the receive path and the control plane can be fuzzed
 * without a NIC.
 *
 * The process speaks the same wire protocol as pmdfuzz-worker on fd 3 and
 * reports through the same shared page on fd 4. See docs/MOCK_DESIGN.md.
 */
#ifndef FZ_MOCK_H
#define FZ_MOCK_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <rte_common.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_flow.h>
#include <rte_flow_driver.h>
#include <rte_log.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_mbuf_dyn.h>
#include <rte_memory.h>
#include <rte_mempool.h>
#include <rte_version.h>

#include <ethdev_driver.h>          /* rte_eth_devices[], struct rte_eth_dev */

/*
 * The driver's private headers are compiled into its own objects with the
 * cflags of drivers/net/hinic3/meson.build. This file includes the same
 * headers, so it has to see the same macros: the DPDK version switches of
 * base/hinic3_compat.h and HW_CONVERT_ENDIAN, which decides whether the
 * driver's hinic3_hw_cpu32()/hinic3_hw_be32() convert or not.
 */
#if RTE_VERSION >= RTE_VERSION_NUM(24, 11, 0, 0)
#ifndef DPDK_24_11
#define DPDK_20_11 1
#define DPDK_21_11 1
#define DPDK_22_11 1
#define DPDK_24_11 1
#endif
#endif
#ifndef HW_CONVERT_ENDIAN
#define HW_CONVERT_ENDIAN 1
#endif

#include "fuzzproto.h"
#include "fz_case.h"
#include "fz_frame.h"
#include "fz_shm.h"

/*
 * The driver's private headers (drivers/net/hinic3). hinic3_pmd_tx.h defines
 * IPV6_VERSION as 6, which clashes with the glibc value that rte_ip.h pulls
 * in; the driver means its own, so drop the libc one first.
 */
#ifdef IPV6_VERSION
#undef IPV6_VERSION
#endif
#include "base/hinic3_compat.h"
#include "base/hinic3_pmd_hwif.h"
#include "base/hinic3_pmd_nic_cfg.h"
#include "base/hinic3_pmd_hw_cfg.h"
#include "base/hinic3_pmd_hwdev.h"
#include "base/hinic3_pmd_hw_comm.h"
#include "hinic3_pmd_dcb.h"
#include "hinic3_pmd_ethdev.h"
#include "hinic3_pmd_nic_io.h"
#include "hinic3_pmd_rx.h"
#include "hinic3_pmd_tx.h"

/*
 * The vendor mock (test/test_hinic3_mock.h): the control variables of the
 * __wrap_* hardware functions and the static symbols that build_mock.sh
 * globalizes. The build puts the repository's test/ directory on the include
 * path; without it the two declarations the harness needs are repeated here.
 */
#if defined(__has_include)
#if __has_include("test_hinic3_mock.h")
#include "test_hinic3_mock.h"
#define FZ_M_HAVE_VENDOR_MOCK_H 1
#endif
#endif
#ifndef FZ_M_HAVE_VENDOR_MOCK_H
extern const struct eth_dev_ops hinic3_pmd_ops;
extern const struct eth_dev_ops hinic3_pmd_vf_ops;
#endif

/* ---- limits ---------------------------------------------------------------- */

#define FZ_M_MAX_PKTS        4096u   /* chains offered to the PMD per case */
#define FZ_M_MAX_SNAP        256u    /* RX snapshots per case */
#define FZ_M_MAX_CAPTURE     65536u  /* payload bytes per snapshot */
#define FZ_M_RX_BURST        32u     /* HINIC3_DEFAULT_RX_BURST */
#define FZ_M_TAG_SCAN        128u
#define FZ_M_CANARY          0xA5u
#define FZ_M_RING_POISON     0x5Au   /* pattern the fake WQE rings start with */
#define FZ_M_MAX_SCRATCH     64u
#define FZ_M_MAX_FLOWS       64u
#define FZ_M_MAX_FLOW_ITEMS  64u
#define FZ_M_MAX_FLOW_ACTIONS 32u
#define FZ_M_SPEC_PAD        256u
#define FZ_M_MAX_OP_DATA     4096u
#define FZ_M_LOG_TEXT_MAX    240u
#define FZ_M_LOG_LINES       16u
#define FZ_M_LOG_BUF         8192u
#define FZ_M_DEPTH_MIN       128u    /* HINIC3_MIN_QUEUE_DEPTH */
#define FZ_M_DEPTH_MAX       16384u  /* HINIC3_MAX_QUEUE_DEPTH */
#define FZ_M_DEPTH_DEFAULT   1024u
#define FZ_M_RX_PAD          64u     /* HINIC3_DEFAULT_RX_BURST padding slots */
#define FZ_M_MAX_QUEUES      8u
#define FZ_M_CQE_SLOT        64u     /* sizeof(struct hinic3_rq_cqe) */
#define FZ_M_CQE_FIELDS      32u     /* the eight u32 of a ring entry */
#define FZ_M_COMPACT_MAX     16u     /* longest integrated entry */
#define FZ_M_TX_FREE_THRESH  32u     /* HINIC3_DEFAULT_TX_FREE_THRESH */
#define FZ_M_RX_FREE_THRESH  32u     /* HINIC3_DEFAULT_RX_FREE_THRESH */
#define FZ_M_DUMMY_LEN       60u

/* per-case caps on repeated anomalies of one kind */
#define FZ_M_CAP_TX_REJECT   8u
#define FZ_M_CAP_SANITY      8u
#define FZ_M_CAP_CANARY      8u
#define FZ_M_CAP_STRUCT      8u
#define FZ_M_CAP_XSTAT       16u
#define FZ_M_CAP_LOG         16u
#define FZ_M_CAP_WQE         8u
#define FZ_M_CAP_OP          8u

/* ---- the receive entry form ------------------------------------------------ */

enum fz_m_form {
	FZ_M_FORM_COMPACT = 0,      /* hinic3_recv_pkts_compact_cqe */
	FZ_M_FORM_SEP_COMPACT = 1,  /* hinic3_recv_pkts_sep_compact_cqe */
	FZ_M_FORM_SEPARATE = 2,     /* hinic3_recv_pkts */
};

/* ---- xstats ---------------------------------------------------------------- */

enum fz_m_xs {
	FZ_XS_TXQ_PACKETS = 0,
	FZ_XS_TXQ_BYTES,
	FZ_XS_TXQ_BUSY,
	FZ_XS_TXQ_OFFLOAD_ERRORS,
	FZ_XS_TXQ_SGE_LEN0,
	FZ_XS_TXQ_MBUF_NULL,
	FZ_XS_TXQ_CPY_PKTS,
	FZ_XS_TXQ_SGE_TOO_LARGE,
	FZ_XS_TXQ_BURST_PKTS,
	FZ_XS_RXQ_PACKETS,
	FZ_XS_RXQ_BYTES,
	FZ_XS_RXQ_CSUM_ERRORS,
	FZ_XS_RXQ_OTHER_ERRORS,
	FZ_XS_RXQ_NOMBUF,
	FZ_XS_RXQ_BURST_PKTS,
	FZ_XS_RXQ_EMPTY,
	FZ_XS_CASES,
	FZ_XS_ANOMALIES,
	FZ_XS_EXTBUF_ALLOC,
	FZ_XS_EXTBUF_FREED,
	FZ_XS_COUNT
};

/* ---- fake queues ----------------------------------------------------------- */

struct fz_m_txq {
	struct hinic3_txq q;
	struct hinic3_tx_info *tx_info;   /* FZ_M_DEPTH_MAX entries */
	uint8_t *wqe;                     /* FZ_M_DEPTH_MAX * wqebb_size */
	size_t wqe_len;
	uint8_t *ci;                      /* the hardware consumer index word */
	uint8_t *db;                      /* doorbell target */
	uint16_t depth;                   /* what the current config asks for */
};

struct fz_m_rxq {
	struct hinic3_rxq q;
	struct hinic3_rx_info *rx_info;   /* FZ_M_DEPTH_MAX + FZ_M_RX_PAD */
	struct hinic3_rq_cqe *cqe;        /* FZ_M_DEPTH_MAX slots, 64 bytes each */
	void **cqe_addrs;                 /* FZ_M_DEPTH_MAX, integrated form */
	struct hinic3_rq_ci_wb *ci_wb;    /* hardware consumer index writeback */
	uint8_t *wqe;                     /* FZ_M_DEPTH_MAX * 64 */
	uint8_t *db;
	uint8_t *done;                    /* per slot: 1 returned to us, 2 freed */
	uint16_t depth;
	int integrated;                   /* entry lives in the receive buffer */
};

/* ---- external buffers ------------------------------------------------------ */

struct fz_m_extbuf {
	void *addr;
	size_t size;
	uint16_t buf_len;                 /* what the mbuf is told, shinfo excluded */
	struct rte_mbuf_ext_shared_info *shinfo;
	int freed;
};

/* ---- one built chain -------------------------------------------------------- */

struct fz_m_seg {
	uint8_t *buf;        /* first byte of the real buffer */
	uint32_t real_len;   /* its real length */
	uint16_t buf_len;    /* buf_len as the PMD sees it (the canaries end here) */
	uint16_t data_off;   /* as the PMD sees it */
	uint16_t data_len;
	uint8_t canary;      /* headroom / tailroom canaries were written */
	struct fz_m_extbuf *ext;
	struct rte_mbuf *parent;   /* FZ_TOPO_INDIRECT: the buffer owner */
};

struct fz_m_chain {
	struct rte_mbuf *head;            /* what the PMD is given */
	struct rte_mbuf *segs[FZ_MAX_SEGS];
	struct fz_m_seg sh[FZ_MAX_SEGS];
	struct fz_mbuf_meta before[FZ_MAX_SEGS];
	uint32_t hash_before;             /* FNV-1a of the data before TX */
	uint32_t n_segs;
	uint16_t pkt;                     /* index of the packet it was built from */
	uint8_t topology;
	uint8_t cloned;                   /* clones were sent instead of head */
	uint8_t sent;                     /* a copy was accepted by the PMD */
	uint8_t owned;                    /* head is ours to free */
	uint8_t forced;                   /* some field was forced */
};

/* ---- one case in flight ---------------------------------------------------- */

struct fz_m_run {
	const struct fz_case *c;
	struct fz_result *res;

	struct fz_m_chain *chains;
	uint32_t n_chains, cap_chains;

	struct rte_mbuf **offered;        /* the burst array */
	uint32_t *offer_chain;            /* chain index of each offered mbuf */
	uint32_t n_offered;

	uint32_t tx_sent, tx_not_sent, tx_freed;
	unsigned base_mp, base_cpy;       /* pool objects when the case started */
	unsigned built_mp, built_cpy;     /* ... after the mbufs were built */
	int st_error, st_rejected, st_timeout, st_partial;
	uint64_t start_ns;

	uint64_t xs_before[FZ_XS_COUNT];
	uint32_t rx_count;

	unsigned n_pending, cap_pending;
	unsigned n_deferred;              /* indirect parents handed to the next case */

	unsigned n_tx_reject, n_sanity, n_rx_sanity, n_canary, n_struct, n_xstat;
	unsigned n_wqe, n_log, n_op;
};

/* ---- the mock -------------------------------------------------------------- */

struct fz_mock {
	int fd;                       /* frame channel */
	struct fz_shm *shm;           /* NULL when running without a supervisor */
	struct fz_shm shm_local;

	/* command line */
	char bdf[16];
	uint32_t mbuf_count, mbuf_cache, data_room, priv_size;
	int no_huge;
	char model[16];               /* "sp620", "sp560", "sp230" */
	int rx_cqe_compact_en;        /* devarg, default 1 */
	uint64_t feature_mask;        /* 0 = derive from the model */
	int have_feature_mask;

	/* session */
	uint64_t tag_key;
	int want_cov;

	/* pools */
	struct rte_mempool *mp;
	struct rte_mempool *cpy_mp;

	/* the fake device */
	struct rte_pci_device pci;
	struct hinic3_hwif hwif;
	struct cfg_mgmt_info cfg_mgmt;
	struct hinic3_hwdev hwdev;
	struct hinic3_nic_dev nic;
	struct hinic3_dcb dcb;
	struct rte_eth_dev_data data;
	struct rte_intr_handle intr;
	struct rte_ether_addr macs[HINIC3_MAX_UC_MAC_ADDRS];
	struct rte_ether_addr *mc_list;
	void *rxq_ptr[FZ_M_MAX_QUEUES];
	void *txq_ptr[FZ_M_MAX_QUEUES];
	struct rte_eth_dev_info info;
	enum fz_m_form form;
	int compact_task;             /* NIC_F_TX_WQE_COMPACT_TASK */
	struct fz_port_cfg cfg_req;   /* the configuration that was asked for */
	struct fz_port_cfg cfg;       /* what the port ended up with */
	int cfg_valid;

	struct fz_m_txq txq;
	struct fz_m_rxq rxq;

	/* xstats */
	uint64_t xs[FZ_XS_COUNT];
	uint64_t cases_done, anomalies_total;

	/* scratch mbufs and flows for the operations; a handle is the index */
	struct rte_mbuf *scratch[FZ_M_MAX_SCRATCH];
	int scratch_last;            /* index of the most recent allocation, -1 if none */
	struct rte_flow *flows[FZ_M_MAX_FLOWS];

	/* external buffers handed out so far */
	struct fz_m_extbuf **extbufs;
	unsigned n_extbufs, cap_extbufs;

	/* parents of indirect segments, freed at the start of the next case */
	struct rte_mbuf **parents;
	unsigned n_parents, cap_parents;

	/* mbufs a case kept back on purpose (NO_FREE); freed at the start of
	 * the next case */
	struct rte_mbuf **pending;
	unsigned n_pending, cap_pending;

	/* dynamic fields standing in for timestamp / userdata (24.11 has none) */
	int dyn_timestamp, dyn_userdata, dyn_userdata2;

	/* PMD log capture */
	int log_active;
	FILE *log_fp;
	uint32_t log_saved_level;
	char *log_buf;
};

/* ---- fz_mock_main.c --------------------------------------------------------- */

void fz_m_heartbeat(struct fz_mock *m);
void fz_m_phase(struct fz_mock *m, enum fz_phase phase);
int fz_m_send(struct fz_mock *m, uint16_t type, uint32_t seq, const void *payload,
	      uint32_t len);
void fz_m_anomaly_capped(struct fz_m_run *run, unsigned *counter, unsigned cap,
			 uint16_t code, uint16_t severity, const char *fmt, ...)
	__attribute__((format(printf, 6, 7)));
struct rte_eth_dev *fz_m_dev(const struct fz_mock *m);

/* ---- fz_mock_dev.c ---------------------------------------------------------- */

int fz_m_dev_init(struct fz_mock *m);
void fz_m_dev_cleanup(struct fz_mock *m);
int fz_m_apply_cfg(struct fz_mock *m, const struct fz_port_cfg *cfg, int force,
		   struct fz_configure_ack *ack);
void fz_m_fill_info(struct fz_mock *m, struct fz_worker_info *info);
const struct fz_kv_u64 *fz_m_flag_table(uint32_t *n);
const struct fz_xstat_name *fz_m_xstat_names(uint32_t *n);
void fz_m_xstats_read(struct fz_mock *m, uint64_t *out);
void fz_m_txq_reset(struct fz_mock *m);
void fz_m_txq_complete(struct fz_mock *m);          /* hardware consumed everything */
void fz_m_txq_release(struct fz_mock *m);           /* free what the PMD still holds */
int fz_m_rxq_setup(struct fz_mock *m, uint32_t n_cqe);
void fz_m_rxq_release(struct fz_mock *m);
u16 (*fz_m_rx_fn(const struct fz_mock *m))(void *, struct rte_mbuf **, u16);
u16 (*fz_m_tx_fn(const struct fz_mock *m))(void *, struct rte_mbuf **, u16);
const char *fz_m_form_name(const struct fz_mock *m);

/* ---- fz_mock_mbuf.c --------------------------------------------------------- */

int fz_m_build_case(struct fz_mock *m, const struct fz_case *c, struct fz_m_run *run);
void fz_m_chains_free(struct fz_mock *m, struct fz_m_run *run);
int fz_m_keep(struct fz_mock *m, struct rte_mbuf *mb);
void fz_m_pending_release(struct fz_mock *m);
struct fz_m_extbuf *fz_m_extbuf_alloc(struct fz_mock *m, uint32_t data_size);
void fz_m_extbuf_check(struct fz_mock *m, struct fz_result *res);
int fz_m_mbuf_check(const struct rte_mbuf *mb, int is_header, char *why, size_t cap);
void fz_m_meta_read(const struct rte_mbuf *mb, struct fz_mbuf_meta *out);
uint32_t fz_m_chain_hash(const struct rte_mbuf *head);
void fz_m_scratch_release(struct fz_mock *m);
void fz_m_parents_release(struct fz_mock *m);
uint64_t fz_m_scratch_put(struct fz_mock *m, struct rte_mbuf *mb);   /* UINT64_MAX: full */

/* ---- fz_mock_tx.c ----------------------------------------------------------- */

void fz_m_run_tx(struct fz_mock *m, struct fz_m_run *run);
void fz_m_check_canaries(struct fz_m_run *run, struct fz_result *res);
void fz_m_check_structs(struct fz_m_run *run, struct fz_result *res);
void fz_m_check_wqe(struct fz_mock *m, struct fz_m_run *run);
void fz_m_check_pool(struct fz_mock *m, struct fz_m_run *run);
void fz_m_check_xstats(struct fz_mock *m, struct fz_m_run *run);

/* ---- fz_mock_rx.c ----------------------------------------------------------- */

void fz_m_run_inject(struct fz_mock *m, struct fz_m_run *run);

/* ---- fz_mock_ops.c ---------------------------------------------------------- */

void fz_m_ops_run(struct fz_mock *m, const struct fz_case *c, struct fz_result *res);
void fz_m_flows_release(struct fz_mock *m);

/* ---- fz_mock_cov.c ---------------------------------------------------------- */

uint32_t fz_m_cov_map_size(void);
void fz_m_cov_reset(void);
void fz_m_cov_collect(struct fz_result *res);
void fz_m_cov_sync(const uint8_t *bitmap, size_t len);
void fz_m_cov_get(uint8_t *out, size_t len);
void fz_m_log_begin(struct fz_mock *m);
void fz_m_log_end(struct fz_mock *m, struct fz_m_run *run);

#endif /* FZ_MOCK_H */

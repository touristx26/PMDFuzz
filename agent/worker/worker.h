/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * pmdfuzz-worker: the real-NIC backend.
 *
 * One process drives one DPDK port. It speaks the PMDFuzz wire protocol on
 * the descriptor the supervisor passes (fd 3), reports what it is doing
 * through the shared page (fd 4), and executes cases: build mbufs, transmit,
 * receive, run control-plane operations, and check what the PMD did.
 *
 * Single-threaded on purpose: every DPDK call happens on the main lcore, so
 * there are no locks and no races the agent itself could introduce.
 */
#ifndef FZ_WORKER_H
#define FZ_WORKER_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_flow.h>
#include <rte_lcore.h>
#include <rte_log.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_mbuf_dyn.h>
#include <rte_mempool.h>
#include <rte_pause.h>
#include <rte_version.h>

#include "compat.h"
#include "fz_case.h"
#include "fz_frame.h"
#include "fz_shm.h"

/* ---- limits and tuning ---------------------------------------------------- */

#define FZ_W_MAX_SNAP          256u        /* RX snapshots kept per case */
#define FZ_W_MAX_CHAINS        1024u       /* built chains recorded per case */
#define FZ_W_MAX_CAPTURE       65536u      /* payload bytes kept per snapshot */
#define FZ_W_RX_BURST          32u
#define FZ_W_TAG_SCAN          128u        /* bytes scanned for a tag */
#define FZ_W_DEFAULT_RX_US     100000u     /* RX window when the case gives none */
#define FZ_W_DEFAULT_DRAIN_US  2000000u    /* reclaim budget when the case gives none */
#define FZ_W_GRACE_US          10000u      /* wait for the PMD's own reclaim first */
#define FZ_W_QUIET_US          200u        /* RX early finish: quiet gap */
#define FZ_W_CLEANUP_GAP_US    100u
#define FZ_W_DUMMY_GAP_US      2000u
#define FZ_W_MAX_DUMMIES       8u
#define FZ_W_HEARTBEAT_NS      (20ull * 1000000ull)
#define FZ_W_MAX_FLOWS         64u
#define FZ_W_MAX_SCRATCH       64u
#define FZ_W_MAX_FLOW_ITEMS    64u
#define FZ_W_MAX_FLOW_ACTIONS  32u
#define FZ_W_SPEC_PAD          256u        /* padding for unknown flow item specs */
#define FZ_W_MAX_EEPROM        4096u
#define FZ_W_MAX_ORPHAN_EXTBUFS 256u       /* leaked external buffers kept around */
#define FZ_W_MAX_OP_DATA       4096u
#define FZ_W_CANARY_BYTE       0xA5u
#define FZ_W_GAP_BYTE          0x5Au
#define FZ_W_DUMMY_TAG_CASE    UINT64_MAX  /* tag case id of reclaim dummy packets */
#define FZ_W_DUMMY_LEN         64u
#define FZ_W_SOCKET_ANY        ((unsigned int)-1)

/* per-case caps on repeated anomalies of one kind */
#define FZ_W_CAP_TX_REJECT     8u
#define FZ_W_CAP_SANITY        8u
#define FZ_W_CAP_CANARY        8u
#define FZ_W_CAP_STRUCT        8u
#define FZ_W_CAP_XSTAT         16u
#define FZ_W_CAP_LOG           16u
#define FZ_W_LOG_TEXT_MAX      240u
#define FZ_W_LOG_BUF_SIZE      65536u

/* ---- external buffers ------------------------------------------------------ */

struct fz_extbuf {
	void *addr;                 /* rte_malloc'ed buffer */
	size_t size;                /* its size, shinfo included */
	struct rte_mbuf_ext_shared_info *shinfo;
	int freed;                  /* the free callback has run */
};

/* ---- one built packet ------------------------------------------------------ */

struct fz_seg_shadow {
	uint8_t *buf;       /* start of the buffer the segment points into */
	uint16_t buf_len;   /* buf_len as the PMD will see it */
	uint16_t data_off;  /* data_off as the PMD will see it */
	uint16_t data_len;  /* data_len as the PMD will see it */
	uint16_t stored;    /* payload bytes copied at data_off */
	uint16_t head_len;  /* canary bytes before data_off */
	uint16_t tail_len;  /* canary bytes after data_off + data_len */
	uint8_t  canary;    /* canaries were written */
	uint8_t  extbuf;    /* buffer is external: no checks once freed */
	struct fz_extbuf *ext;
};

struct fz_built {
	struct rte_mbuf *head;               /* chain handed to the PMD */
	struct rte_mbuf *orig;               /* original chain (== head unless cloned) */
	struct rte_mbuf *segs[FZ_MAX_SEGS];
	struct rte_mbuf *parents[FZ_MAX_SEGS];   /* INDIRECT: buffers' owners */
	struct fz_seg_shadow sh[FZ_MAX_SEGS];
	struct fz_mbuf_meta before[FZ_MAX_SEGS];  /* fields before TX */
	uint32_t payload_hash;               /* FNV-1a over the visible data */
	uint32_t n_segs;
	uint8_t  topology;
	uint8_t  sent;       /* at least one copy was accepted by tx_burst */
	uint8_t  owned;      /* we still own head and must free it */
	uint8_t  cloned;     /* head is a clone of orig */
	uint8_t  forced;     /* some field was forced: sanity failures are expected */
	uint8_t  csum_flags; /* offloads that legitimately write into the data */
	uint16_t n_owned;    /* pool objects in the original chain */
};

/* ---- one case in flight ---------------------------------------------------- */

struct fz_run {
	const struct fz_case *c;
	struct fz_result *res;

	struct fz_built *built;      /* one slot per chain that is sent */
	uint32_t n_built;            /* slots used */
	uint32_t n_slots;            /* slots allocated */

	unsigned baseline;          /* pool objects available when the case started */
	uint32_t tx_sent, tx_not_sent, tx_freed;
	uint16_t txq;
	int st_error, st_rejected, st_timeout, st_partial;
	int worst_sev;              /* highest severity of any anomaly so far */
	int link_was_down;
	uint64_t start_ns;

	uint64_t *xs_before;         /* xstats snapshot taken at case start */
	uint32_t n_xstats;

	struct fz_result rxres;      /* RX snapshots, appended to the result at the end */
	uint32_t rx_count, rx_matched;
	uint8_t *cap_buf;            /* payload bytes of the snapshot being taken */

	struct rte_mbuf *echo[FZ_W_RX_BURST];
	unsigned n_echo;

	struct rte_mbuf **pending;   /* chains kept back by NO_FREE / KEEP_MBUFS */
	unsigned *pending_n;         /* pool objects in each pending chain */
	unsigned n_pending, cap_pending;

	unsigned n_tx_reject, n_sanity, n_rx_sanity, n_canary, n_struct, n_xstat;
};

/* ---- the worker ------------------------------------------------------------ */

struct fz_worker {
	int fd;                      /* frame channel to the supervisor */
	struct fz_shm *shm;

	/* options from the command line */
	char bdf[16];
	uint32_t mbuf_count, mbuf_cache, data_room, priv_size;
	int no_huge;

	/* port and pool */
	uint16_t port_id;
	int socket_id;
	struct rte_eth_dev_info dev_info;
	struct rte_mempool *pool;
	struct fz_port_cfg cur_cfg;
	int cfg_valid;               /* cur_cfg describes a configured port */
	int started;
	uint16_t nb_rx_q, nb_tx_q;

	/* xstats */
	struct fz_xstat_name *xstats;       /* name table sent to the console */
	struct rte_eth_xstat_name *xs_names;/* DPDK's own name array (scratch) */
	struct rte_eth_xstat *xs_tmp;       /* DPDK's own value array (scratch) */
	uint64_t *xs_vals;                  /* values of the current snapshot */
	uint64_t *xs_before;                /* values at the start of the case */
	uint32_t n_xstats, xstats_cap;
	int xstats_sent;             /* the console already has the current table */

	/* session */
	uint64_t tag_key;
	int want_cov;

	/* link / device */
	struct rte_eth_link last_link;
	int link_known;
	int removed_reported;
	int settle_needed;           /* the last case left mbufs with the PMD */

	/* PMD log capture */
	FILE *log_fp;
	FILE *log_saved;
	uint32_t log_saved_level;
	int log_active;
	char *log_buf;

	/* dynfield offsets used for timestamp / userdata (-1: unavailable) */
	int dyn_timestamp, dyn_userdata, dyn_userdata2;

	/* flows created through FZ_OP_FLOW_CREATE */
	struct rte_flow *flows[FZ_W_MAX_FLOWS];
	uint32_t flow_gen[FZ_W_MAX_FLOWS];
	uint32_t flow_next;

	/* scratch mbufs for the mbuf-library operations */
	struct rte_mbuf *scratch[FZ_W_MAX_SCRATCH];  /* handles are the indices */

	/* external buffers handed to the PMD (freed by callback) */
	struct fz_extbuf **extbufs;
	unsigned n_extbufs, cap_extbufs;
};

/* main.c */
void fz_heartbeat(struct fz_worker *w);
void fz_phase(struct fz_worker *w, enum fz_phase phase);
int fz_send(struct fz_worker *w, uint16_t type, uint32_t seq, const void *payload,
	    uint32_t len);
void fz_send_event(struct fz_worker *w, uint32_t code, uint64_t case_id,
		   const char *fmt, ...)
	__attribute__((format(printf, 4, 5)));

/* port.c */
int fz_port_find(struct fz_worker *w);
int fz_pool_create(struct fz_worker *w);
void fz_pool_destroy(struct fz_worker *w);
void fz_port_fill_info(struct fz_worker *w, struct fz_worker_info *info);
const struct fz_kv_u64 *fz_flag_table(uint32_t *n);
void fz_port_refresh_xstats(struct fz_worker *w);
uint32_t fz_port_xstats_snapshot(struct fz_worker *w, uint64_t *values);
int fz_port_apply_cfg(struct fz_worker *w, const struct fz_port_cfg *cfg,
		      int force, struct fz_configure_ack *ack);
void fz_port_check_link(struct fz_worker *w, struct fz_run *run, int was_down);

/* builder.c */
int fz_build_pkt(struct fz_worker *w, const struct fz_case *c, uint32_t pi,
		 struct fz_built *b, struct fz_run *run);
void fz_built_release(struct fz_built *b);
void fz_run_free_owned(struct fz_worker *w, struct fz_run *run);
void fz_run_release_pending(struct fz_worker *w, struct fz_run *run);
int fz_run_keep(struct fz_run *run, struct rte_mbuf *m, unsigned n_objs);
unsigned fz_run_held(const struct fz_run *run);
void fz_extbuf_forget_all(struct fz_worker *w);
struct fz_extbuf *fz_extbuf_alloc(struct fz_worker *w, uint32_t data_size);
int fz_mbuf_check(const struct rte_mbuf *m, int is_header, char *why, size_t cap);
void fz_mbuf_meta_read(const struct fz_worker *w, const struct rte_mbuf *m,
		       struct fz_mbuf_meta *out);

/* txrx.c */
int fz_run_batch(struct fz_worker *w, const void *payload, uint32_t len, uint32_t seq);
void fz_run_anomaly(struct fz_run *run, uint16_t code, uint16_t severity,
		    const char *fmt, ...)
	__attribute__((format(printf, 4, 5)));
void fz_run_anomaly_capped(struct fz_run *run, unsigned *counter, unsigned cap,
			   uint16_t code, uint16_t severity, const char *fmt, ...)
	__attribute__((format(printf, 6, 7)));

/* ops.c */
void fz_ops_run(struct fz_worker *w, struct fz_run *run);
void fz_ops_release(struct fz_worker *w);
void fz_flows_forget(struct fz_worker *w);

/* checks.c */
void fz_log_begin(struct fz_worker *w);
void fz_log_end(struct fz_worker *w, struct fz_result *res);
void fz_check_canaries(struct fz_run *run, struct fz_result *res);
void fz_check_structs(struct fz_worker *w, struct fz_run *run);
void fz_check_xstats(struct fz_worker *w, struct fz_run *run, struct fz_result *res);
void fz_check_pool(struct fz_worker *w, struct fz_run *run);

/* cov.c */
uint32_t fz_cov_map_size(void);
void fz_cov_reset(void);
void fz_cov_collect(struct fz_result *res);
void fz_cov_sync(const uint8_t *bitmap, size_t len);
void fz_cov_get(uint8_t *out, size_t len);

#endif /* FZ_WORKER_H */

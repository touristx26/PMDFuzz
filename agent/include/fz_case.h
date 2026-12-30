/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * DPDK-free codec for cases, results and tags.
 *
 * The worker and the mock backend both parse cases with fz_batch_parse() and
 * build results with the fz_result_* helpers, so the two backends cannot
 * drift apart on the wire format. Nothing in here touches DPDK.
 */
#ifndef FZ_CASE_H
#define FZ_CASE_H

#include <stddef.h>
#include <stdint.h>

#include "fuzzproto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- read cursor -------------------------------------------------------- */

struct fz_buf {
	const uint8_t *data;
	size_t len;
	size_t off;
};

void fz_buf_init(struct fz_buf *b, const void *data, size_t len);
size_t fz_buf_left(const struct fz_buf *b);

/* Borrow n bytes; NULL (errno = EPROTO) when fewer are left. */
const void *fz_buf_take(struct fz_buf *b, size_t n);

/* Copy n bytes out; 0 on success, -1 when fewer are left. */
int fz_buf_get(struct fz_buf *b, void *dst, size_t n);

/* Borrow a packed struct; NULL when fewer than sizeof(struct type) are left. */
#define fz_buf_struct(b, type) \
	((const struct type *)fz_buf_take((b), sizeof(struct type)))

/* ---- growable output buffer --------------------------------------------- */

struct fz_wbuf {
	uint8_t *data;
	size_t len;
	size_t cap;
	int oom;       /* sticky: an allocation failed */
};

void fz_wbuf_init(struct fz_wbuf *w);
void fz_wbuf_free(struct fz_wbuf *w);
void fz_wbuf_reset(struct fz_wbuf *w);

/* Append bytes; 0 on success, -1 on allocation failure (sets w->oom). */
int fz_wbuf_put(struct fz_wbuf *w, const void *data, size_t n);
int fz_wbuf_u32(struct fz_wbuf *w, uint32_t v);

/* ---- parsed case --------------------------------------------------------- */

struct fz_seg {
	uint8_t kind;         /* enum fz_seg_kind */
	uint8_t flags;
	uint16_t data_off;    /* FZ_NO_TAG_OFF: use the pool headroom */
	uint16_t buf_len;     /* 0: use the pool data room size */
	uint16_t data_len;    /* FZ_NO_DATA_LEN: use len */
	uint32_t len;
	const uint8_t *data;  /* points into fz_batch.frame; NULL when len == 0 */
};

struct fz_pkt {
	struct fz_mbuf_meta meta;
	uint16_t tag_off;     /* FZ_NO_TAG_OFF: do not patch a tag */
	uint16_t repeat;
	uint8_t topology;     /* enum fz_topology */
	uint8_t n_segs;
	uint8_t n_dyn;
	uint8_t flags;        /* FZ_PKT_F_* */
	uint32_t clone_count;
	struct fz_dynfield dyn[FZ_MAX_DYN];
	struct fz_seg segs[FZ_MAX_SEGS];
};

struct fz_op {
	uint16_t opcode;      /* enum fz_opcode */
	uint16_t flags;
	uint32_t arg_len;
	const uint8_t *args;  /* points into fz_batch.frame */
};

struct fz_hw {
	uint16_t kind;        /* enum fz_hw_kind */
	uint16_t flags;
	uint32_t len;
	const uint8_t *data;  /* points into fz_batch.frame */
};

struct fz_case {
	uint64_t case_id;
	uint64_t tag_lo;
	uint64_t tag_hi;
	uint32_t flags;       /* FZ_CASE_F_* */
	uint32_t timeout_us;
	uint32_t expect_pkts;
	uint16_t role;        /* enum fz_role */
	uint16_t tx_flags;    /* FZ_TX_F_* */
	uint16_t n_hw;
	uint16_t hw_flags;    /* FZ_HW_F_* */
	struct fz_tx_spec tx;
	struct fz_port_cfg cfg;
	uint16_t n_ops;
	uint16_t n_pkts;
	struct fz_op *ops;    /* n_ops entries, owned by the batch */
	struct fz_pkt *pkts;  /* n_pkts entries, owned by the batch */
	struct fz_hw *hw;     /* n_hw entries, owned by the batch */
};

struct fz_batch {
	uint32_t n_cases;
	struct fz_case *cases;  /* calloc'ed, owned by the batch */
	uint8_t *frame;         /* private copy of the payload the pointers refer to */
};

/*
 * Parse a FZ_MSG_CASE_BATCH payload. Returns 0, or -1 with errno set to
 * EPROTO (malformed) or ENOMEM. The batch owns its memory until
 * fz_batch_free().
 */
int fz_batch_parse(const void *payload, size_t len, struct fz_batch *out);
void fz_batch_free(struct fz_batch *b);

/* Total bytes of all segments of a packet, as the builder would lay them out. */
uint32_t fz_pkt_len(const struct fz_pkt *pkt);

/* ---- result builder ------------------------------------------------------ */

/*
 * Results are assembled in the order the wire expects: op results first,
 * then anomalies, then xstats, coverage ids and RX snapshots. The helpers
 * keep the counts in hdr in sync.
 */
struct fz_result {
	struct fz_case_result hdr;
	struct fz_wbuf ops;    /* fz_op_result entries */
	struct fz_wbuf anoms;  /* fz_anomaly entries */
	struct fz_wbuf tail;   /* xstats, coverage ids, RX snapshots */
};

void fz_result_init(struct fz_result *r, uint64_t case_id);
void fz_result_free(struct fz_result *r);

void fz_result_op(struct fz_result *r, uint16_t opcode, uint16_t status,
		  const void *data, uint32_t len);

/* Record an anomaly; the text is formatted printf-style and truncated to fit. */
void fz_result_anomaly(struct fz_result *r, uint16_t code, uint16_t severity,
		       const char *fmt, ...)
	__attribute__((format(printf, 4, 5)));

void fz_result_xstat(struct fz_result *r, uint32_t id, int64_t delta);
void fz_result_cov(struct fz_result *r, const uint32_t *ids, uint32_t n);

/*
 * Append one RX snapshot. segs holds snap->n_segs descriptors; payload may
 * be NULL when the bytes were not captured. snap->meta.set_mask should be
 * FZ_M_ALL.
 */
void fz_result_rx(struct fz_result *r, const struct fz_rx_snap *snap,
		  const struct fz_rx_seg *segs, const void *payload);

/* Serialize header + parts into out (appended). 0 on success, -1 on OOM. */
int fz_result_encode(const struct fz_result *r, struct fz_wbuf *out);

/* ---- tags and hashing ---------------------------------------------------- */

/* Write the 16-byte tag at dst (any alignment). */
void fz_tag_write(void *dst, uint64_t tag_key, uint64_t case_id, uint32_t seq);

/*
 * Look for a tag in the first `scan` bytes of buf (scan is clamped to len).
 * Returns the offset, or -1 when there is none; *case_id / *seq are filled
 * on success.
 */
int fz_tag_find(const uint8_t *buf, size_t len, size_t scan, uint64_t tag_key,
		uint64_t *case_id, uint32_t *seq);

/* Initial value of an FNV-1a 32 hash (the offset basis). */
#define FZ_FNV1A32_INIT 0x811C9DC5u

/* FNV-1a 32; pass FZ_FNV1A32_INIT for the first chunk, then the result. */
uint32_t fz_fnv1a32(const uint8_t *data, size_t len, uint32_t h);

/* ---- other message bodies ------------------------------------------------ */

int fz_encode_worker_info(struct fz_wbuf *w, const struct fz_worker_info *info,
			  const struct fz_kv_u64 *flags, uint32_t n_flags,
			  const struct fz_xstat_name *xstats, uint32_t n_xstats);

int fz_encode_configure_ack(struct fz_wbuf *w, const struct fz_configure_ack *ack,
			    const struct fz_xstat_name *xstats, uint32_t n_xstats);

#ifdef __cplusplus
}
#endif

#endif /* FZ_CASE_H */

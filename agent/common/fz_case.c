/* SPDX-License-Identifier: BSD-3-Clause */
#include "fz_case.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FZ_ANOM_TEXT_MAX 1024
#define FZ_MAX_CASES     4096

/* ---- read cursor -------------------------------------------------------- */

void fz_buf_init(struct fz_buf *b, const void *data, size_t len)
{
	b->data = data;
	b->len = len;
	b->off = 0;
}

size_t fz_buf_left(const struct fz_buf *b)
{
	return b->len - b->off;
}

const void *fz_buf_take(struct fz_buf *b, size_t n)
{
	const void *p;

	if (fz_buf_left(b) < n) {
		errno = EPROTO;
		return NULL;
	}
	p = b->data + b->off;
	b->off += n;
	return p;
}

int fz_buf_get(struct fz_buf *b, void *dst, size_t n)
{
	const void *p = fz_buf_take(b, n);

	if (p == NULL)
		return -1;
	memcpy(dst, p, n);
	return 0;
}

/* ---- output buffer ------------------------------------------------------ */

void fz_wbuf_init(struct fz_wbuf *w)
{
	w->data = NULL;
	w->len = 0;
	w->cap = 0;
	w->oom = 0;
}

void fz_wbuf_free(struct fz_wbuf *w)
{
	free(w->data);
	fz_wbuf_init(w);
}

void fz_wbuf_reset(struct fz_wbuf *w)
{
	w->len = 0;
}

static int wbuf_grow(struct fz_wbuf *w, size_t extra)
{
	size_t need, cap;
	uint8_t *p;

	if (w->oom)
		return -1;
	need = w->len + extra;
	if (need < w->len) {          /* overflow */
		w->oom = 1;
		errno = ENOMEM;
		return -1;
	}
	if (need <= w->cap)
		return 0;
	cap = w->cap ? w->cap : 1024;
	while (cap < need) {
		if (cap > SIZE_MAX / 2) {
			w->oom = 1;
			errno = ENOMEM;
			return -1;
		}
		cap *= 2;
	}
	p = realloc(w->data, cap);
	if (p == NULL) {
		w->oom = 1;
		errno = ENOMEM;
		return -1;
	}
	w->data = p;
	w->cap = cap;
	return 0;
}

int fz_wbuf_put(struct fz_wbuf *w, const void *data, size_t n)
{
	if (wbuf_grow(w, n) < 0)
		return -1;
	if (n > 0)
		memcpy(w->data + w->len, data, n);
	w->len += n;
	return 0;
}

int fz_wbuf_u32(struct fz_wbuf *w, uint32_t v)
{
	/* the wire is little endian and so is every DPDK host we target */
	return fz_wbuf_put(w, &v, sizeof(v));
}

/* ---- case parsing ------------------------------------------------------- */

static int parse_pkt(struct fz_buf *b, struct fz_pkt *pkt)
{
	const struct fz_pkt_hdr *h = fz_buf_struct(b, fz_pkt_hdr);
	uint8_t i;

	if (h == NULL)
		return -1;
	if (h->n_segs > FZ_MAX_SEGS || h->n_dyn > FZ_MAX_DYN) {
		errno = EPROTO;
		return -1;
	}
	pkt->meta = h->meta;
	pkt->tag_off = h->tag_off;
	pkt->repeat = h->repeat;
	pkt->topology = h->topology;
	pkt->n_segs = h->n_segs;
	pkt->n_dyn = h->n_dyn;
	pkt->flags = h->flags;
	pkt->clone_count = h->clone_count;
	for (i = 0; i < h->n_dyn; i++) {
		const struct fz_dynfield *d = fz_buf_struct(b, fz_dynfield);

		if (d == NULL)
			return -1;
		pkt->dyn[i] = *d;
	}
	for (i = 0; i < h->n_segs; i++) {
		const struct fz_seg_hdr *s = fz_buf_struct(b, fz_seg_hdr);
		struct fz_seg *seg = &pkt->segs[i];

		if (s == NULL)
			return -1;
		seg->kind = s->kind;
		seg->flags = s->flags;
		seg->data_off = s->data_off;
		seg->buf_len = s->buf_len;
		seg->data_len = s->data_len;
		seg->len = s->len;
		seg->data = fz_buf_take(b, s->len);
		if (s->len > 0 && seg->data == NULL)
			return -1;
	}
	return 0;
}

static int parse_case(struct fz_buf *b, struct fz_case *c)
{
	const struct fz_case_hdr *h = fz_buf_struct(b, fz_case_hdr);
	uint16_t i;

	if (h == NULL)
		return -1;
	if (h->n_ops > FZ_MAX_OPS || h->n_pkts > FZ_MAX_PKTS) {
		errno = EPROTO;
		return -1;
	}
	c->case_id = h->case_id;
	c->tag_lo = h->tag_lo;
	c->tag_hi = h->tag_hi;
	c->flags = h->flags;
	c->timeout_us = h->timeout_us;
	c->expect_pkts = h->expect_pkts;
	c->role = h->role;
	c->tx_flags = h->tx_flags;
	c->n_hw = h->n_hw;
	c->hw_flags = h->hw_flags;
	c->tx = h->tx;
	c->cfg = h->cfg;
	c->n_ops = h->n_ops;
	c->n_pkts = h->n_pkts;
	if (h->n_ops > 0) {
		c->ops = calloc(h->n_ops, sizeof(*c->ops));
		if (c->ops == NULL) {
			errno = ENOMEM;
			return -1;
		}
	}
	if (h->n_pkts > 0) {
		c->pkts = calloc(h->n_pkts, sizeof(*c->pkts));
		if (c->pkts == NULL) {
			errno = ENOMEM;
			return -1;
		}
	}
	if (h->n_hw > 0) {
		c->hw = calloc(h->n_hw, sizeof(*c->hw));
		if (c->hw == NULL) {
			errno = ENOMEM;
			return -1;
		}
	}
	for (i = 0; i < h->n_ops; i++) {
		const struct fz_op_hdr *oh = fz_buf_struct(b, fz_op_hdr);

		if (oh == NULL)
			return -1;
		c->ops[i].opcode = oh->opcode;
		c->ops[i].flags = oh->flags;
		c->ops[i].arg_len = oh->arg_len;
		c->ops[i].args = fz_buf_take(b, oh->arg_len);
		if (oh->arg_len > 0 && c->ops[i].args == NULL)
			return -1;
	}
	for (i = 0; i < h->n_pkts; i++) {
		if (parse_pkt(b, &c->pkts[i]) < 0)
			return -1;
	}
	for (i = 0; i < h->n_hw; i++) {
		const struct fz_hw_desc *hd = fz_buf_struct(b, fz_hw_desc);

		if (hd == NULL)
			return -1;
		c->hw[i].kind = hd->kind;
		c->hw[i].flags = hd->flags;
		c->hw[i].len = hd->len;
		c->hw[i].data = fz_buf_take(b, hd->len);
		if (hd->len > 0 && c->hw[i].data == NULL)
			return -1;
	}
	return 0;
}

int fz_batch_parse(const void *payload, size_t len, struct fz_batch *out)
{
	struct fz_buf b;
	const struct fz_batch_hdr *bh;
	uint32_t i;
	int saved;

	memset(out, 0, sizeof(*out));
	out->frame = malloc(len ? len : 1);
	if (out->frame == NULL) {
		errno = ENOMEM;
		return -1;
	}
	if (len > 0)
		memcpy(out->frame, payload, len);
	fz_buf_init(&b, out->frame, len);
	bh = fz_buf_struct(&b, fz_batch_hdr);
	if (bh == NULL)
		goto bad;
	if (bh->n_cases == 0 || bh->n_cases > FZ_MAX_CASES) {
		errno = EPROTO;
		goto bad;
	}
	out->cases = calloc(bh->n_cases, sizeof(*out->cases));
	if (out->cases == NULL) {
		errno = ENOMEM;
		goto bad;
	}
	out->n_cases = bh->n_cases;
	for (i = 0; i < bh->n_cases; i++) {
		if (parse_case(&b, &out->cases[i]) < 0)
			goto bad;
	}
	return 0;

bad:
	saved = errno;
	fz_batch_free(out);
	errno = saved ? saved : EPROTO;
	return -1;
}

void fz_batch_free(struct fz_batch *b)
{
	uint32_t i;

	if (b->cases != NULL) {
		for (i = 0; i < b->n_cases; i++) {
			free(b->cases[i].ops);
			free(b->cases[i].pkts);
			free(b->cases[i].hw);
		}
		free(b->cases);
	}
	free(b->frame);
	memset(b, 0, sizeof(*b));
}

uint32_t fz_pkt_len(const struct fz_pkt *pkt)
{
	uint32_t total = 0;
	uint8_t i;

	for (i = 0; i < pkt->n_segs; i++)
		total += pkt->segs[i].len;
	return total;
}

/* ---- result builder ----------------------------------------------------- */

void fz_result_init(struct fz_result *r, uint64_t case_id)
{
	memset(r, 0, sizeof(*r));
	r->hdr.case_id = case_id;
	fz_wbuf_init(&r->ops);
	fz_wbuf_init(&r->anoms);
	fz_wbuf_init(&r->tail);
}

void fz_result_free(struct fz_result *r)
{
	fz_wbuf_free(&r->ops);
	fz_wbuf_free(&r->anoms);
	fz_wbuf_free(&r->tail);
}

void fz_result_op(struct fz_result *r, uint16_t opcode, uint16_t status,
		  const void *data, uint32_t len)
{
	struct fz_op_result h;

	h.opcode = opcode;
	h.status = status;
	h.len = len;
	fz_wbuf_put(&r->ops, &h, sizeof(h));
	if (len > 0)
		fz_wbuf_put(&r->ops, data, len);
	r->hdr.n_op_results++;
}

void fz_result_anomaly(struct fz_result *r, uint16_t code, uint16_t severity,
		       const char *fmt, ...)
{
	char text[FZ_ANOM_TEXT_MAX];
	struct fz_anomaly h;
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	if (n < 0)
		n = 0;
	if ((size_t)n >= sizeof(text))
		n = (int)sizeof(text) - 1;
	h.code = code;
	h.severity = severity;
	h.len = (uint32_t)n;
	fz_wbuf_put(&r->anoms, &h, sizeof(h));
	fz_wbuf_put(&r->anoms, text, (size_t)n);
	r->hdr.n_anomalies++;
}

void fz_result_xstat(struct fz_result *r, uint32_t id, int64_t delta)
{
	struct fz_xstat_delta x;

	x.id = id;
	x.reserved = 0;
	x.delta = delta;
	fz_wbuf_put(&r->tail, &x, sizeof(x));
	r->hdr.n_xstats++;
}

void fz_result_cov(struct fz_result *r, const uint32_t *ids, uint32_t n)
{
	if (n > FZ_COV_MAX_IDS) {
		n = FZ_COV_MAX_IDS;
		r->hdr.flags |= FZ_RES_F_COV_TRUNC;
	}
	if (n > 0)
		fz_wbuf_put(&r->tail, ids, (size_t)n * sizeof(*ids));
	r->hdr.n_cov += n;
}

void fz_result_rx(struct fz_result *r, const struct fz_rx_snap *snap,
		  const struct fz_rx_seg *segs, const void *payload)
{
	static const uint8_t zeros[256];

	fz_wbuf_put(&r->tail, snap, sizeof(*snap));
	if (snap->n_segs > 0)
		fz_wbuf_put(&r->tail, segs,
			    (size_t)snap->n_segs * sizeof(*segs));
	if (payload != NULL) {
		fz_wbuf_put(&r->tail, payload, snap->payload_len);
	} else {
		/* the wire always carries payload_len bytes; a missing
		 * capture is sent as zeros and flagged by the caller */
		uint32_t left = snap->payload_len;

		while (left > 0) {
			size_t chunk = left < sizeof(zeros) ? left : sizeof(zeros);

			fz_wbuf_put(&r->tail, zeros, chunk);
			left -= (uint32_t)chunk;
		}
	}
	r->hdr.n_rx++;
}

int fz_result_encode(const struct fz_result *r, struct fz_wbuf *out)
{
	if (r->ops.oom || r->anoms.oom || r->tail.oom) {
		errno = ENOMEM;
		return -1;
	}
	if (fz_wbuf_put(out, &r->hdr, sizeof(r->hdr)) < 0)
		return -1;
	if (fz_wbuf_put(out, r->ops.data, r->ops.len) < 0)
		return -1;
	if (fz_wbuf_put(out, r->anoms.data, r->anoms.len) < 0)
		return -1;
	if (fz_wbuf_put(out, r->tail.data, r->tail.len) < 0)
		return -1;
	return 0;
}

/* ---- tags and hashing ---------------------------------------------------- */

void fz_tag_write(void *dst, uint64_t tag_key, uint64_t case_id, uint32_t seq)
{
	struct fz_tag t;

	t.magic = FZ_TAG_MAGIC ^ (uint32_t)tag_key;
	t.case_id = case_id;
	t.seq = seq;
	memcpy(dst, &t, sizeof(t));
}

int fz_tag_find(const uint8_t *buf, size_t len, size_t scan, uint64_t tag_key,
		uint64_t *case_id, uint32_t *seq)
{
	const uint32_t magic = FZ_TAG_MAGIC ^ (uint32_t)tag_key;
	size_t n = len < scan ? len : scan;
	size_t off;

	if (n < FZ_TAG_LEN)
		return -1;
	for (off = 0; off + FZ_TAG_LEN <= n; off++) {
		uint32_t m;

		memcpy(&m, buf + off, sizeof(m));
		if (m != magic)
			continue;
		if (case_id != NULL)
			memcpy(case_id, buf + off + 4, sizeof(*case_id));
		if (seq != NULL)
			memcpy(seq, buf + off + 12, sizeof(*seq));
		return (int)off;
	}
	return -1;
}

uint32_t fz_fnv1a32(const uint8_t *data, size_t len, uint32_t h)
{
	size_t i;

	for (i = 0; i < len; i++) {
		h ^= data[i];
		h *= 0x01000193u;
	}
	return h;
}

/* ---- other message bodies ------------------------------------------------ */

int fz_encode_worker_info(struct fz_wbuf *w, const struct fz_worker_info *info,
			  const struct fz_kv_u64 *flags, uint32_t n_flags,
			  const struct fz_xstat_name *xstats, uint32_t n_xstats)
{
	struct fz_worker_info copy = *info;

	copy.n_flags = n_flags;
	copy.n_xstats = n_xstats;
	if (fz_wbuf_put(w, &copy, sizeof(copy)) < 0)
		return -1;
	if (n_flags > 0 &&
	    fz_wbuf_put(w, flags, (size_t)n_flags * sizeof(*flags)) < 0)
		return -1;
	if (n_xstats > 0 &&
	    fz_wbuf_put(w, xstats, (size_t)n_xstats * sizeof(*xstats)) < 0)
		return -1;
	return 0;
}

int fz_encode_configure_ack(struct fz_wbuf *w, const struct fz_configure_ack *ack,
			    const struct fz_xstat_name *xstats, uint32_t n_xstats)
{
	struct fz_configure_ack copy = *ack;

	copy.n_xstats = n_xstats;
	if (n_xstats > 0)
		copy.flags |= FZ_CFGACK_F_XSTATS;
	if (fz_wbuf_put(w, &copy, sizeof(copy)) < 0)
		return -1;
	if (n_xstats > 0 &&
	    fz_wbuf_put(w, xstats, (size_t)n_xstats * sizeof(*xstats)) < 0)
		return -1;
	return 0;
}

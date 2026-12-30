/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * pmdfuzz-worker: turning a case's packet description into mbufs.
 *
 * The chain is built with the normal mbuf API first, then the fields the case
 * forces are written straight into the struct. A shadow of the real
 * allocation is kept for every segment so that a forced data_off / data_len /
 * buf_len which would point outside the buffer is refused (the case is
 * reported as rejected) instead of corrupting memory. Around the visible data
 * the headroom and tailroom are filled with a canary byte; checks.c verifies
 * them once the PMD has returned the mbufs.
 */
#include "worker.h"

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

/* ---- external buffers ------------------------------------------------------ */

static void extbuf_free_cb(void *addr, void *opaque)
{
	struct fz_extbuf *e = opaque;

	if (e != NULL)
		e->freed = 1;
	rte_free(addr);
}

struct fz_extbuf *fz_extbuf_alloc(struct fz_worker *w, uint32_t data_size)
{
	struct fz_extbuf *e;
	size_t total;
	void *addr;
	int socket = w->socket_id >= 0 ? w->socket_id : (int)rte_socket_id();

	total = ((size_t)data_size + sizeof(struct rte_mbuf_ext_shared_info) + 63u) &
		~(size_t)63u;
	if (total > UINT16_MAX)
		return NULL; /* buf_len is 16 bit */
	e = calloc(1, sizeof(*e));
	addr = rte_zmalloc_socket("fz_extbuf", total, 64, socket);
	if (e == NULL || addr == NULL) {
		free(e);
		rte_free(addr);
		return NULL;
	}
	e->addr = addr;
	e->size = total;
	e->shinfo = (struct rte_mbuf_ext_shared_info *)
		((uint8_t *)addr + total - sizeof(*e->shinfo));
	e->shinfo->free_cb = extbuf_free_cb;
	e->shinfo->fcb_opaque = e;
	rte_mbuf_ext_refcnt_set(e->shinfo, 1);

	if (w->n_extbufs == w->cap_extbufs) {
		unsigned cap = w->cap_extbufs ? w->cap_extbufs * 2 : 16;
		struct fz_extbuf **grown = realloc(w->extbufs,
						   cap * sizeof(*w->extbufs));

		if (grown == NULL) {
			rte_free(addr);
			free(e);
			return NULL;
		}
		w->extbufs = grown;
		w->cap_extbufs = cap;
	}
	w->extbufs[w->n_extbufs++] = e;
	return e;
}

/*
 * Drop the bookkeeping of external buffers whose callback has run. A buffer
 * the PMD never returned (its mbuf leaked) stays in the list; when too many
 * pile up the oldest are released on the assumption that nothing will touch
 * them again.
 */
void fz_extbuf_forget_all(struct fz_worker *w)
{
	unsigned i, keep = 0;

	for (i = 0; i < w->n_extbufs; i++) {
		struct fz_extbuf *e = w->extbufs[i];

		if (e->freed) {
			free(e);
			continue;
		}
		w->extbufs[keep++] = e;
	}
	w->n_extbufs = keep;
	while (w->n_extbufs > FZ_W_MAX_ORPHAN_EXTBUFS) {
		struct fz_extbuf *e = w->extbufs[0];

		memmove(&w->extbufs[0], &w->extbufs[1],
			(w->n_extbufs - 1) * sizeof(*w->extbufs));
		w->n_extbufs--;
		rte_free(e->addr);
		free(e);
	}
}

/* ---- mbuf field access ----------------------------------------------------- */

static void dyn_set_u64(struct rte_mbuf *m, int off, uint64_t v)
{
	if (off >= 0)
		memcpy((uint8_t *)m + off, &v, sizeof(v));
}

static uint64_t dyn_get_u64(const struct rte_mbuf *m, int off)
{
	uint64_t v = 0;

	if (off >= 0)
		memcpy(&v, (const uint8_t *)m + off, sizeof(v));
	return v;
}

void fz_mbuf_meta_read(const struct fz_worker *w, const struct rte_mbuf *m,
		       struct fz_mbuf_meta *out)
{
	memset(out, 0, sizeof(*out));
	out->set_mask = FZ_M_ALL;
	out->ol_flags = m->ol_flags;
	out->timestamp = dyn_get_u64(m, w->dyn_timestamp);
	out->userdata = dyn_get_u64(m, w->dyn_userdata);
	out->userdata2 = dyn_get_u64(m, w->dyn_userdata2);
	out->packet_type = m->packet_type;
	out->rss = m->hash.rss;
	out->fdir_lo = m->hash.fdir.lo;
	out->fdir_hi = m->hash.fdir.hi;
	out->l2_len = m->l2_len;
	out->l3_len = m->l3_len;
	out->l4_len = m->l4_len;
	out->tso_segsz = m->tso_segsz;
	out->outer_l2_len = m->outer_l2_len;
	out->outer_l3_len = m->outer_l3_len;
	out->vlan_tci = m->vlan_tci;
	out->vlan_tci_outer = m->vlan_tci_outer;
	out->pkt_len = m->pkt_len;
	out->data_len = m->data_len;
	out->nb_segs = m->nb_segs;
	out->refcnt = rte_mbuf_refcnt_read(m);
	out->port = m->port;
	out->priv_size = m->priv_size;
	out->data_off = m->data_off;
	out->buf_len = m->buf_len;
}

/*
 * The mbuf invariants the worker cares about, independent of whether DPDK
 * was built with RTE_LIBRTE_MBUF_DEBUG (which is the only thing that turns
 * rte_mbuf_sanity_check() into real code).
 */
int fz_mbuf_check(const struct rte_mbuf *m, int is_header, char *why, size_t cap)
{
	const struct rte_mbuf *seg = m;
	uint32_t sum = 0;
	uint32_t n = 0;

	if (m == NULL) {
		snprintf(why, cap, "null mbuf");
		return -1;
	}
	while (seg != NULL) {
		if (n >= UINT16_MAX) {
			snprintf(why, cap, "chain longer than 65535 segments");
			return -1;
		}
		if (seg->data_off > seg->buf_len) {
			snprintf(why, cap,
				 "segment %u: data_off %u beyond buf_len %u", n,
				 seg->data_off, seg->buf_len);
			return -1;
		}
		if (seg->data_len > seg->buf_len - seg->data_off) {
			snprintf(why, cap,
				 "segment %u: data_len %u at data_off %u exceeds buf_len %u",
				 n, seg->data_len, seg->data_off, seg->buf_len);
			return -1;
		}
		sum += seg->data_len;
		n++;
		seg = seg->next;
	}
	if (is_header) {
		if (m->nb_segs != n) {
			snprintf(why, cap, "nb_segs is %u, the chain has %u segments",
				 m->nb_segs, n);
			return -1;
		}
		if (m->pkt_len != sum) {
			snprintf(why, cap,
				 "pkt_len is %u, the segments hold %u bytes",
				 m->pkt_len, sum);
			return -1;
		}
		if (rte_mbuf_refcnt_read(m) == 0) {
			snprintf(why, cap, "the head mbuf has refcnt 0");
			return -1;
		}
	}
	return 0;
}

/* ---- building -------------------------------------------------------------- */

static void build_reject(struct fz_run *run, uint32_t pi, const char *fmt, ...)
{
	char text[200];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	fz_run_anomaly(run, FZ_ANOM_BUILD_REJECTED, FZ_SEV_INFO, "packet %u: %s",
		       pi, text);
}

static void build_oom(struct fz_run *run, uint32_t pi)
{
	fz_run_anomaly(run, FZ_ANOM_INTERNAL, FZ_SEV_ERROR,
		       "packet %u: no memory left for the mbufs", pi);
	run->st_error = 1;
}

static void build_cleanup(struct fz_built *b, int linked)
{
	uint8_t i;

	if (linked && b->head != NULL) {
		rte_pktmbuf_free(b->head);
	} else {
		for (i = 0; i < b->n_segs; i++) {
			if (b->segs[i] != NULL)
				rte_pktmbuf_free(b->segs[i]);
		}
	}
	for (i = 0; i < FZ_MAX_SEGS; i++) {
		if (b->parents[i] != NULL) {
			rte_pktmbuf_free(b->parents[i]);
			b->parents[i] = NULL;
		}
	}
	b->head = NULL;
	b->orig = NULL;
	b->n_segs = 0;
}

int fz_build_pkt(struct fz_worker *w, const struct fz_case *c, uint32_t pi,
		 struct fz_built *b, struct fz_run *run)
{
	const struct fz_pkt *p = &c->pkts[pi];
	const struct fz_mbuf_meta *meta = &p->meta;
	struct rte_mbuf *h;
	uint32_t visible = 0;
	int linked = 0;
	uint8_t i;
	char why[200];

	memset(b, 0, sizeof(*b));
	b->topology = p->topology;
	if (p->n_segs == 0 || p->n_segs > FZ_MAX_SEGS || p->n_dyn > FZ_MAX_DYN) {
		build_reject(run, pi, "bad shape (%u segments, %u dynfields)",
			     p->n_segs, p->n_dyn);
		run->st_rejected = 1;
		return -1;
	}
	if (p->topology > FZ_TOPO_EXTBUF) {
		build_reject(run, pi, "unknown topology %u", p->topology);
		run->st_rejected = 1;
		return -1;
	}

	for (i = 0; i < p->n_segs; i++) {
		const struct fz_seg *s = &p->segs[i];
		struct fz_seg_shadow *sh = &b->sh[i];
		struct rte_mbuf *m;
		uint8_t *buf;
		uint32_t real_len, usable, data_off, buf_len, data_len;
		int is_head = (i == 0);

		if (s->len > 0 && s->data == NULL) {
			build_reject(run, pi, "segment %u has no bytes", i);
			goto fail;
		}
		if (s->kind != FZ_SEG_DATA && s->kind != FZ_SEG_EMPTY) {
			build_reject(run, pi, "segment %u: unknown kind %u", i,
				     s->kind);
			goto fail;
		}
		if (s->kind == FZ_SEG_EMPTY && s->len != 0) {
			build_reject(run, pi, "empty segment %u carries %u bytes",
				     i, s->len);
			goto fail;
		}

		/* what the case asks this segment to look like */
		data_off = RTE_PKTMBUF_HEADROOM;
		if (s->data_off != FZ_NO_TAG_OFF)
			data_off = s->data_off;
		if (is_head && (meta->set_mask & FZ_M_DATA_OFF))
			data_off = meta->data_off;
		buf_len = 0;
		if (s->buf_len != 0)
			buf_len = s->buf_len;
		if (is_head && (meta->set_mask & FZ_M_BUF_LEN))
			buf_len = meta->buf_len;
		data_len = s->len;
		if (s->data_len != FZ_NO_DATA_LEN)
			data_len = s->data_len;
		if (is_head && (meta->set_mask & FZ_M_DATA_LEN))
			data_len = meta->data_len;
		if (data_off != RTE_PKTMBUF_HEADROOM || buf_len != 0 ||
		    data_len != s->len)
			b->forced = 1;

		m = rte_pktmbuf_alloc(w->pool);
		if (m == NULL) {
			build_oom(run, pi);
			goto fail;
		}
		b->segs[i] = m;
		b->n_segs = (uint8_t)(i + 1);

		if (p->topology == FZ_TOPO_INDIRECT) {
			b->parents[i] = rte_pktmbuf_alloc(w->pool);
			if (b->parents[i] == NULL) {
				build_oom(run, pi);
				goto fail;
			}
			/* m now points into the parent's buffer */
			rte_pktmbuf_attach(m, b->parents[i]);
		} else if (p->topology == FZ_TOPO_EXTBUF) {
			struct fz_extbuf *ext;
			uint32_t want = data_off + data_len;

			if (want < data_off + s->len)
				want = data_off + s->len;
			if (buf_len > want)
				want = buf_len;
			ext = fz_extbuf_alloc(w, want);
			if (ext == NULL) {
				build_reject(run, pi,
					     "segment %u: no external buffer of %u bytes",
					     i, want);
				goto fail;
			}
			rte_pktmbuf_attach_extbuf(m, ext->addr,
						  rte_malloc_virt2iova(ext->addr),
						  (uint16_t)ext->size,
						  ext->shinfo);
			sh->ext = ext;
		}

		buf = (uint8_t *)m->buf_addr;
		real_len = m->buf_len;
		usable = real_len;
		if (p->topology == FZ_TOPO_EXTBUF)
			usable = real_len - sizeof(struct rte_mbuf_ext_shared_info);
		if (buf_len == 0)
			buf_len = usable;

		/* the buffer must really hold what the mbuf is going to claim */
		if (buf_len > usable) {
			build_reject(run, pi,
				     "segment %u: buf_len %u exceeds the %u byte buffer",
				     i, buf_len, usable);
			goto fail;
		}
		if (data_off > buf_len) {
			build_reject(run, pi,
				     "segment %u: data_off %u beyond buf_len %u",
				     i, data_off, buf_len);
			goto fail;
		}
		if (data_len > buf_len - data_off) {
			build_reject(run, pi,
				     "segment %u: data_off %u + data_len %u exceeds buf_len %u",
				     i, data_off, data_len, buf_len);
			goto fail;
		}
		if (s->len > buf_len - data_off) {
			build_reject(run, pi,
				     "segment %u: %u payload bytes do not fit at data_off %u (buf_len %u)",
				     i, s->len, data_off, buf_len);
			goto fail;
		}

		/* payload, the gap a larger data_len opens, then the canaries */
		if (data_off > 0)
			memset(buf, FZ_W_CANARY_BYTE, data_off);
		if (s->len > 0)
			memcpy(buf + data_off, s->data, s->len);
		if (data_len > s->len)
			memset(buf + data_off + s->len, FZ_W_GAP_BYTE,
			       data_len - s->len);
		if (buf_len > data_off + data_len)
			memset(buf + data_off + data_len, FZ_W_CANARY_BYTE,
			       buf_len - data_off - data_len);

		m->data_off = (uint16_t)data_off;
		m->data_len = (uint16_t)data_len;
		m->buf_len = (uint16_t)buf_len;
		m->pkt_len = data_len;
		visible += data_len;

		sh->buf = buf;
		sh->buf_len = (uint16_t)buf_len;
		sh->data_off = (uint16_t)data_off;
		sh->data_len = (uint16_t)data_len;
		sh->stored = (uint16_t)s->len;
		sh->head_len = (uint16_t)data_off;
		sh->tail_len = (uint16_t)(buf_len - data_off - data_len);
		sh->canary = (c->flags & FZ_CASE_F_NO_CANARY) ? 0 : 1;
		sh->extbuf = p->topology == FZ_TOPO_EXTBUF;
	}

	/* chain, then the header fields of the whole packet */
	for (i = 1; i < p->n_segs; i++)
		b->segs[i - 1]->next = b->segs[i];
	b->head = b->segs[0];
	b->orig = b->head;
	linked = 1;
	h = b->head;
	h->nb_segs = p->n_segs;
	h->pkt_len = visible;
	b->n_owned = (uint16_t)(p->topology == FZ_TOPO_INDIRECT
				? 2 * p->n_segs : p->n_segs);

	/* the tag goes in before anything is cloned */
	if (p->tag_off != FZ_NO_TAG_OFF) {
		uint32_t off = p->tag_off;
		uint32_t start = 0;
		int done = 0;

		if (off + FZ_TAG_LEN > visible) {
			build_reject(run, pi,
				     "tag_off %u + %u bytes is beyond the %u visible bytes",
				     off, FZ_TAG_LEN, visible);
			goto fail;
		}
		for (i = 0; i < p->n_segs; i++) {
			uint32_t end = start + b->sh[i].data_len;

			if (off >= start && off + FZ_TAG_LEN <= end) {
				fz_tag_write(b->sh[i].buf + b->sh[i].data_off +
					     (off - start), w->tag_key,
					     c->case_id, pi);
				done = 1;
				break;
			}
			start = end;
		}
		if (!done) {
			build_reject(run, pi, "the tag at %u spans two segments",
				     off);
			goto fail;
		}
	}

	b->payload_hash = FZ_FNV1A32_INIT;
	for (i = 0; i < p->n_segs; i++)
		b->payload_hash = fz_fnv1a32(b->sh[i].buf + b->sh[i].data_off,
					     b->sh[i].data_len, b->payload_hash);

	h->ol_flags = meta->ol_flags;
	if (p->topology == FZ_TOPO_INDIRECT)
		h->ol_flags |= RTE_MBUF_F_INDIRECT;
	else if (p->topology == FZ_TOPO_EXTBUF)
		h->ol_flags |= RTE_MBUF_F_EXTERNAL;
	h->l2_len = meta->l2_len;
	h->l3_len = meta->l3_len;
	h->l4_len = meta->l4_len;
	h->tso_segsz = meta->tso_segsz;
	h->outer_l2_len = meta->outer_l2_len;
	h->outer_l3_len = meta->outer_l3_len;
	h->vlan_tci = meta->vlan_tci;
	h->vlan_tci_outer = meta->vlan_tci_outer;
	h->packet_type = meta->packet_type;
	h->hash.rss = meta->rss;
	h->hash.fdir.lo = meta->fdir_lo;
	h->hash.fdir.hi = meta->fdir_hi;
	dyn_set_u64(h, w->dyn_timestamp, meta->timestamp);
	dyn_set_u64(h, w->dyn_userdata, meta->userdata);
	dyn_set_u64(h, w->dyn_userdata2, meta->userdata2);
	h->port = w->port_id;

	if (meta->set_mask & FZ_M_PKT_LEN) {
		h->pkt_len = meta->pkt_len;
		b->forced = 1;
	}
	if (meta->set_mask & FZ_M_NB_SEGS) {
		h->nb_segs = meta->nb_segs;
		b->forced = 1;
	}
	if (meta->set_mask & FZ_M_REFCNT) {
		rte_mbuf_refcnt_set(h, meta->refcnt);
		b->forced = 1;
	}
	if (meta->set_mask & FZ_M_PORT)
		h->port = meta->port;
	if (meta->set_mask & FZ_M_PRIV_SIZE)
		h->priv_size = meta->priv_size;

	for (i = 0; i < p->n_dyn; i++) {
		const struct fz_dynfield *d = &p->dyn[i];
		uint8_t raw[8];

		if (d->size != 1 && d->size != 2 && d->size != 4 && d->size != 8) {
			build_reject(run, pi, "dynfield %u: bad size %u", i,
				     d->size);
			goto fail;
		}
		if ((size_t)d->off + d->size > sizeof(struct rte_mbuf)) {
			build_reject(run, pi,
				     "dynfield %u: offset %u + %u bytes is outside the mbuf",
				     i, d->off, d->size);
			goto fail;
		}
		memcpy(raw, &d->value, sizeof(raw));
		memcpy((uint8_t *)h + d->off, raw, d->size);
	}

	b->csum_flags = (meta->ol_flags &
			 (RTE_MBUF_F_TX_IP_CKSUM | RTE_MBUF_F_TX_L4_MASK |
			  RTE_MBUF_F_TX_OUTER_IP_CKSUM |
			  RTE_MBUF_F_TX_OUTER_UDP_CKSUM |
			  RTE_MBUF_F_TX_TCP_SEG | RTE_MBUF_F_TX_UDP_SEG |
			  RTE_MBUF_F_TX_SEC_OFFLOAD | RTE_MBUF_F_TX_MACSEC)) != 0;

	for (i = 0; i < p->n_segs; i++)
		fz_mbuf_meta_read(w, b->segs[i], &b->before[i]);

	if (!(c->flags & FZ_CASE_F_NO_SANITY) && !(p->flags & FZ_PKT_F_NO_SANITY)) {
		if (fz_mbuf_check(h, 1, why, sizeof(why)) != 0)
			fz_run_anomaly_capped(run, &run->n_sanity, FZ_W_CAP_SANITY,
					      FZ_ANOM_SANITY_TX,
					      b->forced ? FZ_SEV_INFO : FZ_SEV_WARN,
					      "packet %u: %s", pi, why);
#ifdef RTE_LIBRTE_MBUF_DEBUG
		rte_mbuf_sanity_check(h, 1);
#endif
	}

	b->owned = 1;
	return 0;

fail:
	build_cleanup(b, linked);
	run->st_rejected = 1;
	return -1;
}

/*
 * Release what the worker still owns of one built chain: the original when
 * the PMD never took it (or only ever held clones of it) and the direct
 * parents of an indirect chain.
 */
void fz_built_release(struct fz_built *b)
{
	uint8_t i;

	if (b->orig != NULL && (b->owned || b->cloned))
		rte_pktmbuf_free(b->orig);
	b->orig = NULL;
	b->head = NULL;
	b->owned = 0;
	for (i = 0; i < FZ_MAX_SEGS; i++) {
		if (b->parents[i] != NULL) {
			rte_pktmbuf_free(b->parents[i]);
			b->parents[i] = NULL;
		}
	}
}

void fz_run_free_owned(struct fz_worker *w, struct fz_run *run)
{
	uint32_t pi;

	(void)w;
	if (run->built == NULL)
		return;
	for (pi = 0; pi < run->n_built; pi++)
		fz_built_release(&run->built[pi]);
}

int fz_run_keep(struct fz_run *run, struct rte_mbuf *m, unsigned n_objs)
{
	if (run->n_pending == run->cap_pending) {
		unsigned cap = run->cap_pending ? run->cap_pending * 2 : 16;
		struct rte_mbuf **pm = realloc(run->pending, cap * sizeof(*pm));
		unsigned *pn = realloc(run->pending_n, cap * sizeof(*pn));

		if (pm == NULL || pn == NULL) {
			free(pm);
			free(pn);
			return -1;
		}
		run->pending = pm;
		run->pending_n = pn;
		run->cap_pending = cap;
	}
	run->pending[run->n_pending] = m;
	run->pending_n[run->n_pending] = n_objs;
	run->n_pending++;
	return 0;
}

void fz_run_release_pending(struct fz_worker *w, struct fz_run *run)
{
	unsigned i;

	(void)w;
	for (i = 0; i < run->n_pending; i++)
		rte_pktmbuf_free(run->pending[i]);
	run->n_pending = 0;
}

/* Pool objects the worker owns right now and that the PMD cannot have. */
unsigned fz_run_held(const struct fz_run *run)
{
	unsigned held = 0;
	uint32_t pi;

	if (run->built != NULL) {
		for (pi = 0; pi < run->n_built; pi++) {
			const struct fz_built *b = &run->built[pi];

			if (b->orig != NULL && (b->owned || b->cloned))
				held += b->n_owned;
		}
	}
	for (pi = 0; pi < run->n_pending; pi++)
		held += run->pending_n[pi];
	return held;
}

/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Building the case's mbufs, and the scratch table the mbuf operations use.
 *
 * The rules are the ones the real worker applies (agent/worker/builder.c):
 * build with the normal API, then force the fields the case overrides, and
 * refuse anything whose buffer could not really hold what the mbuf would
 * claim. What is forced beyond that (pkt_len, nb_segs, refcnt ...) is left
 * inconsistent on purpose: that is what the PMD is being tested with.
 */
#include "fz_mock.h"

#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#define FZ_M_GAP_BYTE 0x5Au

/* ---- external buffers ------------------------------------------------------ */

static void fz_m_extbuf_free(void *addr, void *opaque)
{
	struct fz_m_extbuf *e = opaque;

	if (e != NULL)
		e->freed = 1;
	rte_free(addr);
}

struct fz_m_extbuf *fz_m_extbuf_alloc(struct fz_mock *m, uint32_t data_size)
{
	struct fz_m_extbuf *e;
	size_t total;
	void *addr;

	total = ((size_t)data_size + sizeof(struct rte_mbuf_ext_shared_info) + 63u) &
		~(size_t)63u;
	if (total > UINT16_MAX)
		return NULL;            /* buf_len is 16 bit */
	e = calloc(1, sizeof(*e));
	addr = rte_zmalloc("fz_mock_extbuf", total, 64);
	if (e == NULL || addr == NULL) {
		free(e);
		rte_free(addr);
		return NULL;
	}
	e->addr = addr;
	e->size = total;
	e->shinfo = (struct rte_mbuf_ext_shared_info *)
		((uint8_t *)addr + total - sizeof(*e->shinfo));
	e->shinfo->free_cb = fz_m_extbuf_free;
	e->shinfo->fcb_opaque = e;
	rte_mbuf_ext_refcnt_set(e->shinfo, 1);

	if (m->n_extbufs == m->cap_extbufs) {
		unsigned cap = m->cap_extbufs ? m->cap_extbufs * 2 : 16;
		struct fz_m_extbuf **grown = realloc(m->extbufs,
						     cap * sizeof(*m->extbufs));

		if (grown == NULL) {
			rte_free(addr);
			free(e);
			return NULL;
		}
		m->extbufs = grown;
		m->cap_extbufs = cap;
	}
	m->extbufs[m->n_extbufs++] = e;
	return e;
}

/*
 * Called at the start of a case, once nothing can reference the previous
 * case's external buffers any more: every buffer must have come back through
 * the free callback.
 */
void fz_m_extbuf_check(struct fz_mock *m, struct fz_result *res)
{
	unsigned i;

	for (i = 0; i < m->n_extbufs; i++) {
		struct fz_m_extbuf *e = m->extbufs[i];

		if (!e->freed) {
			fz_result_anomaly(res, FZ_ANOM_MBUF_LEAK, FZ_SEV_ERROR,
					  "external buffer %u was never freed", i);
			rte_free(e->addr);
		}
		free(e);
	}
	m->n_extbufs = 0;
}

/* ---- reading and checking mbufs -------------------------------------------- */

void fz_m_meta_read(const struct rte_mbuf *mb, struct fz_mbuf_meta *out)
{
	memset(out, 0, sizeof(*out));
	out->set_mask = FZ_M_ALL;
	out->ol_flags = mb->ol_flags;
	out->packet_type = mb->packet_type;
	out->rss = mb->hash.rss;
	out->fdir_lo = mb->hash.fdir.lo;
	out->fdir_hi = mb->hash.fdir.hi;
	out->l2_len = mb->l2_len;
	out->l3_len = mb->l3_len;
	out->l4_len = mb->l4_len;
	out->tso_segsz = mb->tso_segsz;
	out->outer_l2_len = mb->outer_l2_len;
	out->outer_l3_len = mb->outer_l3_len;
	out->vlan_tci = mb->vlan_tci;
	out->vlan_tci_outer = mb->vlan_tci_outer;
	out->pkt_len = mb->pkt_len;
	out->data_len = mb->data_len;
	out->nb_segs = mb->nb_segs;
	out->refcnt = rte_mbuf_refcnt_read(mb);
	out->port = mb->port;
	out->priv_size = mb->priv_size;
	out->data_off = mb->data_off;
	out->buf_len = mb->buf_len;
}

/*
 * The mbuf invariants the harness cares about, checked without relying on
 * RTE_LIBRTE_MBUF_DEBUG (which is what turns rte_mbuf_sanity_check() into
 * real code). Same rules as the worker's fz_mbuf_check().
 */
int fz_m_mbuf_check(const struct rte_mbuf *mb, int is_header, char *why, size_t cap)
{
	const struct rte_mbuf *seg = mb;
	uint32_t sum = 0;
	uint32_t n = 0;

	if (mb == NULL) {
		snprintf(why, cap, "null mbuf");
		return -1;
	}
	while (seg != NULL) {
		if (n >= UINT16_MAX) {
			snprintf(why, cap, "chain longer than 65535 segments");
			return -1;
		}
		if (seg->data_off > seg->buf_len) {
			snprintf(why, cap, "segment %u: data_off %u beyond buf_len %u",
				 n, seg->data_off, seg->buf_len);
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
		if (mb->nb_segs != n) {
			snprintf(why, cap, "nb_segs is %u, the chain has %u segments",
				 mb->nb_segs, n);
			return -1;
		}
		if (mb->pkt_len != sum) {
			snprintf(why, cap, "pkt_len is %u, the segments hold %u bytes",
				 mb->pkt_len, sum);
			return -1;
		}
		if (rte_mbuf_refcnt_read(mb) == 0) {
			snprintf(why, cap, "the head mbuf has refcnt 0");
			return -1;
		}
	}
	return 0;
}

/* FNV-1a over the bytes the chain points at, never past the buffers. */
uint32_t fz_m_chain_hash(const struct rte_mbuf *head)
{
	const struct rte_mbuf *seg = head;
	uint32_t h = FZ_FNV1A32_INIT;
	uint32_t n = 0;

	while (seg != NULL && n < 65536u) {
		uint32_t avail = seg->data_off <= seg->buf_len ?
					 seg->buf_len - seg->data_off : 0;
		uint32_t len = seg->data_len < avail ? seg->data_len : avail;

		if (len > 0)
			h = fz_fnv1a32((const uint8_t *)seg->buf_addr + seg->data_off,
				       len, h);
		seg = seg->next;
		n++;
	}
	return h;
}

/* ---- scratch table --------------------------------------------------------- */

/* A handle is the slot index, as the protocol says ("handles are indices into
 * the worker's scratch table"). */
uint64_t fz_m_scratch_put(struct fz_mock *m, struct rte_mbuf *mb)
{
	uint32_t i;

	for (i = 0; i < FZ_M_MAX_SCRATCH; i++) {
		if (m->scratch[i] == NULL) {
			m->scratch[i] = mb;
			m->scratch_last = (int)i;
			return i;
		}
	}
	return UINT64_MAX;
}

void fz_m_scratch_release(struct fz_mock *m)
{
	uint32_t i;

	for (i = 0; i < FZ_M_MAX_SCRATCH; i++) {
		if (m->scratch[i] != NULL) {
			rte_pktmbuf_free(m->scratch[i]);
			m->scratch[i] = NULL;
		}
	}
	m->scratch_last = -1;
}

/* ---- building -------------------------------------------------------------- */

static void fz_m_build_reject(struct fz_m_run *run, uint32_t pi, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));

static void fz_m_build_reject(struct fz_m_run *run, uint32_t pi, const char *fmt, ...)
{
	char text[200];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	fz_result_anomaly(run->res, FZ_ANOM_BUILD_REJECTED, FZ_SEV_INFO,
			  "packet %u: %s", pi, text);
}

static void fz_m_build_oom(struct fz_m_run *run, uint32_t pi)
{
	fz_result_anomaly(run->res, FZ_ANOM_INTERNAL, FZ_SEV_ERROR,
			  "packet %u: no memory left for the mbufs", pi);
	run->st_error = 1;
}

/* Release a chain that was not linked yet (or was rejected). */
static void fz_m_build_cleanup(struct fz_m_chain *ch, int linked)
{
	uint8_t i;

	if (linked && ch->head != NULL) {
		rte_pktmbuf_free(ch->head);
	} else {
		for (i = 0; i < ch->n_segs; i++) {
			if (ch->segs[i] != NULL)
				rte_pktmbuf_free(ch->segs[i]);
		}
	}
	for (i = 0; i < FZ_MAX_SEGS; i++) {
		if (ch->sh[i].parent != NULL) {
			rte_pktmbuf_free(ch->sh[i].parent);
			ch->sh[i].parent = NULL;
		}
	}
	ch->head = NULL;
	ch->n_segs = 0;
}

static int fz_m_build_one(struct fz_mock *m, const struct fz_case *c, uint32_t pi,
			  struct fz_m_chain *ch, struct fz_m_run *run)
{
	const struct fz_pkt *p = &c->pkts[pi];
	const struct fz_mbuf_meta *meta = &p->meta;
	struct rte_mbuf *h;
	uint32_t visible = 0;
	int linked = 0;
	uint8_t i;
	char why[200];

	memset(ch, 0, sizeof(*ch));
	ch->topology = p->topology;
	ch->pkt = (uint16_t)pi;
	if (p->n_segs == 0 || p->n_segs > FZ_MAX_SEGS || p->n_dyn > FZ_MAX_DYN) {
		fz_m_build_reject(run, pi, "bad shape (%u segments, %u dynfields)",
				  p->n_segs, p->n_dyn);
		return -1;
	}
	if (p->topology > FZ_TOPO_EXTBUF) {
		fz_m_build_reject(run, pi, "unknown topology %u", p->topology);
		return -1;
	}

	for (i = 0; i < p->n_segs; i++) {
		const struct fz_seg *s = &p->segs[i];
		struct fz_m_seg *sh = &ch->sh[i];
		struct rte_mbuf *mb;
		uint8_t *buf;
		uint32_t real_len, usable, data_off, buf_len, data_len;
		int is_head = (i == 0);

		if (s->len > 0 && s->data == NULL) {
			fz_m_build_reject(run, pi, "segment %u has no bytes", i);
			goto fail;
		}
		if (s->kind != FZ_SEG_DATA && s->kind != FZ_SEG_EMPTY) {
			fz_m_build_reject(run, pi, "segment %u: unknown kind %u", i,
					  s->kind);
			goto fail;
		}
		if (s->kind == FZ_SEG_EMPTY && s->len != 0) {
			fz_m_build_reject(run, pi,
					  "empty segment %u carries %u bytes", i, s->len);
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
			ch->forced = 1;

		mb = rte_pktmbuf_alloc(m->mp);
		if (mb == NULL) {
			fz_m_build_oom(run, pi);
			goto fail;
		}
		ch->segs[i] = mb;
		ch->n_segs = (uint8_t)(i + 1);

		if (p->topology == FZ_TOPO_INDIRECT) {
			sh->parent = rte_pktmbuf_alloc(m->mp);
			if (sh->parent == NULL) {
				fz_m_build_oom(run, pi);
				goto fail;
			}
			/* mb now points into the parent's buffer */
			rte_pktmbuf_attach(mb, sh->parent);
		} else if (p->topology == FZ_TOPO_EXTBUF) {
			struct fz_m_extbuf *ext;
			uint32_t want = data_off + data_len;

			if (want < data_off + s->len)
				want = data_off + s->len;
			if (buf_len > want)
				want = buf_len;
			ext = fz_m_extbuf_alloc(m, want);
			if (ext == NULL) {
				fz_m_build_reject(run, pi,
						  "segment %u: no external buffer of %u bytes",
						  i, want);
				goto fail;
			}
			rte_pktmbuf_attach_extbuf(mb, ext->addr,
						  rte_mem_virt2iova(ext->addr),
						  (uint16_t)ext->size, ext->shinfo);
			sh->ext = ext;
		}

		buf = (uint8_t *)mb->buf_addr;
		real_len = mb->buf_len;
		usable = real_len;
		if (p->topology == FZ_TOPO_EXTBUF)
			usable = real_len - (uint32_t)sizeof(struct rte_mbuf_ext_shared_info);
		if (buf_len == 0)
			buf_len = usable;

		/* the buffer must really hold what the mbuf is going to claim */
		if (buf_len > usable) {
			fz_m_build_reject(run, pi,
					  "segment %u: buf_len %u exceeds the %u byte buffer",
					  i, buf_len, usable);
			goto fail;
		}
		if (data_off > buf_len) {
			fz_m_build_reject(run, pi,
					  "segment %u: data_off %u beyond buf_len %u",
					  i, data_off, buf_len);
			goto fail;
		}
		if (data_len > buf_len - data_off) {
			fz_m_build_reject(run, pi,
					  "segment %u: data_off %u + data_len %u exceeds buf_len %u",
					  i, data_off, data_len, buf_len);
			goto fail;
		}
		if (s->len > buf_len - data_off) {
			fz_m_build_reject(run, pi,
					  "segment %u: %u payload bytes do not fit at data_off %u (buf_len %u)",
					  i, s->len, data_off, buf_len);
			goto fail;
		}

		/* headroom canary, payload, the gap a larger data_len opens,
		 * tailroom canary */
		if (data_off > 0)
			memset(buf, FZ_M_CANARY, data_off);
		if (s->len > 0)
			memcpy(buf + data_off, s->data, s->len);
		if (data_len > s->len)
			memset(buf + data_off + s->len, FZ_M_GAP_BYTE, data_len - s->len);
		if (buf_len > data_off + data_len)
			memset(buf + data_off + data_len, FZ_M_CANARY,
			       buf_len - data_off - data_len);

		mb->data_off = (uint16_t)data_off;
		mb->data_len = (uint16_t)data_len;
		mb->buf_len = (uint16_t)buf_len;
		mb->pkt_len = data_len;
		visible += data_len;

		sh->buf = buf;
		sh->real_len = real_len;
		sh->buf_len = (uint16_t)buf_len;
		sh->data_off = (uint16_t)data_off;
		sh->data_len = (uint16_t)data_len;
		sh->canary = (c->flags & FZ_CASE_F_NO_CANARY) ? 0 : 1;
	}

	/* chain, then the header fields of the whole packet */
	for (i = 1; i < p->n_segs; i++)
		ch->segs[i - 1]->next = ch->segs[i];
	ch->head = ch->segs[0];
	linked = 1;
	h = ch->head;
	h->nb_segs = p->n_segs;
	h->pkt_len = visible;

	/* the tag goes in before anything is cloned */
	if (p->tag_off != FZ_NO_TAG_OFF) {
		uint32_t off = p->tag_off;
		uint32_t start = 0;
		int done = 0;

		if (off + FZ_TAG_LEN > visible) {
			fz_m_build_reject(run, pi,
					  "tag_off %u + %u bytes is beyond the %u visible bytes",
					  off, FZ_TAG_LEN, visible);
			goto fail;
		}
		for (i = 0; i < p->n_segs; i++) {
			uint32_t end = start + ch->sh[i].data_len;

			if (off >= start && off + FZ_TAG_LEN <= end) {
				fz_tag_write(ch->sh[i].buf + ch->sh[i].data_off +
					     (off - start), m->tag_key, c->case_id, pi);
				done = 1;
				break;
			}
			start = end;
		}
		if (!done) {
			fz_m_build_reject(run, pi, "the tag at %u spans two segments", off);
			goto fail;
		}
	}

	ch->hash_before = FZ_FNV1A32_INIT;
	for (i = 0; i < p->n_segs; i++)
		ch->hash_before = fz_fnv1a32(ch->sh[i].buf + ch->sh[i].data_off,
					     ch->sh[i].data_len, ch->hash_before);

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
	h->port = 0;
	/* 24.11 has no timestamp / userdata members: the values go into the
	 * dynamic fields the mock registered under those names */
	if (m->dyn_timestamp >= 0)
		memcpy((uint8_t *)h + m->dyn_timestamp, &meta->timestamp, sizeof(uint64_t));
	if (m->dyn_userdata >= 0)
		memcpy((uint8_t *)h + m->dyn_userdata, &meta->userdata, sizeof(uint64_t));
	if (m->dyn_userdata2 >= 0)
		memcpy((uint8_t *)h + m->dyn_userdata2, &meta->userdata2, sizeof(uint64_t));

	if (meta->set_mask & FZ_M_PKT_LEN) {
		h->pkt_len = meta->pkt_len;
		ch->forced = 1;
	}
	if (meta->set_mask & FZ_M_NB_SEGS) {
		h->nb_segs = meta->nb_segs;
		ch->forced = 1;
	}
	if (meta->set_mask & FZ_M_REFCNT) {
		rte_mbuf_refcnt_set(h, meta->refcnt);
		ch->forced = 1;
	}
	if (meta->set_mask & FZ_M_PORT)
		h->port = meta->port;
	if (meta->set_mask & FZ_M_PRIV_SIZE)
		h->priv_size = meta->priv_size;

	for (i = 0; i < p->n_dyn; i++) {
		const struct fz_dynfield *d = &p->dyn[i];
		uint8_t raw[8];

		if (d->size != 1 && d->size != 2 && d->size != 4 && d->size != 8) {
			fz_m_build_reject(run, pi, "dynfield %u: bad size %u", i, d->size);
			goto fail;
		}
		if ((size_t)d->off + d->size > sizeof(struct rte_mbuf)) {
			fz_m_build_reject(run, pi,
					  "dynfield %u: offset %u + %u bytes is outside the mbuf",
					  i, d->off, d->size);
			goto fail;
		}
		memcpy(raw, &d->value, sizeof(raw));
		memcpy((uint8_t *)h + d->off, raw, d->size);
	}

	for (i = 0; i < p->n_segs; i++)
		fz_m_meta_read(ch->segs[i], &ch->before[i]);

	if (!(c->flags & FZ_CASE_F_NO_SANITY) && !(p->flags & FZ_PKT_F_NO_SANITY)) {
		if (fz_m_mbuf_check(h, 1, why, sizeof(why)) != 0)
			fz_m_anomaly_capped(run, &run->n_sanity, FZ_M_CAP_SANITY,
					    FZ_ANOM_SANITY_TX,
					    ch->forced ? FZ_SEV_INFO : FZ_SEV_WARN,
					    "packet %u: %s", pi, why);
	}

	ch->owned = 1;
	return 0;

fail:
	fz_m_build_cleanup(ch, linked);
	return -1;
}

/*
 * Build every copy of every packet: each packet `repeat` times, and the whole
 * list `tx.cycles` times. A copy the builder refuses leaves a hole (head ==
 * NULL) and is reported; the others still go to the PMD.
 */
int fz_m_build_case(struct fz_mock *m, const struct fz_case *c, struct fz_m_run *run)
{
	uint32_t cycles = c->tx.cycles ? c->tx.cycles : 1;
	uint32_t cy, pi, k;
	int built = 0;

	run->base_mp = rte_mempool_avail_count(m->mp);
	run->base_cpy = rte_mempool_avail_count(m->cpy_mp);
	if (c->n_pkts == 0)
		goto out;

	for (cy = 0; cy < cycles; cy++) {
		for (pi = 0; pi < c->n_pkts; pi++) {
			uint32_t copies = c->pkts[pi].repeat ? c->pkts[pi].repeat : 1;

			for (k = 0; k < copies; k++) {
				struct fz_m_chain *ch;

				if (run->n_chains >= FZ_M_MAX_PKTS) {
					fz_result_anomaly(run->res, FZ_ANOM_BUILD_REJECTED,
							  FZ_SEV_INFO,
							  "more than %u packets in one case",
							  FZ_M_MAX_PKTS);
					run->st_rejected = 1;
					goto out;
				}
				if (run->n_chains == run->cap_chains) {
					uint32_t cap = run->cap_chains ? run->cap_chains * 2 : 16;
					struct fz_m_chain *grown = realloc(run->chains,
									    cap * sizeof(*grown));

					if (grown == NULL) {
						fz_result_anomaly(run->res, FZ_ANOM_INTERNAL,
								  FZ_SEV_ERROR, "no memory for the chains");
						run->st_error = 1;
						goto out;
					}
					run->chains = grown;
					run->cap_chains = cap;
				}
				ch = &run->chains[run->n_chains];
				if (fz_m_build_one(m, c, pi, ch, run) == 0) {
					run->n_chains++;
					built++;
				} else {
					run->st_rejected = 1;
				}
				fz_m_heartbeat(m);
			}
		}
	}
out:
	run->built_mp = rte_mempool_avail_count(m->mp);
	run->built_cpy = rte_mempool_avail_count(m->cpy_mp);
	return built;
}

/*
 * Free what the harness still owns. A chain the PMD took (owned == 0) is left
 * alone: the PMD's own free path, or the queue teardown, returns it. The
 * parents of indirect segments are deferred to the start of the next case,
 * when no indirect mbuf can point at them any more.
 */
void fz_m_chains_free(struct fz_mock *m, struct fz_m_run *run)
{
	uint32_t ci;
	uint8_t i;

	for (ci = 0; ci < run->n_chains; ci++) {
		struct fz_m_chain *ch = &run->chains[ci];

		if (ch->head == NULL)
			continue;
		if (ch->owned)
			rte_pktmbuf_free(ch->head);
		ch->head = NULL;
		for (i = 0; i < ch->n_segs; i++) {
			if (ch->sh[i].parent == NULL)
				continue;
			if (m->n_parents == m->cap_parents) {
				unsigned cap = m->cap_parents ? m->cap_parents * 2 : 16;
				struct rte_mbuf **grown = realloc(m->parents,
								   cap * sizeof(*grown));

				if (grown == NULL) {
					rte_pktmbuf_free(ch->sh[i].parent);
					continue;
				}
				m->parents = grown;
				m->cap_parents = cap;
			}
			m->parents[m->n_parents++] = ch->sh[i].parent;
			run->n_deferred++;
			ch->sh[i].parent = NULL;
		}
	}
}

/* At the start of a case: nothing references the deferred parents any more. */
void fz_m_parents_release(struct fz_mock *m)
{
	unsigned i;

	for (i = 0; i < m->n_parents; i++)
		rte_pktmbuf_free(m->parents[i]);
	m->n_parents = 0;
}

/*
 * NO_FREE: an mbuf the PMD did not take stays allocated on purpose, so the
 * next case's leak check is the one that sees it. The mbufs are released at
 * the start of the next case.
 */
int fz_m_keep(struct fz_mock *m, struct rte_mbuf *mb)
{
	if (m->n_pending == m->cap_pending) {
		unsigned cap = m->cap_pending ? m->cap_pending * 2 : 16;
		struct rte_mbuf **grown = realloc(m->pending, cap * sizeof(*grown));

		if (grown == NULL)
			return -1;
		m->pending = grown;
		m->cap_pending = cap;
	}
	m->pending[m->n_pending++] = mb;
	return 0;
}

void fz_m_pending_release(struct fz_mock *m)
{
	unsigned i;

	for (i = 0; i < m->n_pending; i++)
		rte_pktmbuf_free(m->pending[i]);
	m->n_pending = 0;
}

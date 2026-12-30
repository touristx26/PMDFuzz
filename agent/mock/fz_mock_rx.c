/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * The INJECT role: write the case's completion entries where the device
 * would have written them, run the PMD's receive function on the fake ring,
 * and report what came out.
 *
 * The three entry forms and the selection rule are described in
 * docs/MOCK_DESIGN.md; pmdfuzz/mock/cqe.py builds the bytes.
 */
#include "fz_mock.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

struct fz_m_rxed {
	struct rte_mbuf *mb;
	uint32_t slot;
};

/* What the device would have DMA'd into the buffer behind the entry. */
static void fz_m_fill_slot(struct rte_mbuf *mb, const struct fz_hw *fill)
{
	uint8_t *p = (uint8_t *)mb->buf_addr + mb->data_off;
	uint32_t len = mb->data_off <= mb->buf_len ? mb->buf_len - mb->data_off : 0;
	uint32_t i;

	if (fill == NULL || fill->len == 0) {
		memset(p, 0, len);
		return;
	}
	for (i = 0; i < len; i++)
		p[i] = fill->data[i % fill->len];
}

static void fz_m_snap(struct fz_mock *m, struct fz_m_run *run, struct rte_mbuf *head)
{
	const struct fz_case *c = run->c;
	const struct rte_mbuf *mb = head;
	struct fz_rx_snap snap;
	struct fz_rx_seg segs[FZ_MAX_SEGS];
	uint8_t cap[FZ_M_MAX_CAPTURE];
	uint8_t scan[FZ_M_TAG_SCAN];
	uint32_t n = 0, total = 0, scan_len = 0, hash = FZ_FNV1A32_INIT;
	int capture = (c->flags & FZ_CASE_F_CAPTURE_FULL) != 0;
	int bad = 0, truncated = 0;
	char why[200];

	memset(&snap, 0, sizeof(snap));
	memset(segs, 0, sizeof(segs));
	while (mb != NULL && n < 65536u) {
		uint32_t avail = mb->data_off <= mb->buf_len ?
					 mb->buf_len - mb->data_off : 0;
		uint32_t len = mb->data_len <= avail ? mb->data_len : avail;
		const uint8_t *p = (const uint8_t *)mb->buf_addr + mb->data_off;

		if (len != mb->data_len)
			bad = 1;
		if (n < FZ_MAX_SEGS) {
			segs[n].data_off = mb->data_off;
			segs[n].data_len = mb->data_len;
			segs[n].buf_len = mb->buf_len;
		}
		if (total < FZ_M_MAX_CAPTURE) {
			uint32_t take = len;

			if (take > FZ_M_MAX_CAPTURE - total)
				take = FZ_M_MAX_CAPTURE - total;
			if (capture)
				memcpy(cap + total, p, take);
			hash = fz_fnv1a32(p, take, hash);
			if (take < len)
				truncated = 1;
		} else {
			truncated = 1;
		}
		if (scan_len < FZ_M_TAG_SCAN) {
			uint32_t take = len;

			if (take > FZ_M_TAG_SCAN - scan_len)
				take = FZ_M_TAG_SCAN - scan_len;
			memcpy(scan + scan_len, p, take);
			scan_len += take;
		}
		total += len;
		n++;
		mb = mb->next;
	}
	if (mb != NULL)
		bad = 1;                    /* the chain is longer than 65535 */

	if (n > FZ_MAX_SEGS) {
		fz_result_anomaly(run->res, FZ_ANOM_INTERNAL, FZ_SEV_WARN,
				  "a received chain has %u segments, only %u are reported",
				  n, FZ_MAX_SEGS);
		bad = 1;
	}

	fz_m_meta_read(head, &snap.meta);
	snap.rx_ns = fz_real_ns();
	snap.queue = 0;
	snap.n_segs = n < FZ_MAX_SEGS ? n : FZ_MAX_SEGS;
	snap.payload_len = total < FZ_M_MAX_CAPTURE ? total : FZ_M_MAX_CAPTURE;
	snap.payload_hash = hash;
	snap.tag_off = FZ_NO_TAG_OFF;
	{
		uint64_t tag_case = 0;
		uint32_t tag_seq = 0;
		int off = fz_tag_find(scan, scan_len, FZ_M_TAG_SCAN, m->tag_key,
				      &tag_case, &tag_seq);

		if (off >= 0) {
			snap.tag_case = tag_case;
			snap.tag_seq = tag_seq;
			snap.tag_off = (uint16_t)off;
			snap.flags |= FZ_RX_F_TAG_OK;
		}
	}
	if (truncated || !capture)
		snap.flags |= FZ_RX_F_TRUNCATED;

	if (fz_m_mbuf_check(head, 1, why, sizeof(why)) != 0) {
		fz_m_anomaly_capped(run, &run->n_rx_sanity, FZ_M_CAP_SANITY,
				    FZ_ANOM_SANITY_RX, FZ_SEV_WARN, "%s", why);
		bad = 1;
	}
	if (bad)
		snap.flags |= FZ_RX_F_SANITY_BAD;

	fz_result_rx(run->res, &snap, segs, capture ? cap : NULL);
}

/* Mark the ring slots whose mbufs the receive function handed out. */
static void fz_m_mark_chain(struct fz_mock *m, struct fz_m_run *run,
			    struct rte_mbuf *head, struct fz_m_rxed **rxed,
			    uint32_t *n_rxed, uint32_t *cap_rxed, uint32_t *next)
{
	struct fz_m_rxq *r = &m->rxq;
	struct hinic3_rxq *q = &r->q;
	struct rte_mbuf *seg = head;
	uint32_t k = 0;

	while (seg != NULL && k < 65536u) {
		uint32_t slot = (*next + k) & q->q_mask;

		if (r->rx_info[slot].mbuf != seg) {
			/* not in ring order: look the mbuf up */
			uint32_t s;

			slot = UINT32_MAX;
			for (s = 0; s < q->q_depth; s++) {
				if (r->rx_info[s].mbuf == seg) {
					slot = s;
					break;
				}
			}
			if (slot == UINT32_MAX) {
				fz_result_anomaly(run->res, FZ_ANOM_INTERNAL, FZ_SEV_ERROR,
						  "the receive function returned an mbuf that is not on the ring");
				run->st_error = 1;
				return;
			}
			fz_result_anomaly(run->res, FZ_ANOM_INTERNAL, FZ_SEV_WARN,
					  "the receive function returned the mbuf of slot %u out of order",
					  slot);
		}
		if (*n_rxed == *cap_rxed) {
			uint32_t cap = *cap_rxed ? *cap_rxed * 2 : 64;
			struct fz_m_rxed *grown = realloc(*rxed, cap * sizeof(*grown));

			if (grown == NULL) {
				fz_result_anomaly(run->res, FZ_ANOM_INTERNAL, FZ_SEV_ERROR,
						  "no memory for the received mbufs");
				run->st_error = 1;
				return;
			}
			*rxed = grown;
			*cap_rxed = cap;
		}
		(*rxed)[*n_rxed].mb = seg;
		(*rxed)[*n_rxed].slot = slot;
		(*n_rxed)++;
		if (r->done[slot] != 0)
			fz_result_anomaly(run->res, FZ_ANOM_INTERNAL, FZ_SEV_ERROR,
					  "the mbuf of slot %u was returned twice", slot);
		else
			r->done[slot] = 1;
		k++;
		seg = seg->next;
	}
	*next += k;
}

void fz_m_run_inject(struct fz_mock *m, struct fz_m_run *run)
{
	const struct fz_case *c = run->c;
	struct fz_m_rxq *r = &m->rxq;
	struct hinic3_rxq *q = &r->q;
	const struct fz_hw *fill = NULL;
	struct fz_m_rxed *rxed = NULL;
	struct rte_mbuf *pkts[FZ_M_RX_BURST];
	uint32_t n_rxed = 0, cap_rxed = 0, next = 0, n_cqe = 0, written = 0;
	uint32_t i, k, calls = 0, leaked = 0;
	uint16_t cons0, consumed;
	int verbatim = (c->hw_flags & FZ_HW_F_VERBATIM) != 0;
	int err;

	if (m->data.nb_rx_queues == 0) {
		fz_result_anomaly(run->res, FZ_ANOM_INTERNAL, FZ_SEV_ERROR,
				  "the port has no receive queue (nb_rx_q is 0)");
		run->st_error = 1;
		return;
	}
	for (i = 0; i < c->n_hw; i++) {
		if (c->hw[i].kind == FZ_HW_CQE)
			n_cqe++;
		else if (c->hw[i].kind == FZ_HW_FILL && fill == NULL)
			fill = &c->hw[i];
	}
	err = fz_m_rxq_setup(m, n_cqe);
	if (err != 0) {
		fz_result_anomaly(run->res, FZ_ANOM_BUILD_REJECTED, FZ_SEV_INFO,
				  "cannot set up the receive ring for %u entries: %s",
				  n_cqe, strerror(-err));
		run->st_rejected = 1;
		return;
	}
	cons0 = q->cons_idx;
	/* the queue starts from zero, so the per-case deltas do too */
	fz_m_xstats_read(m, run->xs_before);

	/* the device writes the payload bytes first, then the entries */
	for (i = 0; i < q->q_depth; i++)
		fz_m_fill_slot(r->rx_info[i].mbuf, fill);

	for (i = 0; i < c->n_hw; i++) {
		const struct fz_hw *h = &c->hw[i];
		uint32_t slot, len;

		if (h->kind != FZ_HW_CQE)
			continue;
		slot = (cons0 + written) & q->q_mask;
		if (r->integrated) {
			/* big-endian dwords at the head of the buffer; the
			 * scalar receive function reads no owner bit here */
			len = h->len > FZ_M_COMPACT_MAX ? FZ_M_COMPACT_MAX : h->len;
			if (h->len > FZ_M_COMPACT_MAX)
				fz_result_anomaly(run->res, FZ_ANOM_INTERNAL, FZ_SEV_INFO,
						  "entry %u is %u bytes, only %u fit the buffer head",
						  written, h->len, FZ_M_COMPACT_MAX);
			if (len > 0)
				memcpy(r->cqe_addrs[slot], h->data, len);
		} else {
			uint8_t raw[FZ_M_CQE_SLOT];
			uint32_t *w = (uint32_t *)(void *)&r->cqe[slot];

			memset(raw, 0, sizeof(raw));
			len = h->len > FZ_M_CQE_SLOT ? FZ_M_CQE_SLOT : h->len;
			if (h->len > FZ_M_CQE_SLOT)
				fz_result_anomaly(run->res, FZ_ANOM_INTERNAL, FZ_SEV_INFO,
						  "entry %u is %u bytes, the slot holds %u",
						  written, h->len, FZ_M_CQE_SLOT);
			if (len > 0)
				memcpy(raw, h->data, len);
			if (verbatim) {
				memcpy(w, raw, FZ_M_CQE_SLOT);
			} else {
				/* the dwords are host order; the owner bit is
				 * bit 31 of the first one (RXDONE) */
				uint32_t v;

				memcpy(&v, raw, sizeof(v));
				v |= 1u << 31;
				memcpy(raw, &v, sizeof(v));
				for (k = 0; k < FZ_M_CQE_FIELDS / sizeof(uint32_t); k++) {
					memcpy(&v, raw + k * sizeof(v), sizeof(v));
					w[k] = hinic3_hw_be32(v);
				}
			}
		}
		written++;
	}

	/* the integrated form goes by the consumer index writeback: everything
	 * up to this index has been delivered */
	if (r->integrated)
		r->ci_wb->dw1.value = hinic3_hw_be32(
			(uint32_t)((cons0 + written) & q->q_mask) << 16);

	for (;;) {
		uint16_t n = fz_m_rx_fn(m)(q, pkts, FZ_M_RX_BURST);

		if (n == 0)
			break;
		for (i = 0; i < n; i++) {
			run->rx_count++;
			if (run->rx_count <= FZ_M_MAX_SNAP) {
				fz_m_snap(m, run, pkts[i]);
			} else if (run->rx_count == FZ_M_MAX_SNAP + 1) {
				fz_result_anomaly(run->res, FZ_ANOM_INTERNAL, FZ_SEV_INFO,
						  "more than %u packets, the rest is not reported",
						  FZ_M_MAX_SNAP);
			}
			fz_m_mark_chain(m, run, pkts[i], &rxed, &n_rxed, &cap_rxed, &next);
			fz_m_heartbeat(m);
		}
		if (++calls > (uint32_t)q->q_depth + FZ_M_RX_PAD)
			break;
	}

	/* slots the receive function moved over without returning the mbuf */
	consumed = (uint16_t)(q->cons_idx - cons0);
	for (i = 0; i < consumed; i++) {
		uint32_t slot = (cons0 + i) & q->q_mask;

		if (r->done[slot] == 0 && r->rx_info[slot].mbuf != NULL)
			leaked++;
	}
	if (leaked > 0)
		fz_result_anomaly(run->res, FZ_ANOM_MBUF_LEAK, FZ_SEV_WARN,
				  "the receive function advanced over %u slots without returning their mbufs",
				  leaked);

	/* free what was handed out, one segment at a time so that an mbuf the
	 * PMD returned twice is not freed twice */
	for (i = 0; i < n_rxed; i++) {
		struct rte_mbuf *mb = rxed[i].mb;

		if (r->done[rxed[i].slot] == 2)
			continue;
		r->done[rxed[i].slot] = 2;
		mb->next = NULL;
		rte_pktmbuf_free(mb);
	}
	free(rxed);
	fz_m_rxq_release(m);
}

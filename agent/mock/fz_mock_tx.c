/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * The transmit role: hand the case's mbufs to the PMD's xmit function on the
 * fake queue, complete the fake ring, let the PMD's own reclaim free what it
 * took, and check what it did in between.
 */
#include "fz_mock.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define FZ_M_NO_CHAIN UINT32_MAX

void fz_m_run_tx(struct fz_mock *m, struct fz_m_run *run)
{
	const struct fz_case *c = run->c;
	struct fz_m_txq *t = &m->txq;
	uint32_t ci, i, nb_tx;

	fz_m_txq_reset(m);
	/* the queue starts from zero, so the per-case deltas do too */
	fz_m_xstats_read(m, run->xs_before);
	if (m->data.nb_tx_queues == 0) {
		fz_result_anomaly(run->res, FZ_ANOM_INTERNAL, FZ_SEV_ERROR,
				  "the port has no transmit queue (nb_tx_q is 0)");
		run->st_error = 1;
		return;
	}

	run->offered = calloc(FZ_M_MAX_PKTS + 1, sizeof(*run->offered));
	run->offer_chain = calloc(FZ_M_MAX_PKTS + 1, sizeof(*run->offer_chain));
	if (run->offered == NULL || run->offer_chain == NULL) {
		fz_result_anomaly(run->res, FZ_ANOM_INTERNAL, FZ_SEV_ERROR,
				  "no memory for the burst array");
		run->st_error = 1;
		return;
	}

	for (ci = 0; ci < run->n_chains; ci++) {
		struct fz_m_chain *ch = &run->chains[ci];

		if (ch->head == NULL)
			continue;
		if (ch->topology == FZ_TOPO_CLONE || (c->tx_flags & FZ_TX_F_CLONE_SEND)) {
			uint32_t n = 1, k;

			if (ch->topology == FZ_TOPO_CLONE && c->pkts[ch->pkt].clone_count > 1)
				n = c->pkts[ch->pkt].clone_count;
			for (k = 0; k < n && run->n_offered < FZ_M_MAX_PKTS; k++) {
				struct rte_mbuf *cl = rte_pktmbuf_clone(ch->head, m->mp);

				if (cl == NULL) {
					fz_result_anomaly(run->res, FZ_ANOM_INTERNAL,
							  FZ_SEV_ERROR, "packet %u: clone failed",
							  ch->pkt);
					run->st_error = 1;
					break;
				}
				run->offered[run->n_offered] = cl;
				run->offer_chain[run->n_offered] = ci;
				run->n_offered++;
			}
			ch->cloned = 1;
		} else {
			run->offered[run->n_offered] = ch->head;
			run->offer_chain[run->n_offered] = ci;
			run->n_offered++;
		}
		fz_m_heartbeat(m);
	}

	if ((c->tx_flags & FZ_TX_F_DUMMY_TAIL) && run->n_offered < FZ_M_MAX_PKTS) {
		struct rte_mbuf *dm = rte_pktmbuf_alloc(m->mp);

		if (dm != NULL) {
			if (rte_pktmbuf_append(dm, FZ_M_DUMMY_LEN) != NULL) {
				memset(rte_pktmbuf_mtod(dm, uint8_t *), FZ_M_RING_POISON,
				       FZ_M_DUMMY_LEN);
				run->offered[run->n_offered] = dm;
				run->offer_chain[run->n_offered] = FZ_M_NO_CHAIN;
				run->n_offered++;
			} else {
				rte_pktmbuf_free(dm);
			}
		}
	}

	if (run->n_offered == 0)
		return;

	nb_tx = fz_m_tx_fn(m)(&t->q, run->offered, (uint16_t)run->n_offered);
	run->tx_sent = nb_tx;
	run->tx_not_sent = run->n_offered - nb_tx;
	for (i = 0; i < nb_tx; i++) {
		ci = run->offer_chain[i];
		if (ci == FZ_M_NO_CHAIN)
			continue;
		run->chains[ci].sent = 1;
		if (!run->chains[ci].cloned)
			run->chains[ci].owned = 0;      /* the PMD owns it now */
	}

	if (nb_tx < run->n_offered) {
		fz_m_anomaly_capped(run, &run->n_tx_reject, FZ_M_CAP_TX_REJECT,
				    FZ_ANOM_TX_REJECT, FZ_SEV_WARN,
				    "offered %u mbufs, the PMD accepted %u",
				    run->n_offered, nb_tx);
		run->st_partial = 1;
		for (i = nb_tx; i < run->n_offered; i++) {
			struct rte_mbuf *mb = run->offered[i];
			uint32_t owner = run->offer_chain[i];

			if (owner != FZ_M_NO_CHAIN && !run->chains[owner].cloned)
				run->chains[owner].owned = 0;
			if ((c->tx_flags & FZ_TX_F_NO_FREE) && fz_m_keep(m, mb) == 0)
				continue;
			rte_pktmbuf_free(mb);
		}
	}

	/* what the PMD did to the mbufs and to the ring, before its reclaim
	 * path resets anything */
	fz_m_check_structs(run, run->res);
	fz_m_check_wqe(m, run);

	if (!(c->flags & FZ_CASE_F_NO_DRAIN)) {
		fz_m_txq_complete(m);
		hinic3_tx_done_cleanup(&t->q, 0);
		if (t->q.cons_idx != t->q.prod_idx) {
			fz_result_anomaly(run->res, FZ_ANOM_TX_TIMEOUT, FZ_SEV_ERROR,
					  "the PMD still holds %u wqebbs after the ring completed",
					  (unsigned)(uint16_t)(t->q.prod_idx - t->q.cons_idx));
			run->st_timeout = 1;
		}
	} else {
		fz_result_anomaly(run->res, FZ_ANOM_TX_TIMEOUT, FZ_SEV_INFO,
				  "reclaim skipped by FZ_CASE_F_NO_DRAIN");
	}

	run->tx_freed = (rte_mempool_avail_count(m->mp) - run->built_mp) +
			(rte_mempool_avail_count(m->cpy_mp) - run->built_cpy);
	fz_m_check_canaries(run, run->res);
}

/* ---- what the PMD wrote into the mbufs ------------------------------------- */

#define FZ_M_CMP(field, fmt)                                                       \
	do {                                                                       \
		if (now.field != was.field)                                        \
			fz_m_anomaly_capped(run, &run->n_struct, FZ_M_CAP_STRUCT,  \
					    FZ_ANOM_STRUCT_MODIFIED, FZ_SEV_ERROR, \
					    "packet %u segment %u: " #field " changed from " \
					    fmt " to " fmt, ch->pkt, k,              \
					    (unsigned long long)was.field,           \
					    (unsigned long long)now.field);          \
	} while (0)

void fz_m_check_structs(struct fz_m_run *run, struct fz_result *res)
{
	uint32_t i;
	uint8_t k;

	(void)res;
	for (i = 0; i < run->tx_sent; i++) {
		uint32_t ci = run->offer_chain[i];
		struct fz_m_chain *ch;
		const struct rte_mbuf *mb = run->offered[i];
		uint64_t mask = 0;

		if (ci == FZ_M_NO_CHAIN)
			continue;
		ch = &run->chains[ci];
		if (ch->cloned)
			mask = RTE_MBUF_F_INDIRECT;   /* clones carry this bit */

		for (k = 0; k < ch->n_segs && mb != NULL; k++, mb = mb->next) {
			const struct fz_mbuf_meta was = ch->before[k];
			struct fz_mbuf_meta now;

			fz_m_meta_read(mb, &now);
			/* the SP620 IPinIP path clears this bit itself
			 * (hinic3_pmd_tx.c:868-872) */
			if ((now.ol_flags & ~mask) !=
			    (was.ol_flags & ~mask & ~RTE_MBUF_F_TX_OUTER_IP_CKSUM))
				fz_m_anomaly_capped(run, &run->n_struct, FZ_M_CAP_STRUCT,
						    FZ_ANOM_STRUCT_MODIFIED, FZ_SEV_ERROR,
						    "packet %u segment %u: ol_flags changed from 0x%llx to 0x%llx",
						    ch->pkt, k,
						    (unsigned long long)was.ol_flags,
						    (unsigned long long)now.ol_flags);
			FZ_M_CMP(packet_type, "%llu");
			FZ_M_CMP(rss, "%llu");
			FZ_M_CMP(fdir_lo, "%llu");
			FZ_M_CMP(fdir_hi, "%llu");
			FZ_M_CMP(l2_len, "%llu");
			FZ_M_CMP(l3_len, "%llu");
			FZ_M_CMP(l4_len, "%llu");
			FZ_M_CMP(tso_segsz, "%llu");
			FZ_M_CMP(outer_l2_len, "%llu");
			FZ_M_CMP(outer_l3_len, "%llu");
			FZ_M_CMP(vlan_tci, "%llu");
			FZ_M_CMP(vlan_tci_outer, "%llu");
			FZ_M_CMP(data_len, "%llu");
			FZ_M_CMP(data_off, "%llu");
			FZ_M_CMP(buf_len, "%llu");
			FZ_M_CMP(priv_size, "%llu");
			FZ_M_CMP(port, "%llu");
			if (k == 0 && !ch->cloned) {
				FZ_M_CMP(pkt_len, "%llu");
				FZ_M_CMP(nb_segs, "%llu");
				FZ_M_CMP(refcnt, "%llu");
			}
		}

		/* a clone shares its data with the original: the PMD must not
		 * write there (it does write checksums for offloaded packets) */
		if (ch->cloned && ch->sent && fz_m_chain_hash(ch->head) != ch->hash_before)
			fz_m_anomaly_capped(run, &run->n_struct, FZ_M_CAP_STRUCT,
					    FZ_ANOM_STRUCT_MODIFIED, FZ_SEV_ERROR,
					    "packet %u: the PMD modified data shared with a clone (refcnt > 1)",
					    ch->pkt);
	}
}

/* ---- what the PMD wrote into the send queue -------------------------------- */

void fz_m_check_wqe(struct fz_mock *m, struct fz_m_run *run)
{
	struct fz_m_txq *t = &m->txq;
	uint32_t i;

	for (i = 0; i < t->q.q_depth; i++) {
		const struct hinic3_tx_info *ti = &t->tx_info[i];
		const struct hinic3_sq_wqe_desc *hdr;
		const struct hinic3_sq_bufdesc *bd;
		const struct rte_mbuf *seg, *cpy, *cur;
		uint32_t ctrl, nb, extended, lens, nseg, k, j;
		uint64_t addr;

		if (ti->mbuf == NULL)
			continue;
		hdr = (const struct hinic3_sq_wqe_desc *)
			(t->wqe + (size_t)i * t->q.wqebb_size);
		ctrl = hinic3_hw_cpu32(hdr->ctrl_len);
		nb = SQ_CTRL_GET(ctrl, BUFDESC_NUM);
		extended = SQ_CTRL_GET(ctrl, EXTENDED);

		/* the first segment is described by the header itself */
		seg = ti->mbuf;
		lens = seg->data_len;
		nseg = 1;
		addr = ((uint64_t)hinic3_hw_cpu32(hdr->hi_addr) << 32) |
		       hinic3_hw_cpu32(hdr->lo_addr);
		if ((ctrl & SQ_CTRL_BD0_LEN_MASK) != seg->data_len ||
		    addr != rte_mbuf_data_iova(seg))
			fz_m_anomaly_capped(run, &run->n_wqe, FZ_M_CAP_WQE, FZ_ANOM_INTERNAL,
					    FZ_SEV_ERROR,
					    "wqe-check: wqe %u header describes len %u addr 0x%llx, the mbuf has len %u iova 0x%llx",
					    i, ctrl & SQ_CTRL_BD0_LEN_MASK,
					    (unsigned long long)addr, seg->data_len,
					    (unsigned long long)rte_mbuf_data_iova(seg));
		seg = seg->next;
		cpy = ti->cpy_mbuf;

		/* then one buffer descriptor per further segment, and per copy
		 * mbuf the PMD made for a chain that was too long */
		for (k = 1; extended && (seg != NULL || cpy != NULL) && k < 512; k++) {
			uint32_t wqe = (i + 2 + (k - 1)) & t->q.q_mask;

			bd = (const struct hinic3_sq_bufdesc *)
				(t->wqe + (size_t)wqe * t->q.wqebb_size);
			cur = seg != NULL ? seg : cpy;
			addr = ((uint64_t)hinic3_hw_cpu32(bd->hi_addr) << 32) |
			       hinic3_hw_cpu32(bd->lo_addr);
			if (hinic3_hw_cpu32(bd->len) != cur->data_len ||
			    addr != rte_mbuf_data_iova(cur))
				fz_m_anomaly_capped(run, &run->n_wqe, FZ_M_CAP_WQE,
						    FZ_ANOM_INTERNAL, FZ_SEV_ERROR,
						    "wqe-check: wqe %u descriptor %u has len %u addr 0x%llx, the segment has len %u iova 0x%llx",
						    i, k, hinic3_hw_cpu32(bd->len),
						    (unsigned long long)addr, cur->data_len,
						    (unsigned long long)rte_mbuf_data_iova(cur));
			lens += cur->data_len;
			nseg++;
			if (seg != NULL)
				seg = seg->next;
			else
				cpy = cpy->next;
		}

		/* a compact-task compact WQE leaves BUFDESC_NUM at zero */
		if ((nb ? nb : 1) != nseg)
			fz_m_anomaly_capped(run, &run->n_wqe, FZ_M_CAP_WQE, FZ_ANOM_INTERNAL,
					    FZ_SEV_ERROR,
					    "wqe-check: wqe %u announces %u segments, %u were described",
					    i, nb ? nb : 1, nseg);

		/* only meaningful when the case did not force the lengths */
		if (lens != ti->mbuf->pkt_len) {
			for (j = 0; j < run->tx_sent; j++) {
				uint32_t ci = run->offer_chain[j];

				if (ci == FZ_M_NO_CHAIN || run->offered[j] != ti->mbuf)
					continue;
				if (!run->chains[ci].forced)
					fz_m_anomaly_capped(run, &run->n_wqe, FZ_M_CAP_WQE,
							    FZ_ANOM_INTERNAL, FZ_SEV_ERROR,
							    "wqe-check: wqe %u describes %u bytes, pkt_len is %u",
							    i, lens, ti->mbuf->pkt_len);
				break;
			}
		}
	}
}

/* ---- canaries --------------------------------------------------------------- */

static void fz_m_canary_region(struct fz_m_run *run, const struct fz_m_chain *ch,
			       uint8_t k, const uint8_t *p, uint32_t len, const char *what)
{
	uint32_t i;

	for (i = 0; i < len; i++) {
		if (p[i] == FZ_M_CANARY)
			continue;
		fz_m_anomaly_capped(run, &run->n_canary, FZ_M_CAP_CANARY, FZ_ANOM_CANARY,
				    FZ_SEV_ERROR,
				    "packet %u segment %u: %s canary at %u: expected %02x found %02x",
				    ch->pkt, k, what, i, FZ_M_CANARY, p[i]);
		return;
	}
}

void fz_m_check_canaries(struct fz_m_run *run, struct fz_result *res)
{
	uint32_t ci;
	uint8_t k;

	(void)res;
	for (ci = 0; ci < run->n_chains; ci++) {
		const struct fz_m_chain *ch = &run->chains[ci];

		if (ch->head == NULL)
			continue;
		for (k = 0; k < ch->n_segs; k++) {
			const struct fz_m_seg *sh = &ch->sh[k];

			if (!sh->canary || sh->buf == NULL)
				continue;
			if (sh->ext != NULL && sh->ext->freed)
				continue;       /* the buffer is gone */
			/* the builder wrote the canaries up to the declared
			 * buf_len, which is what the check covers as well */
			if (sh->data_off > 0)
				fz_m_canary_region(run, ch, k, sh->buf, sh->data_off,
						   "headroom");
			if (sh->buf_len > (uint32_t)sh->data_off + sh->data_len)
				fz_m_canary_region(run, ch, k,
						   sh->buf + sh->data_off + sh->data_len,
						   (uint32_t)sh->buf_len - sh->data_off -
						   sh->data_len,
						   "tailroom");
		}
	}
}

/* ---- pools and counters ----------------------------------------------------- */

void fz_m_check_pool(struct fz_mock *m, struct fz_m_run *run)
{
	unsigned avail = rte_mempool_avail_count(m->mp);
	unsigned expect = run->base_mp - m->n_pending - run->n_deferred;
	unsigned cpy = rte_mempool_avail_count(m->cpy_mp);

	if (avail != expect)
		fz_result_anomaly(run->res, FZ_ANOM_MBUF_LEAK, FZ_SEV_ERROR,
				  "the pool holds %u mbufs, %u were expected (%u kept by the case, %u indirect parents deferred)",
				  avail, expect, m->n_pending, run->n_deferred);
	if (cpy != run->base_cpy)
		fz_result_anomaly(run->res, FZ_ANOM_MBUF_LEAK, FZ_SEV_ERROR,
				  "the copy pool holds %u mbufs, %u were expected",
				  cpy, run->base_cpy);
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
	if (rte_mempool_obj_audit(m->mp) != 0)
		fz_result_anomaly(run->res, FZ_ANOM_POOL_AUDIT, FZ_SEV_ERROR,
				  "rte_mempool_obj_audit() found a damaged object");
	if (rte_mempool_obj_audit(m->cpy_mp) != 0)
		fz_result_anomaly(run->res, FZ_ANOM_POOL_AUDIT, FZ_SEV_ERROR,
				  "rte_mempool_obj_audit() found a damaged object in the copy pool");
#endif
}

void fz_m_check_xstats(struct fz_mock *m, struct fz_m_run *run)
{
	const struct fz_xstat_name *names;
	uint64_t now[FZ_XS_COUNT];
	uint32_t n = 0, i;

	fz_m_xstats_read(m, now);
	names = fz_m_xstat_names(&n);
	for (i = 0; i < n && i < FZ_XS_COUNT; i++) {
		int64_t delta = (int64_t)(now[i] - run->xs_before[i]);

		if (delta == 0)
			continue;
		if (run->n_xstat++ < FZ_M_CAP_XSTAT)
			fz_result_xstat(run->res, names[i].id, delta);
		if (delta < 0)
			fz_result_anomaly(run->res, FZ_ANOM_XSTAT, FZ_SEV_WARN,
					  "%s went backwards by %lld", names[i].name,
					  (long long)-delta);
	}
}

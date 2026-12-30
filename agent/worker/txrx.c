/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * pmdfuzz-worker: executing cases.
 *
 * One case is: apply the port configuration, run the operations, build and
 * send the packets, wait for the PMD to hand the mbufs back (and look at what
 * it did to them on the way), optionally receive, then check the counters,
 * the pool and the link. Every wait is bounded.
 */
#include "worker.h"

#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

/* ---- anomalies ------------------------------------------------------------- */

static void anomaly_v(struct fz_run *run, uint16_t code, uint16_t severity,
		      const char *fmt, va_list ap)
{
	char text[512];

	vsnprintf(text, sizeof(text), fmt, ap);
	if ((int)severity > run->worst_sev)
		run->worst_sev = (int)severity;
	fz_result_anomaly(run->res, code, severity, "%s", text);
}

void fz_run_anomaly(struct fz_run *run, uint16_t code, uint16_t severity,
		    const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	anomaly_v(run, code, severity, fmt, ap);
	va_end(ap);
}

void fz_run_anomaly_capped(struct fz_run *run, unsigned *counter, unsigned cap,
			   uint16_t code, uint16_t severity, const char *fmt, ...)
{
	va_list ap;

	if (*counter >= cap)
		return;
	(*counter)++;
	va_start(ap, fmt);
	anomaly_v(run, code, severity, fmt, ap);
	va_end(ap);
}

/* ---- waiting --------------------------------------------------------------- */

static void wait_ns(struct fz_worker *w, uint64_t ns)
{
	uint64_t until = fz_mono_ns() + ns;

	while (fz_mono_ns() < until) {
		fz_heartbeat(w);
		rte_pause();
	}
}

/*
 * A packet whose only purpose is to make the PMD run its TX free path. Some
 * PMDs hand mbufs back only from inside tx_burst, once enough descriptors
 * have been used. The packet carries a tag with case id UINT64_MAX so that a
 * receiver can tell it apart from the case's own packets.
 */
static void send_dummy(struct fz_worker *w, uint16_t q)
{
	struct rte_mbuf *m = rte_pktmbuf_alloc(w->pool);
	struct rte_ether_addr mac;
	uint8_t *p;

	if (m == NULL)
		return;
	p = (uint8_t *)rte_pktmbuf_append(m, FZ_W_DUMMY_LEN);
	if (p == NULL) {
		rte_pktmbuf_free(m);
		return;
	}
	memset(p, 0, FZ_W_DUMMY_LEN);
	if (rte_eth_macaddr_get(w->port_id, &mac) == 0) {
		memcpy(p, mac.addr_bytes, 6);
		memcpy(p + 6, mac.addr_bytes, 6);
	}
	p[12] = 0x88; /* locally administered EtherType */
	p[13] = 0xB5;
	fz_tag_write(p + 14, w->tag_key, FZ_W_DUMMY_TAG_CASE, 0);
	m->port = w->port_id;
	if (rte_eth_tx_burst(w->port_id, q, &m, 1) == 0)
		rte_pktmbuf_free(m);
}

/* Wait for the pool count to stop moving (mbufs a previous case left behind
 * coming back), then return it. */
static unsigned pool_settled(struct fz_worker *w)
{
	unsigned prev = rte_mempool_avail_count(w->pool);
	uint64_t deadline = fz_mono_ns() + 50000000ull;

	for (;;) {
		unsigned cur;

		wait_ns(w, 200000ull);
		cur = rte_mempool_avail_count(w->pool);
		if (cur == prev || fz_mono_ns() >= deadline)
			return cur;
		prev = cur;
	}
}

/* ---- transmit -------------------------------------------------------------- */

static unsigned chain_len(const struct rte_mbuf *m)
{
	unsigned n = 0;

	for (; m != NULL && n < FZ_MAX_SEGS; m = m->next)
		n++;
	return n;
}

/*
 * Every copy that goes on the wire gets its own freshly built chain, so the
 * PMD never sees the same mbuf twice. The first FZ_W_MAX_CHAINS chains are
 * recorded (canaries and struct snapshots are checked for them); further
 * copies are built, sent and forgotten.
 */
static void tx_phase(struct fz_worker *w, struct fz_run *run)
{
	const struct fz_case *c = run->c;
	const int keep_unsent = (c->tx_flags & FZ_TX_F_NO_FREE) != 0 ||
				(c->flags & FZ_CASE_F_KEEP_MBUFS) != 0;
	const int clone_send = (c->tx_flags & FZ_TX_F_CLONE_SEND) != 0;
	uint32_t cycles = c->tx.cycles ? c->tx.cycles : 1;
	struct fz_built *scratch = NULL;
	uint64_t need = 0;
	uint32_t cyc, pi, rep, k;

	if (c->n_pkts == 0)
		return;
	if (!w->started) {
		fz_run_anomaly(run, FZ_ANOM_INTERNAL, FZ_SEV_WARN,
			       "the port is not started, nothing was sent");
		return;
	}
	if (run->txq >= w->nb_tx_q) {
		fz_run_anomaly(run, FZ_ANOM_INTERNAL, FZ_SEV_WARN,
			       "tx queue %u is not configured (the port has %u)",
			       run->txq, w->nb_tx_q);
		return;
	}

	for (pi = 0; pi < c->n_pkts; pi++)
		need += c->pkts[pi].repeat ? c->pkts[pi].repeat : 1;
	need *= cycles;
	run->n_slots = need < FZ_W_MAX_CHAINS ? (uint32_t)need : FZ_W_MAX_CHAINS;
	run->built = calloc(run->n_slots, sizeof(*run->built));
	if (run->built == NULL) {
		fz_run_anomaly(run, FZ_ANOM_INTERNAL, FZ_SEV_ERROR,
			       "no memory for %u packet descriptions", run->n_slots);
		run->st_error = 1;
		return;
	}

	for (cyc = 0; cyc < cycles; cyc++) {
		for (pi = 0; pi < c->n_pkts; pi++) {
			const struct fz_pkt *p = &c->pkts[pi];
			uint32_t copies = p->repeat ? p->repeat : 1;

			for (rep = 0; rep < copies; rep++) {
				struct fz_built *b;
				uint32_t clones = 0;
				int recorded = run->n_built < run->n_slots;

				if (recorded) {
					b = &run->built[run->n_built++];
				} else {
					if (scratch == NULL)
						scratch = calloc(1, sizeof(*scratch));
					if (scratch == NULL) {
						fz_run_anomaly(run, FZ_ANOM_INTERNAL,
							       FZ_SEV_ERROR,
							       "no memory for a packet description");
						run->st_error = 1;
						goto out;
					}
					b = scratch;
				}
				if (fz_build_pkt(w, c, pi, b, run) != 0)
					continue;
				if (b->topology == FZ_TOPO_CLONE)
					clones = p->clone_count ? p->clone_count : 1;
				else if (clone_send)
					clones = 1;

				for (k = 0; k < (clones ? clones : 1); k++) {
					struct rte_mbuf *m;
					uint16_t nb;

					if (clones != 0) {
						m = rte_pktmbuf_clone(b->orig, w->pool);
						if (m == NULL) {
							fz_run_anomaly(run, FZ_ANOM_INTERNAL,
								       FZ_SEV_ERROR,
								       "packet %u: cannot clone the mbuf",
								       pi);
							run->st_error = 1;
							continue;
						}
						b->cloned = 1;
					} else {
						m = b->head;
					}
					nb = rte_eth_tx_burst(w->port_id, run->txq,
							      &m, 1);
					if (nb == 1) {
						run->tx_sent++;
						b->sent = 1;
						if (clones == 0)
							b->owned = 0;
						continue;
					}
					run->tx_not_sent++;
					run->st_partial = 1;
					fz_run_anomaly_capped(run, &run->n_tx_reject,
							      FZ_W_CAP_TX_REJECT,
							      FZ_ANOM_TX_REJECT,
							      FZ_SEV_WARN,
							      "tx queue %u refused packet %u (copy %u of %u, cycle %u of %u)",
							      run->txq, pi, rep + 1,
							      copies, cyc + 1, cycles);
					if (clones != 0) {
						if (!keep_unsent ||
						    fz_run_keep(run, m,
								chain_len(m)) < 0)
							rte_pktmbuf_free(m);
					} else if (keep_unsent &&
						   fz_run_keep(run, b->head,
							       b->n_owned) == 0) {
						b->head = NULL;
						b->orig = NULL;
						b->owned = 0;
					} else {
						rte_pktmbuf_free(b->head);
						b->head = NULL;
						b->orig = NULL;
						b->owned = 0;
					}
				}
				if (!recorded)
					fz_built_release(b);
			}
		}
		if (c->tx.gap_us != 0 && cyc + 1 < cycles)
			wait_ns(w, (uint64_t)c->tx.gap_us * 1000ull);
	}
	if (c->tx_flags & FZ_TX_F_DUMMY_TAIL)
		send_dummy(w, run->txq);
out:
	free(scratch);
}

/*
 * Wait for the PMD to hand every mbuf back, then look at what it did to
 * them. First the PMD's own reclaim is given a short grace period; the
 * mbufs are inspected before anything else can allocate from the pool; only
 * then are dummy packets used to push a PMD that frees from inside tx_burst.
 */
static void drain_phase(struct fz_worker *w, struct fz_run *run)
{
	const struct fz_case *c = run->c;
	uint32_t drain_us = c->tx.drain_us ? c->tx.drain_us : FZ_W_DEFAULT_DRAIN_US;
	uint64_t t0 = fz_mono_ns();
	uint64_t grace_end = t0 + (uint64_t)FZ_W_GRACE_US * 1000ull;
	uint64_t deadline = t0 + (uint64_t)drain_us * 1000ull;
	uint64_t next_cleanup = t0;
	uint64_t next_dummy = grace_end;
	unsigned dummies = 0;
	unsigned held = fz_run_held(run);
	unsigned target;
	uint64_t now;

	if (!w->started)
		return;
	target = held < run->baseline ? run->baseline - held : 0;

	for (;;) {
		fz_heartbeat(w);
		if (rte_mempool_avail_count(w->pool) >= target)
			break;
		now = fz_mono_ns();
		if (now >= grace_end)
			break;
		if (now >= next_cleanup) {
			(void)rte_eth_tx_done_cleanup(w->port_id, run->txq, 0);
			next_cleanup = now + (uint64_t)FZ_W_CLEANUP_GAP_US * 1000ull;
		}
		rte_pause();
	}

	fz_check_canaries(run, run->res);
	fz_check_structs(w, run);

	if (c->flags & FZ_CASE_F_NO_DRAIN) {
		w->settle_needed = 1;
		return;
	}
	for (;;) {
		fz_heartbeat(w);
		if (rte_mempool_avail_count(w->pool) >= target)
			break;
		now = fz_mono_ns();
		if (now >= deadline) {
			run->st_timeout = 1;
			break;
		}
		if (now >= next_cleanup) {
			(void)rte_eth_tx_done_cleanup(w->port_id, run->txq, 0);
			next_cleanup = now + (uint64_t)FZ_W_CLEANUP_GAP_US * 1000ull;
		}
		if (now >= next_dummy && dummies < FZ_W_MAX_DUMMIES) {
			send_dummy(w, run->txq);
			dummies++;
			next_dummy = now + (uint64_t)FZ_W_DUMMY_GAP_US * 1000ull;
		}
		rte_pause();
	}
	if (run->st_timeout) {
		unsigned avail = rte_mempool_avail_count(w->pool);

		fz_run_anomaly(run, FZ_ANOM_TX_TIMEOUT, FZ_SEV_ERROR,
			       "%u mbufs were not returned within %u us",
			       avail < target ? target - avail : 0, drain_us);
		w->settle_needed = 1;
	} else if (dummies > 0) {
		fz_run_anomaly(run, FZ_ANOM_TX_TIMEOUT, FZ_SEV_INFO,
			       "the PMD handed the mbufs back only after %u more packets were sent",
			       dummies);
	}
}

/* ---- receive --------------------------------------------------------------- */

static void rx_snapshot(struct fz_worker *w, struct fz_run *run,
			struct rte_mbuf *m, uint16_t queue)
{
	const struct fz_case *c = run->c;
	const int full = (c->flags & FZ_CASE_F_CAPTURE_FULL) != 0;
	struct fz_rx_snap snap;
	struct fz_rx_seg segs[FZ_MAX_SEGS];
	const struct rte_mbuf *seg;
	uint32_t n = 0;
	uint32_t plen = 0;
	uint32_t copied = 0;
	uint32_t hash = FZ_FNV1A32_INIT;
	uint16_t flags = 0;
	uint8_t head[FZ_W_TAG_SCAN];
	size_t got = 0;
	size_t want;
	uint64_t tag_case = 0;
	uint32_t tag_seq = 0;
	int matched;
	int off;
	char why[200];

	memset(&snap, 0, sizeof(snap));
	fz_mbuf_meta_read(w, m, &snap.meta);
	for (seg = m; seg != NULL && n < FZ_MAX_SEGS; seg = seg->next) {
		segs[n].data_off = seg->data_off;
		segs[n].data_len = seg->data_len;
		segs[n].buf_len = seg->buf_len;
		segs[n].reserved = 0;
		hash = fz_fnv1a32(rte_pktmbuf_mtod(seg, const uint8_t *),
				  seg->data_len, hash);
		if (full && run->cap_buf != NULL && copied < FZ_W_MAX_CAPTURE) {
			uint32_t take = seg->data_len;

			if (take > FZ_W_MAX_CAPTURE - copied)
				take = FZ_W_MAX_CAPTURE - copied;
			memcpy(run->cap_buf + copied,
			       rte_pktmbuf_mtod(seg, const void *), take);
			copied += take;
		}
		plen += seg->data_len;
		n++;
	}
	if (seg != NULL)
		flags |= FZ_RX_F_TRUNCATED; /* more segments than we record */

	want = plen < FZ_W_TAG_SCAN ? plen : FZ_W_TAG_SCAN;
	for (seg = m; seg != NULL && got < want; seg = seg->next) {
		size_t take = want - got;

		if (take > seg->data_len)
			take = seg->data_len;
		memcpy(head + got, rte_pktmbuf_mtod(seg, const void *), take);
		got += take;
	}
	off = fz_tag_find(head, got, got, w->tag_key, &tag_case, &tag_seq);
	snap.tag_case = tag_case;
	snap.tag_seq = tag_seq;
	if (off >= 0) {
		snap.tag_off = (uint16_t)off;
		flags |= FZ_RX_F_TAG_OK;
	} else {
		snap.tag_off = FZ_NO_TAG_OFF;
	}
	snap.rx_ns = fz_real_ns();
	snap.payload_len = plen;
	snap.payload_hash = hash;
	snap.n_segs = n;
	snap.flags = flags;
	snap.queue = queue;
	if (!full || copied < plen)
		snap.flags |= FZ_RX_F_TRUNCATED; /* no payload bytes follow */

	if (fz_mbuf_check(m, 1, why, sizeof(why)) != 0) {
		snap.flags |= FZ_RX_F_SANITY_BAD;
		fz_run_anomaly_capped(run, &run->n_rx_sanity, FZ_W_CAP_SANITY,
				      FZ_ANOM_SANITY_RX, FZ_SEV_ERROR,
				      "rx queue %u: %s", queue, why);
	}

	matched = (snap.flags & FZ_RX_F_TAG_OK) != 0 &&
		  snap.tag_case >= c->tag_lo && snap.tag_case <= c->tag_hi;
	run->rx_count++;
	if (matched)
		run->rx_matched++;
	fz_result_rx(&run->rxres, &snap, segs,
		     (full && copied == plen) ? run->cap_buf : NULL);

	if (matched && c->role == FZ_ROLE_ECHO && run->n_echo < FZ_W_RX_BURST)
		run->echo[run->n_echo++] = m;
	else
		rte_pktmbuf_free(m);
}

/* Poll every receive queue until the window closes. */
static void rx_window(struct fz_worker *w, struct fz_run *run)
{
	const struct fz_case *c = run->c;
	uint64_t budget = (uint64_t)(c->timeout_us ? c->timeout_us
						   : FZ_W_DEFAULT_RX_US) * 1000ull;
	uint64_t start = fz_mono_ns();
	uint64_t quiet = start;
	struct rte_mbuf *pkts[FZ_W_RX_BURST];
	uint32_t snaps = 0;
	uint64_t now;

	if (!w->started || w->nb_rx_q == 0) {
		fz_run_anomaly(run, FZ_ANOM_INTERNAL, FZ_SEV_WARN,
			       "no receive queue to poll");
		return;
	}
	if ((c->flags & FZ_CASE_F_CAPTURE_FULL) && run->cap_buf == NULL)
		run->cap_buf = malloc(FZ_W_MAX_CAPTURE);

	for (;;) {
		unsigned got = 0;
		uint16_t q;

		fz_heartbeat(w);
		for (q = 0; q < w->nb_rx_q; q++) {
			uint16_t nb = rte_eth_rx_burst(w->port_id, q, pkts,
						       FZ_W_RX_BURST);
			uint16_t k;

			for (k = 0; k < nb; k++) {
				if (snaps < FZ_W_MAX_SNAP) {
					rx_snapshot(w, run, pkts[k], q);
					snaps++;
				} else {
					run->rx_count++;
					run->rxres.hdr.flags |= FZ_RES_F_RX_TRUNC;
					rte_pktmbuf_free(pkts[k]);
				}
				got++;
			}
		}
		now = fz_mono_ns();
		if (now - start >= budget)
			break;
		if (c->expect_pkts > 0 && run->rx_matched >= c->expect_pkts &&
		    got == 0 && now - quiet >= (uint64_t)FZ_W_QUIET_US * 1000ull)
			break;
		if (got > 0)
			quiet = now;
	}
}

/* Send back what the receive window collected. */
static void echo_tx(struct fz_worker *w, struct fz_run *run)
{
	struct rte_mbuf **pkts = run->echo;
	unsigned n = run->n_echo;
	unsigned i;
	uint16_t sent;

	if (n == 0)
		return;
	run->n_echo = 0;
	if (!w->started || run->txq >= w->nb_tx_q) {
		fz_run_anomaly(run, FZ_ANOM_INTERNAL, FZ_SEV_WARN,
			       "cannot echo %u packets: the port or tx queue %u is not up",
			       n, run->txq);
		for (i = 0; i < n; i++)
			rte_pktmbuf_free(pkts[i]);
		return;
	}
	if (run->c->flags & FZ_CASE_F_ECHO_SWAP_MAC) {
		for (i = 0; i < n; i++) {
			uint8_t tmp[6];
			uint8_t *p;

			if (rte_pktmbuf_data_len(pkts[i]) < 12)
				continue;
			p = rte_pktmbuf_mtod(pkts[i], uint8_t *);
			memcpy(tmp, p, 6);
			memcpy(p, p + 6, 6);
			memcpy(p + 6, tmp, 6);
		}
	}
	sent = rte_eth_tx_burst(w->port_id, run->txq, pkts, (uint16_t)n);
	run->tx_sent = sent;
	run->tx_not_sent = n - sent;
	for (i = sent; i < n; i++) {
		fz_run_anomaly_capped(run, &run->n_tx_reject, FZ_W_CAP_TX_REJECT,
				      FZ_ANOM_TX_REJECT, FZ_SEV_WARN,
				      "tx queue %u refused an echoed packet", run->txq);
		rte_pktmbuf_free(pkts[i]);
	}
}

/* ---- one case -------------------------------------------------------------- */

/* Returns 1 when the batch has to stop after this case. */
static int run_case(struct fz_worker *w, const struct fz_case *c,
		    struct fz_result *res)
{
	struct fz_run run;
	struct fz_configure_ack ack;
	struct rte_eth_link link;
	uint64_t t0 = fz_mono_ns();
	unsigned long missing;
	int do_tx = 0;
	int do_rx = 0;
	uint32_t status;

	memset(&run, 0, sizeof(run));
	run.c = c;
	run.res = res;
	run.start_ns = t0;
	run.txq = c->tx.queue;
	fz_result_init(&run.rxres, c->case_id);

	if (w->shm != NULL) {
		w->shm->state = FZ_WS_BUSY;
		w->shm->case_id = c->case_id;
		w->shm->case_start_ns = t0;
	}
	fz_phase(w, FZ_PH_CONFIGURE);
	if (!(c->flags & FZ_CASE_F_SKIP_COV))
		fz_cov_reset();

	if (fz_port_apply_cfg(w, &c->cfg, (c->cfg.flags & FZ_CFG_F_FORCE) != 0,
			      &ack) < 0) {
		fz_run_anomaly(&run, FZ_ANOM_OP_ERROR, FZ_SEV_WARN,
			       "CONFIGURE failed: %s (errno %d)", ack.message,
			       ack.err);
		run.st_error = 1;
		goto finish;
	}
	if (ack.reconfigured)
		res->hdr.flags |= FZ_RES_F_RECONFIGURED;

	if (w->settle_needed) {
		pool_settled(w);
		w->settle_needed = 0;
	}
	run.baseline = rte_mempool_avail_count(w->pool);
	run.n_xstats = fz_port_xstats_snapshot(w, w->xs_vals);
	if (run.n_xstats > 0)
		memcpy(w->xs_before, w->xs_vals,
		       run.n_xstats * sizeof(w->xs_vals[0]));
	run.xs_before = w->xs_before;
	if (rte_eth_link_get(w->port_id, &link) == 0)
		run.link_was_down = !link.link_status;

	fz_log_begin(w);

	fz_phase(w, FZ_PH_OPS);
	fz_ops_release(w); /* mbuf handles start from an empty table every case */
	if (c->n_ops > 0)
		fz_ops_run(w, &run);

	do_tx = c->role == FZ_ROLE_TX || c->role == FZ_ROLE_TX_RX;
	do_rx = c->role == FZ_ROLE_RX || c->role == FZ_ROLE_TX_RX;
	if (c->role == FZ_ROLE_INJECT)
		fz_run_anomaly(&run, FZ_ANOM_INTERNAL, FZ_SEV_WARN,
			       "FZ_ROLE_INJECT is not supported by the NIC backend");

	fz_phase(w, FZ_PH_BUILD);
	if (do_tx)
		tx_phase(w, &run);
	fz_phase(w, FZ_PH_DRAIN);
	if (do_tx)
		drain_phase(w, &run);
	fz_phase(w, FZ_PH_RX);
	if (do_rx) {
		rx_window(w, &run);
	} else if (c->role == FZ_ROLE_ECHO) {
		rx_window(w, &run);
		echo_tx(w, &run);
		drain_phase(w, &run);
	}

	fz_phase(w, FZ_PH_CHECK);
	fz_ops_release(w);
	fz_run_free_owned(w, &run);
	fz_check_pool(w, &run);
	fz_run_release_pending(w, &run);
	fz_check_xstats(w, &run, res);
	fz_port_check_link(w, &run, run.link_was_down);
	fz_log_end(w, res);
	fz_extbuf_forget_all(w);

finish:
	if (!(c->flags & FZ_CASE_F_SKIP_COV))
		fz_cov_collect(res);
	/* the wire wants statistics, then coverage ids, then RX snapshots */
	if (run.rxres.tail.len > 0) {
		fz_wbuf_put(&res->tail, run.rxres.tail.data, run.rxres.tail.len);
		res->hdr.n_rx = run.rxres.hdr.n_rx;
		res->hdr.flags |= run.rxres.hdr.flags & FZ_RES_F_RX_TRUNC;
	}

	if (run.st_error)
		status = FZ_ST_ERROR;
	else if (run.st_rejected && do_tx && run.tx_sent == 0 &&
		 run.tx_not_sent == 0)
		status = FZ_ST_BUILDER_REJECTED;
	else if (run.st_timeout)
		status = FZ_ST_TIMEOUT;
	else if (run.st_partial)
		status = FZ_ST_TX_PARTIAL;
	else if (run.worst_sev >= FZ_SEV_WARN)
		status = FZ_ST_ANOMALY;
	else
		status = FZ_ST_OK;

	{
		unsigned avail = rte_mempool_avail_count(w->pool);

		missing = run.baseline > avail ? run.baseline - avail : 0;
	}
	res->hdr.status = status;
	res->hdr.elapsed_us = (uint32_t)((fz_mono_ns() - t0) / 1000ull);
	res->hdr.tx_sent = run.tx_sent;
	res->hdr.tx_not_sent = run.tx_not_sent;
	res->hdr.tx_freed = run.tx_sent > missing ? run.tx_sent - (uint32_t)missing : 0;
	res->hdr.rx_count = run.rx_count;

	if (w->shm != NULL) {
		w->shm->last_status = status;
		w->shm->cases_done++;
		w->shm->anomalies += res->hdr.n_anomalies;
		w->shm->case_id = 0;
		w->shm->state = FZ_WS_READY;
	}
	fz_phase(w, FZ_PH_IDLE);

	free(run.built);
	free(run.cap_buf);
	free(run.pending);
	free(run.pending_n);
	fz_result_free(&run.rxres);
	return (c->flags & FZ_CASE_F_STOP_ON_ANOMALY) != 0 &&
	       run.worst_sev >= FZ_SEV_WARN;
}

/* ---- a batch --------------------------------------------------------------- */

/* Returns -1 when the frame could not be sent (the console is gone). */
static int send_result(struct fz_worker *w, uint32_t seq, struct fz_result *res)
{
	struct fz_wbuf out;
	int rc;

	fz_wbuf_init(&out);
	if (fz_result_encode(res, &out) < 0) {
		/* out of memory for the result: say so with the smallest one */
		uint64_t case_id = res->hdr.case_id;

		fz_result_free(res);
		fz_result_init(res, case_id);
		res->hdr.status = FZ_ST_ERROR;
		fz_result_anomaly(res, FZ_ANOM_INTERNAL, FZ_SEV_ERROR,
				  "no memory to encode the result");
		fz_wbuf_free(&out);
		fz_wbuf_init(&out);
		(void)fz_result_encode(res, &out);
	}
	rc = fz_send(w, FZ_MSG_CASE_RESULT, seq, out.data, (uint32_t)out.len);
	fz_wbuf_free(&out);
	return rc;
}

int fz_run_batch(struct fz_worker *w, const void *payload, uint32_t len,
		 uint32_t seq)
{
	struct fz_batch batch;
	struct fz_batch_done done;
	uint32_t i;
	uint32_t ran = 0;
	uint32_t anomalies = 0;
	int stop = 0;

	if (fz_batch_parse(payload, len, &batch) < 0) {
		fprintf(stderr, "pmdfuzz-worker: cannot parse the case batch: %s\n",
			strerror(errno));
		memset(&done, 0, sizeof(done));
		fz_send(w, FZ_MSG_BATCH_DONE, seq, &done, sizeof(done));
		return -1;
	}

	for (i = 0; i < batch.n_cases; i++) {
		struct fz_result res;
		int rc;

		fz_result_init(&res, batch.cases[i].case_id);
		if (stop) {
			res.hdr.status = FZ_ST_SKIPPED;
		} else {
			if (run_case(w, &batch.cases[i], &res))
				stop = 1;
			ran++;
			anomalies += res.hdr.n_anomalies;
		}
		rc = send_result(w, seq, &res);
		fz_result_free(&res);
		if (rc < 0)
			break; /* the console is gone */
	}

	memset(&done, 0, sizeof(done));
	done.first_case_id = batch.n_cases ? batch.cases[0].case_id : 0;
	done.n_cases = ran;
	done.n_anomalies = anomalies;
	fz_send(w, FZ_MSG_BATCH_DONE, seq, &done, sizeof(done));
	fz_batch_free(&batch);
	return 0;
}

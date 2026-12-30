/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * pmdfuzz-worker: what the PMD did to the mbufs and the counters.
 *
 * Everything here runs after the PMD has had the mbufs: canaries around the
 * visible data, the mbuf struct fields the PMD is not supposed to touch, the
 * extended statistics, the pool object count, and the log lines the PMD
 * emitted while the case ran.
 */
#include "worker.h"

#include <stdlib.h>
#include <string.h>

/* ---- PMD log capture ------------------------------------------------------- */

/*
 * The DPDK log goes to the stream set with rte_openlog_stream(). During the
 * data-path part of a case it is pointed at a memory buffer and the global
 * level is lowered to WARNING, so what lands in the buffer is exactly the
 * PMD's errors and warnings. (The log level of a line cannot be read back
 * from outside the log subsystem, which is why the level is filtered instead
 * of the text.) The stream is only redirected when it is stderr: a stream the
 * EAL opened itself must not be closed by rte_openlog_stream().
 */
void fz_log_begin(struct fz_worker *w)
{
	FILE *cur = rte_log_get_stream();

	if (cur != stderr)
		return;
	if (w->log_buf == NULL)
		w->log_buf = malloc(FZ_W_LOG_BUF_SIZE + 1);
	if (w->log_buf == NULL)
		return;
	w->log_fp = fmemopen(w->log_buf, FZ_W_LOG_BUF_SIZE, "w");
	if (w->log_fp == NULL)
		return;
	w->log_saved_level = rte_log_get_global_level();
	rte_openlog_stream(w->log_fp);
	rte_log_set_global_level(RTE_LOG_WARNING);
	w->log_active = 1;
}

void fz_log_end(struct fz_worker *w, struct fz_result *res)
{
	size_t n;
	char *p;
	char *end;
	unsigned lines = 0;
	unsigned dropped = 0;

	if (!w->log_active)
		return;
	w->log_active = 0;
	fflush(w->log_fp);
	n = (size_t)ftell(w->log_fp);
	rte_openlog_stream(stderr);
	rte_log_set_global_level(w->log_saved_level);
	fclose(w->log_fp);
	w->log_fp = NULL;
	if (n > FZ_W_LOG_BUF_SIZE)
		n = FZ_W_LOG_BUF_SIZE;
	w->log_buf[n] = '\0';
	if (res == NULL)
		return;

	p = w->log_buf;
	end = w->log_buf + n;
	while (p < end) {
		char *nl = memchr(p, '\n', (size_t)(end - p));
		size_t len = nl != NULL ? (size_t)(nl - p) : (size_t)(end - p);
		char text[FZ_W_LOG_TEXT_MAX + 8];
		size_t copy;

		while (len > 0 && (p[len - 1] == '\r' || p[len - 1] == ' '))
			len--;
		if (len > 0) {
			if (lines < FZ_W_CAP_LOG) {
				copy = len < FZ_W_LOG_TEXT_MAX ? len : FZ_W_LOG_TEXT_MAX;
				memcpy(text, p, copy);
				text[copy] = '\0';
				if (copy < len)
					memcpy(text + copy, " ...", 5);
				fz_result_anomaly(res, FZ_ANOM_PMD_LOG, FZ_SEV_WARN,
						  "%s", text);
				lines++;
			} else {
				dropped++;
			}
		}
		if (nl == NULL)
			break;
		p = nl + 1;
	}
	if (dropped > 0)
		fz_result_anomaly(res, FZ_ANOM_PMD_LOG, FZ_SEV_WARN,
				  "(%u more log lines)", dropped);
}

/* ---- canaries -------------------------------------------------------------- */

static void canary_region(struct fz_run *run, struct fz_result *res, uint32_t pi,
			  uint8_t si, const char *what, const uint8_t *p, uint32_t len)
{
	uint32_t k;

	for (k = 0; k < len; k++) {
		if (p[k] != FZ_W_CANARY_BYTE) {
			fz_run_anomaly_capped(run, &run->n_canary, FZ_W_CAP_CANARY,
					      FZ_ANOM_CANARY, FZ_SEV_ERROR,
					      "packet %u segment %u: the PMD wrote into the %s "
					      "(buffer offset %u is %02x, expected %02x)",
					      pi, si, what, k, p[k], FZ_W_CANARY_BYTE);
			return;
		}
	}
}

void fz_check_canaries(struct fz_run *run, struct fz_result *res)
{
	uint32_t pi;
	uint8_t i;

	if (run->built == NULL)
		return;
	for (pi = 0; pi < run->n_built; pi++) {
		struct fz_built *b = &run->built[pi];

		if (!b->sent || b->n_segs == 0)
			continue;
		for (i = 0; i < b->n_segs; i++) {
			struct fz_seg_shadow *sh = &b->sh[i];

			if (!sh->canary || sh->buf == NULL)
				continue;
			/* an external buffer is gone once its callback ran */
			if (sh->extbuf && sh->ext != NULL && sh->ext->freed)
				continue;
			canary_region(run, res, pi, i, "headroom", sh->buf,
				      sh->head_len);
			canary_region(run, res, pi, i, "tailroom",
				      sh->buf + sh->data_off + sh->data_len,
				      sh->tail_len);
		}
		/*
		 * A clone shares the data with the original. The PMD must not
		 * write there unless an offload asked it to (checksum, TSO).
		 */
		if (b->cloned) {
			uint32_t h = FZ_FNV1A32_INIT;

			for (i = 0; i < b->n_segs; i++) {
				const struct fz_seg_shadow *sh = &b->sh[i];

				if (sh->extbuf && sh->ext != NULL && sh->ext->freed)
					break;
				h = fz_fnv1a32(sh->buf + sh->data_off,
					       sh->data_len, h);
			}
			if (h != b->payload_hash)
				fz_run_anomaly_capped(run, &run->n_struct,
						      FZ_W_CAP_STRUCT,
						      FZ_ANOM_STRUCT_MODIFIED,
						      b->csum_flags ? FZ_SEV_INFO
								    : FZ_SEV_WARN,
						      "packet %u: the PMD modified data shared with a clone%s",
						      pi,
						      b->csum_flags
							      ? " (an offload asked for it)"
							      : "");
		}
	}
}

/* ---- mbuf struct fields ---------------------------------------------------- */

static void struct_field(struct fz_run *run, uint32_t pi, uint8_t si,
			 const char *name, uint64_t before, uint64_t after)
{
	if (before == after)
		return;
	fz_run_anomaly_capped(run, &run->n_struct, FZ_W_CAP_STRUCT,
			      FZ_ANOM_STRUCT_MODIFIED, FZ_SEV_WARN,
			      "packet %u segment %u: the PMD changed %s from %llu to %llu",
			      pi, si, name, (unsigned long long)before,
			      (unsigned long long)after);
}

/*
 * Fields of the mbufs the PMD was given, compared with what they were when
 * they left the builder. refcnt, next and nb_segs are left out: the mbuf
 * library's own free path changes them. Indirect and external mbufs are
 * skipped altogether because rte_pktmbuf_detach() resets several of their
 * fields when they are freed.
 */
void fz_check_structs(struct fz_worker *w, struct fz_run *run)
{
	uint32_t pi;
	uint8_t i;

	if (run->built == NULL)
		return;
	for (pi = 0; pi < run->n_built; pi++) {
		struct fz_built *b = &run->built[pi];

		if (!b->sent || b->cloned || b->topology != FZ_TOPO_DIRECT)
			continue;
		for (i = 0; i < b->n_segs; i++) {
			const struct fz_mbuf_meta *a = &b->before[i];
			struct fz_mbuf_meta n;
			uint64_t cleared;
			uint64_t added;

			/* reading the fields of the freed mbuf is safe: it is
			 * back in the pool and nothing allocated in between */
			fz_mbuf_meta_read(w, b->segs[i], &n);
			if (a->ol_flags != n.ol_flags) {
				cleared = a->ol_flags & ~n.ol_flags;
				added = n.ol_flags & ~a->ol_flags;
				fz_run_anomaly_capped(run, &run->n_struct,
						      FZ_W_CAP_STRUCT,
						      FZ_ANOM_STRUCT_MODIFIED,
						      (added == 0 &&
						       (cleared & ~RTE_MBUF_F_TX_OUTER_IP_CKSUM) == 0)
							      ? FZ_SEV_INFO
							      : FZ_SEV_WARN,
						      "packet %u segment %u: the PMD changed ol_flags from %#llx to %#llx",
						      pi, i,
						      (unsigned long long)a->ol_flags,
						      (unsigned long long)n.ol_flags);
			}
			struct_field(run, pi, i, "l2_len", a->l2_len, n.l2_len);
			struct_field(run, pi, i, "l3_len", a->l3_len, n.l3_len);
			struct_field(run, pi, i, "l4_len", a->l4_len, n.l4_len);
			struct_field(run, pi, i, "tso_segsz", a->tso_segsz, n.tso_segsz);
			struct_field(run, pi, i, "outer_l2_len", a->outer_l2_len,
				     n.outer_l2_len);
			struct_field(run, pi, i, "outer_l3_len", a->outer_l3_len,
				     n.outer_l3_len);
			struct_field(run, pi, i, "vlan_tci", a->vlan_tci, n.vlan_tci);
			struct_field(run, pi, i, "vlan_tci_outer", a->vlan_tci_outer,
				     n.vlan_tci_outer);
			struct_field(run, pi, i, "packet_type", a->packet_type,
				     n.packet_type);
			struct_field(run, pi, i, "rss", a->rss, n.rss);
			struct_field(run, pi, i, "fdir_lo", a->fdir_lo, n.fdir_lo);
			struct_field(run, pi, i, "fdir_hi", a->fdir_hi, n.fdir_hi);
			struct_field(run, pi, i, "data_off", a->data_off, n.data_off);
			struct_field(run, pi, i, "data_len", a->data_len, n.data_len);
			struct_field(run, pi, i, "buf_len", a->buf_len, n.buf_len);
			struct_field(run, pi, i, "priv_size", a->priv_size, n.priv_size);
			struct_field(run, pi, i, "port", a->port, n.port);
			if (i == 0)
				struct_field(run, pi, i, "pkt_len", a->pkt_len,
					     n.pkt_len);
		}
	}
}

/* ---- extended statistics --------------------------------------------------- */

static int contains_ci(const char *hay, const char *needle)
{
	size_t nlen = strlen(needle);
	size_t i;

	if (nlen == 0)
		return 1;
	for (i = 0; hay[i] != '\0'; i++) {
		size_t k;

		for (k = 0; k < nlen; k++) {
			char a = hay[i + k];
			char b = needle[k];

			if (a == '\0')
				return 0;
			if (a >= 'A' && a <= 'Z')
				a = (char)(a - 'A' + 'a');
			if (b >= 'A' && b <= 'Z')
				b = (char)(b - 'A' + 'a');
			if (a != b)
				break;
		}
		if (k == nlen)
			return 1;
	}
	return 0;
}

/* Counters that say something went wrong, as opposed to traffic counters. */
static int name_is_error(const char *name)
{
	static const char *const keys[] = {
		"err", "drop", "miss", "nombuf", "no_mbuf", "fail", "busy",
		"len0", "null", "bad", "discard", "alloc", "leak", "timeout",
		"underrun", "overrun", "fifo", "collision", "crc", "jabber",
		"oversize", "undersize", "carrier", "watchdog", "unknown",
		"invalid", "offload", "unavailable", "out_of",
	};
	size_t i;

	for (i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
		if (contains_ci(name, keys[i]))
			return 1;
	}
	return 0;
}

void fz_check_xstats(struct fz_worker *w, struct fz_run *run, struct fz_result *res)
{
	uint32_t n;
	uint32_t i;

	if (run->xs_before == NULL || run->n_xstats == 0)
		return;
	n = fz_port_xstats_snapshot(w, w->xs_vals);
	if (n > run->n_xstats)
		n = run->n_xstats;
	for (i = 0; i < n; i++) {
		int64_t delta = (int64_t)(w->xs_vals[i] - run->xs_before[i]);

		if (delta == 0)
			continue;
		fz_result_xstat(res, i, delta);
		if (delta < 0) {
			fz_run_anomaly_capped(run, &run->n_xstat, FZ_W_CAP_XSTAT,
					      FZ_ANOM_XSTAT, FZ_SEV_ERROR,
					      "xstat %s went backwards by %lld",
					      w->xstats[i].name,
					      (long long)-delta);
		} else if (name_is_error(w->xstats[i].name)) {
			fz_run_anomaly_capped(run, &run->n_xstat, FZ_W_CAP_XSTAT,
					      FZ_ANOM_XSTAT, FZ_SEV_WARN,
					      "xstat %s +%lld", w->xstats[i].name,
					      (long long)delta);
		}
	}
}

/* ---- pool ------------------------------------------------------------------ */

void fz_check_pool(struct fz_worker *w, struct fz_run *run)
{
	unsigned avail = rte_mempool_avail_count(w->pool);
	long missing = (long)run->baseline - (long)avail;
	unsigned kept = 0;
	unsigned i;

	for (i = 0; i < run->n_pending; i++)
		kept += run->pending_n[i];

	if (missing > 0) {
		if (run->c->flags & FZ_CASE_F_NO_DRAIN) {
			fz_run_anomaly(run, FZ_ANOM_MBUF_LEAK, FZ_SEV_INFO,
				       "%ld mbufs still with the PMD (drain skipped)",
				       missing);
		} else if (kept > 0 && (unsigned long)missing <= kept) {
			fz_run_anomaly(run, FZ_ANOM_MBUF_LEAK, FZ_SEV_INFO,
				       "%ld mbufs kept back on request", missing);
		} else {
			fz_run_anomaly(run, FZ_ANOM_MBUF_LEAK, FZ_SEV_ERROR,
				       "the PMD did not return %ld mbufs", missing);
		}
	}
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
	/* panics on a corrupted object header or cookie */
	rte_mempool_obj_audit(w->pool);
#endif
}

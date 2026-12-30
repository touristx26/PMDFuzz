/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Coverage and PMD log capture.
 *
 * Coverage: with -DFZ_COVERAGE and -fsanitize-coverage=trace-pc-guard every
 * basic block of the driver and of the harness calls in here. The guard's
 * address is hashed into a 64K bitmap; a case reports the bits that were
 * never set before. The console keeps the union (COV_SYNC / COV_GET).
 *
 * Log capture: the log stream is redirected into a memory buffer for the
 * duration of a case, at WARNING level, so what lands there is the PMD's
 * errors and warnings. Same approach as the real worker (agent/worker/checks.c).
 */
#include "fz_mock.h"

#include <stdlib.h>
#include <string.h>

/* ---- coverage --------------------------------------------------------------- */

#ifdef FZ_COVERAGE

static uint8_t fz_m_cov_cur[FZ_COV_MAP_SIZE];
static uint8_t fz_m_cov_seen[FZ_COV_MAP_SIZE];

void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *end);
void __sanitizer_cov_trace_pc_guard(uint32_t *guard);

void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *end)
{
	/* nothing to assign: the address of the guard is the id */
	(void)start;
	(void)end;
}

void __sanitizer_cov_trace_pc_guard(uint32_t *guard)
{
	uint32_t id = (uint32_t)(((uintptr_t)guard * 2654435761u) >> 16) &
		      (FZ_COV_MAP_SIZE - 1);

	fz_m_cov_cur[id] = 1;
}

uint32_t fz_m_cov_map_size(void)
{
	return FZ_COV_MAP_SIZE;
}

void fz_m_cov_reset(void)
{
	memset(fz_m_cov_cur, 0, sizeof(fz_m_cov_cur));
}

void fz_m_cov_collect(struct fz_result *res)
{
	uint32_t ids[FZ_COV_MAX_IDS];
	uint32_t n = 0, i;
	int more = 0;

	for (i = 0; i < FZ_COV_MAP_SIZE; i++) {
		if (fz_m_cov_cur[i] == 0 || fz_m_cov_seen[i] != 0)
			continue;
		fz_m_cov_seen[i] = 1;
		if (n < FZ_COV_MAX_IDS)
			ids[n++] = i;
		else
			more = 1;
	}
	if (n > 0)
		fz_result_cov(res, ids, n);
	if (more)
		res->hdr.flags |= FZ_RES_F_COV_TRUNC;
}

void fz_m_cov_sync(const uint8_t *bitmap, size_t len)
{
	if (len > sizeof(fz_m_cov_seen))
		len = sizeof(fz_m_cov_seen);
	if (len > 0)
		memcpy(fz_m_cov_seen, bitmap, len);
}

void fz_m_cov_get(uint8_t *out, size_t len)
{
	if (len > sizeof(fz_m_cov_seen))
		len = sizeof(fz_m_cov_seen);
	if (len > 0)
		memcpy(out, fz_m_cov_seen, len);
}

#else /* !FZ_COVERAGE */

uint32_t fz_m_cov_map_size(void)
{
	return 0;
}

void fz_m_cov_reset(void)
{
}

void fz_m_cov_collect(struct fz_result *res)
{
	(void)res;
}

void fz_m_cov_sync(const uint8_t *bitmap, size_t len)
{
	(void)bitmap;
	(void)len;
}

void fz_m_cov_get(uint8_t *out, size_t len)
{
	(void)out;
	(void)len;
}

#endif /* FZ_COVERAGE */

/* ---- PMD log lines ---------------------------------------------------------- */

void fz_m_log_begin(struct fz_mock *m)
{
	FILE *cur = rte_log_get_stream();

	/* only when the stream is the one the EAL opened: a stream somebody
	 * else installed must not be closed behind their back */
	if (cur != stderr)
		return;
	if (m->log_buf == NULL)
		m->log_buf = malloc(FZ_M_LOG_BUF + 1);
	if (m->log_buf == NULL)
		return;
	m->log_fp = fmemopen(m->log_buf, FZ_M_LOG_BUF, "w");
	if (m->log_fp == NULL)
		return;
	m->log_saved_level = rte_log_get_global_level();
	rte_openlog_stream(m->log_fp);
	rte_log_set_global_level(RTE_LOG_WARNING);
	m->log_active = 1;
}

void fz_m_log_end(struct fz_mock *m, struct fz_m_run *run)
{
	size_t n;
	char *p;
	char *end;
	unsigned lines = 0, dropped = 0;

	if (!m->log_active)
		return;
	m->log_active = 0;
	fflush(m->log_fp);
	n = (size_t)ftell(m->log_fp);
	rte_openlog_stream(stderr);
	rte_log_set_global_level(m->log_saved_level);
	fclose(m->log_fp);
	m->log_fp = NULL;
	if (n > FZ_M_LOG_BUF)
		n = FZ_M_LOG_BUF;
	m->log_buf[n] = '\0';
	if (run == NULL)
		return;

	p = m->log_buf;
	end = m->log_buf + n;
	while (p < end) {
		char *nl = memchr(p, '\n', (size_t)(end - p));
		size_t len = nl != NULL ? (size_t)(nl - p) : (size_t)(end - p);
		char text[FZ_M_LOG_TEXT_MAX + 8];
		size_t copy;

		while (len > 0 && (p[len - 1] == '\r' || p[len - 1] == ' '))
			len--;
		if (len > 0) {
			if (lines < FZ_M_CAP_LOG) {
				copy = len < FZ_M_LOG_TEXT_MAX ? len : FZ_M_LOG_TEXT_MAX;
				memcpy(text, p, copy);
				text[copy] = '\0';
				if (copy < len)
					memcpy(text + copy, " ...", 5);
				fz_result_anomaly(run->res, FZ_ANOM_PMD_LOG, FZ_SEV_WARN,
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
		fz_result_anomaly(run->res, FZ_ANOM_PMD_LOG, FZ_SEV_WARN,
				  "(%u more log lines)", dropped);
}

/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * pmdfuzz-worker: coverage runtime.
 *
 * The DPDK libraries are built with -fsanitize-coverage=trace-pc-guard, so
 * every basic block of the PMD calls __sanitizer_cov_trace_pc_guard() with
 * its guard variable. The two callbacks have to live in the final binary;
 * this file is therefore always compiled and linked. FZ_COVERAGE only
 * decides whether the worker reports coverage at all.
 *
 * Ids are AFL-style edge hashes: the current guard mixed with the previous
 * one, folded into a 64 KiB byte map. The map is cleared before each case;
 * afterwards the bytes that are set and were never seen before are reported,
 * and the console keeps the union across workers and restarts.
 */
#include "worker.h"

#include <string.h>

#ifdef FZ_COVERAGE
#define FZ_COV_ENABLED 1
#else
#define FZ_COV_ENABLED 0
#endif

static uint32_t fz_cov_guards;
#if FZ_COV_ENABLED
static uint8_t fz_cov_cur[FZ_COV_MAP_SIZE];
static uint8_t fz_cov_seen[FZ_COV_MAP_SIZE];
static uint32_t fz_cov_prev;
#endif

/*
 * LLVM does not instrument functions whose name starts with __sanitizer_cov_,
 * so these never call themselves. For the same reason they must not call
 * anything else that might be instrumented: they only touch the maps.
 */
void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *end)
{
	uint32_t *p;

	for (p = start; p < end; p++) {
		if (*p == 0)
			*p = ++fz_cov_guards;
	}
}

void __sanitizer_cov_trace_pc_guard(uint32_t *guard)
{
#if FZ_COV_ENABLED
	uint32_t cur = *guard;

	fz_cov_cur[(cur ^ fz_cov_prev) & (FZ_COV_MAP_SIZE - 1)] = 1;
	fz_cov_prev = cur >> 1;
#else
	(void)guard; /* the DPDK libraries may be instrumented; nothing to do */
#endif
}

uint32_t fz_cov_map_size(void)
{
	return FZ_COV_ENABLED ? FZ_COV_MAP_SIZE : 0;
}

void fz_cov_reset(void)
{
#if FZ_COV_ENABLED
	memset(fz_cov_cur, 0, sizeof(fz_cov_cur));
	fz_cov_prev = 0;
#endif
}

void fz_cov_collect(struct fz_result *res)
{
#if FZ_COV_ENABLED
	uint32_t ids[FZ_COV_MAX_IDS];
	uint32_t n = 0;
	uint32_t i;
	int truncated = 0;

	for (i = 0; i < FZ_COV_MAP_SIZE; i++) {
		if (fz_cov_cur[i] == 0 || fz_cov_seen[i] != 0)
			continue;
		fz_cov_seen[i] = 1;
		if (n < FZ_COV_MAX_IDS)
			ids[n++] = i;
		else
			truncated = 1;
	}
	if (n > 0)
		fz_result_cov(res, ids, n);
	if (truncated)
		res->hdr.flags |= FZ_RES_F_COV_TRUNC;
#else
	(void)res;
#endif
}

/* OR a bitmap the console already has into the seen map. */
void fz_cov_sync(const uint8_t *bitmap, size_t len)
{
#if FZ_COV_ENABLED
	size_t i;

	if (len > FZ_COV_MAP_SIZE)
		len = FZ_COV_MAP_SIZE;
	for (i = 0; i < len; i++) {
		if (bitmap[i] != 0)
			fz_cov_seen[i] = 1;
	}
#else
	(void)bitmap;
	(void)len;
#endif
}

void fz_cov_get(uint8_t *out, size_t len)
{
#if FZ_COV_ENABLED
	if (len > FZ_COV_MAP_SIZE)
		len = FZ_COV_MAP_SIZE;
	memcpy(out, fz_cov_seen, len);
#else
	(void)out;
	(void)len;
#endif
}

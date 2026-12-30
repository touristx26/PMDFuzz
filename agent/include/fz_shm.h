/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Shared page between the supervisor and one worker process.
 *
 * The supervisor creates it (memfd) before forking, passes the descriptor to
 * the worker as FZ_FD_SHM, and reads it to attribute crashes and hangs to the
 * case that was in flight. The worker writes it before and during every case.
 *
 * This header is DPDK-free and shared by both binaries.
 */
#ifndef FZ_SHM_H
#define FZ_SHM_H

#include <stdint.h>

#define FZ_SHM_MAGIC    0x504D465Au  /* "ZFMP" */
#define FZ_SHM_VERSION  1

/* descriptor numbers inherited by the worker */
#define FZ_FD_FRAMES    3  /* socketpair to the supervisor: fz frames */
#define FZ_FD_SHM       4  /* memfd holding struct fz_shm */

enum fz_worker_state {
	FZ_WS_STARTING = 0,
	FZ_WS_READY = 1,     /* waiting for frames */
	FZ_WS_BUSY = 2,      /* executing a case */
	FZ_WS_STOPPING = 3,
	FZ_WS_EXITED = 4,
};

enum fz_phase {
	FZ_PH_IDLE = 0,
	FZ_PH_CONFIGURE = 1,
	FZ_PH_BUILD = 2,
	FZ_PH_OPS = 3,
	FZ_PH_TX = 4,
	FZ_PH_DRAIN = 5,
	FZ_PH_RX = 6,
	FZ_PH_CHECK = 7,
};

struct fz_shm {
	uint32_t magic;             /* FZ_SHM_MAGIC */
	uint32_t version;           /* FZ_SHM_VERSION */
	volatile uint32_t epoch;    /* set by the supervisor: worker generation */
	volatile uint32_t state;    /* enum fz_worker_state, written by the worker */
	volatile uint32_t phase;    /* enum fz_phase, written by the worker */
	volatile uint32_t progress; /* bumped at every phase change */
	volatile uint64_t case_id;  /* case in flight, 0 when idle */
	volatile uint64_t case_start_ns; /* CLOCK_MONOTONIC ns when it started */
	volatile uint64_t heartbeat_ns;  /* CLOCK_MONOTONIC ns, refreshed at
	                                  * least every 50 ms even inside loops */
	volatile uint64_t cases_done;
	volatile uint64_t anomalies;
	volatile uint32_t pid;
	volatile uint32_t last_status; /* enum fz_status of the last case */
	char     bdf[16];
	char     reserved[40];
};

_Static_assert(sizeof(struct fz_shm) == 128, "struct fz_shm must be 128 bytes");

#endif /* FZ_SHM_H */

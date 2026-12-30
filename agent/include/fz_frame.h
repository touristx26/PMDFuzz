/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Frame I/O for the PMDFuzz wire protocol. DPDK-free: used by both the
 * supervisor (non-blocking, buffered) and the worker (blocking).
 */
#ifndef FZ_FRAME_H
#define FZ_FRAME_H

#include <stddef.h>
#include <stdint.h>

#include "fuzzproto.h"

struct fz_frame {
	uint16_t type;   /* enum fz_msg_type */
	uint32_t seq;
	uint32_t len;
	uint8_t *data;   /* malloc'ed, may be NULL when len == 0 */
};

/* ---- blocking one-shot API (worker) ---- */

/* Read one frame. Returns 0, or -1 with errno set (EPROTO on a bad header). */
int fz_frame_recv(int fd, struct fz_frame *f);

/* Write one frame. Returns 0, or -1 with errno set. */
int fz_frame_send(int fd, uint16_t type, uint32_t seq, const void *payload,
		  uint32_t len);

void fz_frame_free(struct fz_frame *f);

/* ---- buffered non-blocking API (supervisor) ---- */

struct fz_conn {
	int fd;
	uint8_t *rbuf;
	size_t rlen;
	size_t rcap;
	uint8_t *wbuf;
	size_t wlen;    /* bytes pending, starting at wbuf[woff] */
	size_t wcap;
	size_t woff;    /* bytes already written from the front of wbuf */
	int eof;       /* peer closed */
	int err;       /* errno of the last failure, 0 if none */
};

void fz_conn_init(struct fz_conn *c, int fd);
void fz_conn_free(struct fz_conn *c);

/*
 * One read() into the input buffer. Returns 1 if bytes were appended, 0 if
 * the descriptor had nothing to offer (EAGAIN), -1 on error or EOF (c->eof
 * is set in the EOF case, c->err in the error case).
 */
int fz_conn_fill(struct fz_conn *c);

/*
 * Pop one complete frame. Returns 1 and fills *f when a frame is available
 * (the caller owns f->data), 0 if more input is needed, -1 on a protocol
 * error (c->err == EPROTO).
 */
int fz_conn_pop(struct fz_conn *c, struct fz_frame *f);

/* Append a frame to the output buffer. Returns 0, or -1 on allocation failure. */
int fz_conn_push(struct fz_conn *c, uint16_t type, uint32_t seq,
		 const void *payload, uint32_t len);

/*
 * Write as much of the output buffer as the descriptor accepts. Returns 0
 * when everything was written, 1 when bytes are still pending (poll for
 * POLLOUT), -1 on error.
 */
int fz_conn_flush(struct fz_conn *c);

/* ---- small helpers ---- */

/* CLOCK_MONOTONIC in nanoseconds. */
uint64_t fz_mono_ns(void);

/* CLOCK_REALTIME in nanoseconds. */
uint64_t fz_real_ns(void);

#endif /* FZ_FRAME_H */

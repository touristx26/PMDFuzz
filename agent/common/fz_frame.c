/* SPDX-License-Identifier: BSD-3-Clause */
#include "fz_frame.h"

#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define FZ_FRAME_HDR_SIZE (sizeof(struct fz_frame_hdr))
#define FZ_READ_CHUNK     65536u

static int read_full(int fd, void *buf, size_t n)
{
	uint8_t *p = buf;

	while (n > 0) {
		ssize_t r = read(fd, p, n);

		if (r > 0) {
			p += r;
			n -= (size_t)r;
			continue;
		}
		if (r == 0) {
			errno = ECONNRESET;
			return -1;
		}
		if (errno == EINTR)
			continue;
		if (errno == EAGAIN || errno == EWOULDBLOCK) {
			struct pollfd pfd = { .fd = fd, .events = POLLIN };

			poll(&pfd, 1, 1000);
			continue;
		}
		return -1;
	}
	return 0;
}

static int write_full(int fd, const void *buf, size_t n)
{
	const uint8_t *p = buf;

	while (n > 0) {
		ssize_t r = write(fd, p, n);

		if (r > 0) {
			p += r;
			n -= (size_t)r;
			continue;
		}
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			struct pollfd pfd = { .fd = fd, .events = POLLOUT };

			poll(&pfd, 1, 1000);
			continue;
		}
		return -1;
	}
	return 0;
}

int fz_frame_recv(int fd, struct fz_frame *f)
{
	struct fz_frame_hdr h;
	uint8_t *data = NULL;

	if (read_full(fd, &h, sizeof(h)) < 0)
		return -1;
	if (h.magic != FZ_MAGIC || h.version != FZ_PROTO_VERSION ||
	    h.len > FZ_MAX_FRAME) {
		errno = EPROTO;
		return -1;
	}
	if (h.len > 0) {
		data = malloc(h.len);
		if (data == NULL) {
			errno = ENOMEM;
			return -1;
		}
		if (read_full(fd, data, h.len) < 0) {
			int saved = errno;

			free(data);
			errno = saved;
			return -1;
		}
	}
	f->type = h.type;
	f->seq = h.seq;
	f->len = h.len;
	f->data = data;
	return 0;
}

int fz_frame_send(int fd, uint16_t type, uint32_t seq, const void *payload,
		  uint32_t len)
{
	struct fz_frame_hdr h;
	uint8_t stack[4096];
	uint8_t *buf = stack;
	size_t total = sizeof(h) + len;
	int rc;

	if (len > FZ_MAX_FRAME) {
		errno = EMSGSIZE;
		return -1;
	}
	h.magic = FZ_MAGIC;
	h.version = FZ_PROTO_VERSION;
	h.type = type;
	h.len = len;
	h.seq = seq;
	if (total > sizeof(stack)) {
		buf = malloc(total);
		if (buf == NULL) {
			errno = ENOMEM;
			return -1;
		}
	}
	memcpy(buf, &h, sizeof(h));
	if (len > 0)
		memcpy(buf + sizeof(h), payload, len);
	rc = write_full(fd, buf, total);
	if (buf != stack)
		free(buf);
	return rc;
}

void fz_frame_free(struct fz_frame *f)
{
	free(f->data);
	f->data = NULL;
	f->len = 0;
}

/* ---- buffered API ---- */

static int buf_reserve(uint8_t **buf, size_t *cap, size_t need)
{
	size_t ncap;
	uint8_t *p;

	if (*cap >= need)
		return 0;
	ncap = *cap ? *cap : 4096;
	while (ncap < need)
		ncap *= 2;
	p = realloc(*buf, ncap);
	if (p == NULL)
		return -1;
	*buf = p;
	*cap = ncap;
	return 0;
}

void fz_conn_init(struct fz_conn *c, int fd)
{
	memset(c, 0, sizeof(*c));
	c->fd = fd;
}

void fz_conn_free(struct fz_conn *c)
{
	free(c->rbuf);
	free(c->wbuf);
	memset(c, 0, sizeof(*c));
	c->fd = -1;
}

int fz_conn_fill(struct fz_conn *c)
{
	if (c->eof)
		return -1;
	if (buf_reserve(&c->rbuf, &c->rcap, c->rlen + FZ_READ_CHUNK) < 0) {
		c->err = ENOMEM;
		return -1;
	}
	for (;;) {
		ssize_t r = read(c->fd, c->rbuf + c->rlen, c->rcap - c->rlen);

		if (r > 0) {
			c->rlen += (size_t)r;
			return 1;
		}
		if (r == 0) {
			c->eof = 1;
			return -1;
		}
		if (errno == EINTR)
			continue;
		if (errno == EAGAIN || errno == EWOULDBLOCK)
			return 0;
		c->err = errno;
		return -1;
	}
}

int fz_conn_pop(struct fz_conn *c, struct fz_frame *f)
{
	struct fz_frame_hdr h;
	size_t total;
	uint8_t *data = NULL;

	if (c->rlen < sizeof(h))
		return 0;
	memcpy(&h, c->rbuf, sizeof(h));
	if (h.magic != FZ_MAGIC || h.version != FZ_PROTO_VERSION ||
	    h.len > FZ_MAX_FRAME) {
		c->err = EPROTO;
		return -1;
	}
	total = sizeof(h) + h.len;
	if (c->rlen < total)
		return 0;
	if (h.len > 0) {
		data = malloc(h.len);
		if (data == NULL) {
			c->err = ENOMEM;
			return -1;
		}
		memcpy(data, c->rbuf + sizeof(h), h.len);
	}
	memmove(c->rbuf, c->rbuf + total, c->rlen - total);
	c->rlen -= total;
	f->type = h.type;
	f->seq = h.seq;
	f->len = h.len;
	f->data = data;
	return 1;
}

int fz_conn_push(struct fz_conn *c, uint16_t type, uint32_t seq,
		 const void *payload, uint32_t len)
{
	struct fz_frame_hdr h;
	size_t total = sizeof(h) + len;

	if (len > FZ_MAX_FRAME) {
		c->err = EMSGSIZE;
		return -1;
	}
	if (buf_reserve(&c->wbuf, &c->wcap, c->wlen + total) < 0) {
		c->err = ENOMEM;
		return -1;
	}
	h.magic = FZ_MAGIC;
	h.version = FZ_PROTO_VERSION;
	h.type = type;
	h.len = len;
	h.seq = seq;
	memcpy(c->wbuf + c->wlen, &h, sizeof(h));
	c->wlen += sizeof(h);
	if (len > 0) {
		memcpy(c->wbuf + c->wlen, payload, len);
		c->wlen += len;
	}
	return 0;
}

int fz_conn_flush(struct fz_conn *c)
{
	while (c->woff < c->wlen) {
		ssize_t r = write(c->fd, c->wbuf + c->woff, c->wlen - c->woff);

		if (r > 0) {
			c->woff += (size_t)r;
			continue;
		}
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			return 1;
		c->err = errno ? errno : EIO;
		return -1;
	}
	c->woff = 0;
	c->wlen = 0;
	return 0;
}

uint64_t fz_mono_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

uint64_t fz_real_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

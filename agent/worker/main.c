/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * pmdfuzz-worker: startup, frame loop, shutdown.
 */
#include "worker.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static volatile sig_atomic_t fz_stop;

static void on_signal(int sig)
{
	(void)sig;
	fz_stop = 1;
}

/* ---- small services used by every file ------------------------------------ */

void fz_heartbeat(struct fz_worker *w)
{
	if (w->shm != NULL)
		w->shm->heartbeat_ns = fz_mono_ns();
}

void fz_phase(struct fz_worker *w, enum fz_phase phase)
{
	if (w->shm != NULL) {
		w->shm->phase = phase;
		w->shm->progress++;
		w->shm->heartbeat_ns = fz_mono_ns();
	}
}

int fz_send(struct fz_worker *w, uint16_t type, uint32_t seq, const void *payload,
	    uint32_t len)
{
	if (fz_frame_send(w->fd, type, seq, payload, len) < 0) {
		fprintf(stderr, "pmdfuzz-worker: cannot send frame type %u: %s\n",
			type, strerror(errno));
		fz_stop = 1;
		return -1;
	}
	return 0;
}

void fz_send_event(struct fz_worker *w, uint32_t code, uint64_t case_id,
		   const char *fmt, ...)
{
	char text[1024];
	struct fz_wbuf out;
	struct fz_event ev;
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	if (n < 0)
		n = 0;
	if ((size_t)n >= sizeof(text))
		n = (int)sizeof(text) - 1;
	memset(&ev, 0, sizeof(ev));
	ev.code = code;
	ev.epoch = w->shm != NULL ? w->shm->epoch : 0;
	ev.case_id = case_id;
	ev.len = (uint32_t)n;
	fz_wbuf_init(&out);
	fz_wbuf_put(&out, &ev, sizeof(ev));
	fz_wbuf_put(&out, text, (size_t)n);
	fz_send(w, FZ_MSG_EVENT, 0, out.data, (uint32_t)out.len);
	fz_wbuf_free(&out);
}

/* ---- command line --------------------------------------------------------- */

static int parse_u32(const char *s, uint32_t *out)
{
	char *end;
	unsigned long v;

	errno = 0;
	v = strtoul(s, &end, 0);
	if (end == s || *end != '\0' || errno != 0 || v > UINT32_MAX)
		return -1;
	*out = (uint32_t)v;
	return 0;
}

/*
 * Everything before "--" configures the worker; everything after it goes to
 * the EAL exactly as the supervisor wrote it (it owns -l, -a, --file-prefix,
 * --no-huge and --no-pci; duplicates are rejected by the EAL). Unknown
 * arguments before "--" are passed to the EAL as well.
 */
static int parse_args(struct fz_worker *w, int argc, char **argv, int shm_fd,
		      int *eal_argc, char ***eal_argv)
{
	static char *eal[256];
	int n_eal = 0;
	int seen_dd = 0;
	int i;

	eal[n_eal++] = argv[0]; /* rte_eal_init() wants a program name first */
	for (i = 1; i < argc; i++) {
		const char *a = argv[i];
		uint32_t *dst = NULL;

		if (!seen_dd && strcmp(a, "--") == 0) {
			seen_dd = 1;
			continue;
		}
		if (seen_dd) {
			if (n_eal < (int)(sizeof(eal) / sizeof(eal[0])) - 1)
				eal[n_eal++] = argv[i];
			continue;
		}
		if (strcmp(a, "--fd") == 0 && i + 1 < argc) {
			w->fd = atoi(argv[++i]);
		} else if (strcmp(a, "--shm-fd") == 0 && i + 1 < argc) {
			++i; /* located by the caller */
		} else if (strcmp(a, "--bdf") == 0 && i + 1 < argc) {
			snprintf(w->bdf, sizeof(w->bdf), "%s", argv[++i]);
		} else if (strcmp(a, "--lcore") == 0 && i + 1 < argc) {
			++i; /* the EAL's -l decides which lcore this is */
		} else if (strcmp(a, "--mbuf-count") == 0 && i + 1 < argc) {
			dst = &w->mbuf_count;
		} else if (strcmp(a, "--mbuf-cache") == 0 && i + 1 < argc) {
			dst = &w->mbuf_cache;
		} else if (strcmp(a, "--data-room") == 0 && i + 1 < argc) {
			dst = &w->data_room;
		} else if (strcmp(a, "--priv-size") == 0 && i + 1 < argc) {
			dst = &w->priv_size;
		} else if (strcmp(a, "--no-huge") == 0) {
			w->no_huge = 1; /* informational: the EAL arg is the supervisor's */
		} else {
			if (n_eal < (int)(sizeof(eal) / sizeof(eal[0])) - 1)
				eal[n_eal++] = argv[i];
			continue;
		}
		if (dst != NULL) {
			if (parse_u32(argv[++i], dst) < 0) {
				fprintf(stderr, "pmdfuzz-worker: bad value for %s\n", a);
				return -1;
			}
		}
	}
	eal[n_eal] = NULL;
	*eal_argc = n_eal;
	*eal_argv = eal;
	return (w->fd >= 0 && shm_fd >= 0 && w->bdf[0] != '\0') ? 0 : -1;
}

/* ---- message handlers ----------------------------------------------------- */

static void handle_hello(struct fz_worker *w, const struct fz_frame *f)
{
	struct fz_hello h;
	struct fz_worker_info info;
	struct fz_wbuf out;
	uint32_t n_flags = 0;
	const struct fz_kv_u64 *flags;

	if (f->len < sizeof(h)) {
		fprintf(stderr, "pmdfuzz-worker: short HELLO\n");
		fz_stop = 1;
		return;
	}
	memcpy(&h, f->data, sizeof(h));
	w->tag_key = h.tag_key;
	w->want_cov = (h.flags & FZ_HELLO_F_WANT_COV) != 0;

	fz_port_refresh_xstats(w);
	w->xstats_sent = w->n_xstats > 0;
	fz_port_fill_info(w, &info);
	flags = fz_flag_table(&n_flags);

	fz_wbuf_init(&out);
	if (fz_encode_worker_info(&out, &info, flags, n_flags, w->xstats,
				  w->n_xstats) < 0) {
		fprintf(stderr, "pmdfuzz-worker: cannot encode HELLO_ACK\n");
		fz_stop = 1;
	} else {
		fz_send(w, FZ_MSG_HELLO_ACK, f->seq, out.data, (uint32_t)out.len);
	}
	fz_wbuf_free(&out);
}

static void handle_configure(struct fz_worker *w, const struct fz_frame *f)
{
	struct fz_port_cfg cfg;
	struct fz_configure_ack ack;
	struct fz_wbuf out;
	int send_names;

	if (f->len < sizeof(cfg)) {
		fprintf(stderr, "pmdfuzz-worker: short CONFIGURE\n");
		fz_stop = 1;
		return;
	}
	memcpy(&cfg, f->data, sizeof(cfg));
	fz_port_apply_cfg(w, &cfg, (cfg.flags & FZ_CFG_F_FORCE) != 0, &ack);
	ack.applied = w->cfg_valid ? w->cur_cfg : cfg;
	send_names = w->n_xstats > 0 && (!w->xstats_sent || ack.reconfigured);

	fz_wbuf_init(&out);
	if (fz_encode_configure_ack(&out, &ack, w->xstats,
				    send_names ? w->n_xstats : 0) < 0) {
		fprintf(stderr, "pmdfuzz-worker: cannot encode CONFIGURE_ACK\n");
		fz_stop = 1;
	} else {
		if (send_names)
			w->xstats_sent = 1;
		fz_send(w, FZ_MSG_CONFIGURE_ACK, f->seq, out.data,
			(uint32_t)out.len);
	}
	fz_wbuf_free(&out);
}

static void handle_cov_get(struct fz_worker *w, const struct fz_frame *f)
{
	uint32_t size = fz_cov_map_size();
	uint8_t *buf;

	if (size == 0) {
		fz_send(w, FZ_MSG_COV_DATA, f->seq, NULL, 0);
		return;
	}
	buf = malloc(size);
	if (buf == NULL) {
		fz_send(w, FZ_MSG_COV_DATA, f->seq, NULL, 0);
		return;
	}
	fz_cov_get(buf, size);
	fz_send(w, FZ_MSG_COV_DATA, f->seq, buf, size);
	free(buf);
}

static void dispatch(struct fz_worker *w, const struct fz_frame *f)
{
	switch (f->type) {
	case FZ_MSG_HELLO:
		handle_hello(w, f);
		break;
	case FZ_MSG_CONFIGURE:
		handle_configure(w, f);
		break;
	case FZ_MSG_CASE_BATCH:
		fz_run_batch(w, f->data, f->len, f->seq);
		break;
	case FZ_MSG_COV_SYNC:
		fz_cov_sync(f->data, f->len);
		fz_send(w, FZ_MSG_COV_SYNC_ACK, f->seq, NULL, 0);
		break;
	case FZ_MSG_COV_GET:
		handle_cov_get(w, f);
		break;
	case FZ_MSG_PING:
		fz_send(w, FZ_MSG_PONG, f->seq, NULL, 0);
		break;
	case FZ_MSG_CLOSE:
		fz_stop = 1;
		break;
	default:
		fprintf(stderr, "pmdfuzz-worker: unexpected message type %u\n",
			f->type);
		break;
	}
}

/*
 * Idle in poll() rather than in read(): the supervisor's watchdog watches the
 * heartbeat in the shared page, which has to stay fresh while no frame is
 * arriving.
 */
static void main_loop(struct fz_worker *w)
{
	struct pollfd pfd;

	while (!fz_stop) {
		struct fz_frame f;
		int rc;

		fz_heartbeat(w);
		pfd.fd = w->fd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		rc = poll(&pfd, 1, 20);
		if (rc < 0) {
			if (errno == EINTR)
				continue;
			perror("pmdfuzz-worker: poll");
			break;
		}
		if (rc == 0)
			continue;
		if (fz_frame_recv(w->fd, &f) < 0) {
			if (errno == EPROTO)
				fprintf(stderr, "pmdfuzz-worker: malformed frame\n");
			break;
		}
		dispatch(w, &f);
		fz_frame_free(&f);
	}
}

/* ---- startup -------------------------------------------------------------- */

static void dynfields_init(struct fz_worker *w)
{
	struct rte_mbuf_dynfield params;

	w->dyn_timestamp = -1;
	w->dyn_userdata = -1;
	w->dyn_userdata2 = -1;
#ifdef RTE_MBUF_DYNFIELD_TIMESTAMP_NAME
	w->dyn_timestamp = rte_mbuf_dynfield_lookup(
		RTE_MBUF_DYNFIELD_TIMESTAMP_NAME, NULL);
#endif
	memset(&params, 0, sizeof(params));
	snprintf(params.name, sizeof(params.name), "userdata");
	params.size = sizeof(uint64_t);
	params.align = __alignof__(uint64_t);
	w->dyn_userdata = rte_mbuf_dynfield_register(&params);
	memset(&params, 0, sizeof(params));
	snprintf(params.name, sizeof(params.name), "userdata2");
	params.size = sizeof(uint64_t);
	params.align = __alignof__(uint64_t);
	w->dyn_userdata2 = rte_mbuf_dynfield_register(&params);
}

int main(int argc, char **argv)
{
	struct fz_worker w;
	struct sigaction sa;
	int shm_fd = -1;
	int eal_argc = 0;
	char **eal_argv = NULL;
	int eal_ok = 0;
	int port_ok = 0;
	int rc = 1;
	int i;

	memset(&w, 0, sizeof(w));
	w.fd = -1;

	/* first pass over the arguments: locate the shared-page descriptor */
	for (i = 1; i + 1 < argc; i++) {
		if (strcmp(argv[i], "--") == 0)
			break;
		if (strcmp(argv[i], "--shm-fd") == 0)
			shm_fd = atoi(argv[i + 1]);
	}
	if (parse_args(&w, argc, argv, shm_fd, &eal_argc, &eal_argv) < 0) {
		fprintf(stderr,
			"usage: pmdfuzz-worker --fd N --shm-fd N --bdf BDF "
			"[--lcore N] [--mbuf-count N] [--mbuf-cache N] "
			"[--data-room N] [--priv-size N] [--no-huge] -- <EAL args>\n");
		return 2;
	}

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	w.shm = mmap(NULL, sizeof(struct fz_shm), PROT_READ | PROT_WRITE,
		     MAP_SHARED, shm_fd, 0);
	if (w.shm == MAP_FAILED) {
		perror("pmdfuzz-worker: mmap");
		return 1;
	}
	if (w.shm->magic != FZ_SHM_MAGIC || w.shm->version != FZ_SHM_VERSION) {
		fprintf(stderr, "pmdfuzz-worker: unexpected shared page layout\n");
		return 1;
	}
	w.shm->state = FZ_WS_STARTING;
	w.shm->pid = (uint32_t)getpid();
	w.shm->phase = FZ_PH_IDLE;
	w.shm->progress++;
	snprintf(w.shm->bdf, sizeof(w.shm->bdf), "%s", w.bdf);
	fz_heartbeat(&w);

	/* Nothing below can refresh the heartbeat while a DPDK call is in
	 * flight; the supervisor allows 60 s in the STARTING state. */
	if (rte_eal_init(eal_argc, eal_argv) < 0) {
		fprintf(stderr, "pmdfuzz-worker: rte_eal_init failed\n");
		goto out;
	}
	eal_ok = 1;
	fz_heartbeat(&w);
	if (fz_port_find(&w) < 0)
		goto out;
	port_ok = 1;
	fz_heartbeat(&w);
	if (fz_pool_create(&w) < 0)
		goto out;
	dynfields_init(&w);
	fz_port_refresh_xstats(&w);

	w.shm->state = FZ_WS_READY;
	fz_heartbeat(&w);
	main_loop(&w);
	rc = 0;

out:
	if (port_ok) {
		if (w.started)
			rte_eth_dev_stop(w.port_id);
		if (w.cfg_valid)
			rte_eth_dev_close(w.port_id);
	}
	fz_ops_release(&w);
	fz_extbuf_forget_all(&w);
	fz_pool_destroy(&w);
	free(w.xstats);
	free(w.xs_names);
	free(w.xs_tmp);
	free(w.xs_vals);
	free(w.xs_before);
	free(w.log_buf);
	if (eal_ok)
		rte_eal_cleanup();
	w.shm->state = FZ_WS_EXITED;
	fz_heartbeat(&w);
	return rc;
}

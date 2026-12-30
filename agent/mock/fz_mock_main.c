/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * pmdfuzz-mock: command line, the message loop and the per-case runner.
 *
 * Command line (the supervisor builds it, see agent/supervisor/worker.c):
 *
 *   pmdfuzz-mock --fd 3 --shm-fd 4 --bdf <label> --lcore <n>
 *                [--mbuf-count N] [--mbuf-cache N] [--data-room N]
 *                [--priv-size N] [--no-huge] [--mock-args "k=v ..."]
 *                -- <EAL arguments>
 *
 * The EAL arguments are passed through untouched. The mock's own options
 * travel in the open request's eal_extra as key=value tokens after "--" (or
 * in --mock-args); the ones it knows are taken out before rte_eal_init(),
 * everything else is EAL's.
 */
#include "fz_mock.h"

#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static struct fz_mock g_mock;

/* ---- small services --------------------------------------------------------- */

void fz_m_heartbeat(struct fz_mock *m)
{
	if (m->shm != NULL)
		m->shm->heartbeat_ns = fz_mono_ns();
}

void fz_m_phase(struct fz_mock *m, enum fz_phase phase)
{
	if (m->shm == NULL)
		return;
	m->shm->phase = (uint32_t)phase;
	m->shm->progress++;
	m->shm->heartbeat_ns = fz_mono_ns();
}

int fz_m_send(struct fz_mock *m, uint16_t type, uint32_t seq, const void *payload,
	      uint32_t len)
{
	return fz_frame_send(m->fd, type, seq, payload, len);
}

void fz_m_anomaly_capped(struct fz_m_run *run, unsigned *counter, unsigned cap,
			 uint16_t code, uint16_t severity, const char *fmt, ...)
{
	char text[1024];
	va_list ap;

	if (++(*counter) > cap)
		return;
	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	fz_result_anomaly(run->res, code, severity, "%s", text);
}

static void fz_m_event(struct fz_mock *m, uint32_t code, uint64_t case_id,
		       const char *fmt, ...)
{
	char text[512];
	struct fz_event ev;
	struct fz_wbuf w;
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
	ev.epoch = m->shm != NULL ? m->shm->epoch : 0;
	ev.case_id = case_id;
	ev.len = (uint32_t)n;
	fz_wbuf_init(&w);
	fz_wbuf_put(&w, &ev, sizeof(ev));
	fz_wbuf_put(&w, text, (size_t)n);
	fz_m_send(m, FZ_MSG_EVENT, 0, w.data, (uint32_t)w.len);
	fz_wbuf_free(&w);
}

/* ---- command line ----------------------------------------------------------- */

/* One key=value token of the mock's own options; 0 when it is not ours. */
static int fz_m_option(struct fz_mock *m, const char *tok)
{
	const char *eq = strchr(tok, '=');
	const char *val;
	char key[32];
	size_t n;

	if (eq == NULL)
		return 0;
	n = (size_t)(eq - tok);
	while (n > 0 && tok[0] == '-') {
		tok++;
		n--;
	}
	if (n == 0 || n >= sizeof(key))
		return 0;
	memcpy(key, tok, n);
	key[n] = '\0';
	val = eq + 1;

	if (strcmp(key, "model") == 0) {
		size_t i, len = strlen(val);

		if (len == 0 || len >= sizeof(m->model))
			return 0;
		for (i = 0; i < len; i++)
			m->model[i] = (char)((val[i] >= 'A' && val[i] <= 'Z') ?
					     val[i] - 'A' + 'a' : val[i]);
		m->model[len] = '\0';
		if (strcmp(m->model, "sp620") != 0 && strcmp(m->model, "sp560") != 0 &&
		    strcmp(m->model, "sp230") != 0) {
			fprintf(stderr, "pmdfuzz-mock: unknown model '%s' (sp620, sp560, sp230)\n",
				val);
			exit(2);
		}
		return 1;
	}
	if (strcmp(key, "rx_cqe_compact_en") == 0) {
		m->rx_cqe_compact_en = !(strcmp(val, "0") == 0 || strcmp(val, "false") == 0 ||
					 strcmp(val, "no") == 0);
		return 1;
	}
	if (strcmp(key, "feature_mask") == 0) {
		m->feature_mask = strtoull(val, NULL, 0);
		m->have_feature_mask = 1;
		return 1;
	}
	return 0;
}

/* Split on commas and whitespace, the way pmdfuzz.mock.cqe.form_from_eal_extra does. */
static void fz_m_options(struct fz_mock *m, const char *text)
{
	char *copy = strdup(text);
	char *save = NULL;
	char *tok;

	if (copy == NULL)
		return;
	for (tok = strtok_r(copy, ", \t", &save); tok != NULL;
	     tok = strtok_r(NULL, ", \t", &save))
		(void)fz_m_option(m, tok);
	free(copy);
}

static int fz_m_dynfield(const char *name)
{
	struct rte_mbuf_dynfield d;

	memset(&d, 0, sizeof(d));
	snprintf(d.name, sizeof(d.name), "%s", name);
	d.size = sizeof(uint64_t);
	d.align = (unsigned int)__alignof__(uint64_t);
	return rte_mbuf_dynfield_register(&d);
}

/* ---- message handlers ------------------------------------------------------- */

static void fz_m_send_result(struct fz_mock *m, struct fz_result *res, uint32_t seq)
{
	struct fz_wbuf w;

	fz_wbuf_init(&w);
	if (fz_result_encode(res, &w) == 0)
		fz_m_send(m, FZ_MSG_CASE_RESULT, seq, w.data, (uint32_t)w.len);
	fz_wbuf_free(&w);
}

static void fz_m_handle_hello(struct fz_mock *m, const struct fz_frame *f)
{
	struct fz_hello h;
	struct fz_worker_info info;
	struct fz_wbuf w;
	const struct fz_kv_u64 *flags;
	const struct fz_xstat_name *xs;
	uint32_t n_flags = 0, n_xs = 0;

	if (f->len < sizeof(h)) {
		fz_m_event(m, FZ_EV_LOG, 0, "short HELLO (%u bytes)", f->len);
		return;
	}
	memcpy(&h, f->data, sizeof(h));
	m->tag_key = h.tag_key;
	m->want_cov = (h.flags & FZ_HELLO_F_WANT_COV) != 0;

	fz_m_fill_info(m, &info);
	flags = fz_m_flag_table(&n_flags);
	xs = fz_m_xstat_names(&n_xs);
	fz_wbuf_init(&w);
	if (fz_encode_worker_info(&w, &info, flags, n_flags, xs, n_xs) == 0)
		fz_m_send(m, FZ_MSG_HELLO_ACK, f->seq, w.data, (uint32_t)w.len);
	fz_wbuf_free(&w);
}

static void fz_m_handle_configure(struct fz_mock *m, const struct fz_frame *f)
{
	struct fz_port_cfg cfg;
	struct fz_configure_ack ack;
	struct fz_wbuf w;
	const struct fz_xstat_name *xs;
	uint32_t n_xs = 0;

	if (f->len < sizeof(cfg)) {
		fz_m_event(m, FZ_EV_LOG, 0, "short CONFIGURE (%u bytes)", f->len);
		return;
	}
	memcpy(&cfg, f->data, sizeof(cfg));
	fz_m_apply_cfg(m, &cfg, (cfg.flags & FZ_CFG_F_FORCE) != 0, &ack);
	xs = fz_m_xstat_names(&n_xs);
	fz_wbuf_init(&w);
	if (fz_encode_configure_ack(&w, &ack, xs, n_xs) == 0)
		fz_m_send(m, FZ_MSG_CONFIGURE_ACK, f->seq, w.data, (uint32_t)w.len);
	fz_wbuf_free(&w);
}

/* ---- one case --------------------------------------------------------------- */

/* Returns the number of anomalies the case reported. */
static uint32_t fz_m_run_case(struct fz_mock *m, const struct fz_case *c, uint32_t seq)
{
	struct fz_result res;
	struct fz_m_run run;
	struct fz_configure_ack ack;
	uint32_t status;

	fz_result_init(&res, c->case_id);
	memset(&run, 0, sizeof(run));
	run.c = c;
	run.res = &res;
	run.start_ns = fz_mono_ns();
	if (m->shm != NULL) {
		m->shm->state = FZ_WS_BUSY;
		m->shm->case_id = c->case_id;
		m->shm->case_start_ns = run.start_ns;
	}
	fz_m_phase(m, FZ_PH_CONFIGURE);
	fz_m_log_begin(m);
	if (!(c->flags & FZ_CASE_F_SKIP_COV))
		fz_m_cov_reset();

	/* what the previous case left behind */
	fz_m_pending_release(m);
	fz_m_scratch_release(m);
	fz_m_flows_release(m);
	fz_m_txq_reset(m);
	fz_m_rxq_release(m);
	fz_m_parents_release(m);
	fz_m_extbuf_check(m, &res);

	if (!m->cfg_valid || memcmp(&m->cfg_req, &c->cfg, sizeof(c->cfg)) != 0) {
		if (fz_m_apply_cfg(m, &c->cfg, 0, &ack) != 0) {
			fz_result_anomaly(&res, FZ_ANOM_INTERNAL, FZ_SEV_ERROR,
					  "configure failed: %s", ack.message);
			run.st_error = 1;
			goto done;
		}
		res.hdr.flags |= FZ_RES_F_RECONFIGURED;
	}
	fz_m_xstats_read(m, run.xs_before);
	run.base_mp = rte_mempool_avail_count(m->mp);
	run.base_cpy = rte_mempool_avail_count(m->cpy_mp);
	run.built_mp = run.base_mp;
	run.built_cpy = run.base_cpy;

	fz_m_phase(m, FZ_PH_BUILD);
	if (c->role == FZ_ROLE_TX)
		fz_m_build_case(m, c, &run);

	fz_m_phase(m, FZ_PH_OPS);
	fz_m_ops_run(m, c, &res);

	switch (c->role) {
	case FZ_ROLE_TX:
		fz_m_phase(m, FZ_PH_TX);
		fz_m_run_tx(m, &run);
		break;
	case FZ_ROLE_INJECT:
		fz_m_phase(m, FZ_PH_RX);
		fz_m_run_inject(m, &run);
		break;
	case FZ_ROLE_NONE:
		break;
	default:
		fz_result_anomaly(&res, FZ_ANOM_INTERNAL, FZ_SEV_ERROR,
				  "role %u is not supported by the mock backend "
				  "(TX, INJECT and NONE are)", c->role);
		run.st_error = 1;
		break;
	}

	fz_m_phase(m, FZ_PH_CHECK);
	fz_m_chains_free(m, &run);
	fz_m_check_pool(m, &run);
	fz_m_check_xstats(m, &run);

done:
	fz_m_log_end(m, &run);
	if (!(c->flags & FZ_CASE_F_SKIP_COV))
		fz_m_cov_collect(&res);

	if (run.st_error)
		status = FZ_ST_ERROR;
	else if (run.st_rejected)
		status = FZ_ST_BUILDER_REJECTED;
	else if (run.st_timeout)
		status = FZ_ST_TIMEOUT;
	else if (res.hdr.n_anomalies > 0)
		status = FZ_ST_ANOMALY;
	else if (run.st_partial)
		status = FZ_ST_TX_PARTIAL;
	else
		status = FZ_ST_OK;

	res.hdr.status = status;
	res.hdr.elapsed_us = (uint32_t)((fz_mono_ns() - run.start_ns) / 1000);
	res.hdr.tx_sent = run.tx_sent;
	res.hdr.tx_not_sent = run.tx_not_sent;
	res.hdr.tx_freed = run.tx_freed;
	res.hdr.rx_count = run.rx_count;

	m->cases_done++;
	m->anomalies_total += res.hdr.n_anomalies;
	fz_m_send_result(m, &res, seq);

	free(run.chains);
	free(run.offered);
	free(run.offer_chain);
	if (m->shm != NULL) {
		m->shm->cases_done++;
		m->shm->anomalies += res.hdr.n_anomalies;
		m->shm->last_status = status;
		m->shm->case_id = 0;
		m->shm->state = FZ_WS_READY;
		m->shm->phase = FZ_PH_IDLE;
		m->shm->progress++;
	}
	fz_m_heartbeat(m);
	{
		uint32_t n = res.hdr.n_anomalies;

		fz_result_free(&res);
		return n;
	}
}

static void fz_m_handle_batch(struct fz_mock *m, const struct fz_frame *f)
{
	struct fz_batch b;
	struct fz_batch_done done;
	uint64_t anom_before = m->anomalies_total;
	uint32_t i, ran = 0, n_anom = 0;

	if (fz_batch_parse(f->data, f->len, &b) < 0) {
		fz_m_event(m, FZ_EV_LOG, 0, "malformed CASE_BATCH: %s", strerror(errno));
		return;
	}
	for (i = 0; i < b.n_cases; i++) {
		n_anom += fz_m_run_case(m, &b.cases[i], f->seq);
		ran++;
		if (!(b.cases[i].flags & FZ_CASE_F_STOP_ON_ANOMALY))
			continue;
		if (n_anom > 0 || m->shm->last_status != FZ_ST_OK) {
			i++;
			break;
		}
	}
	for (; i < b.n_cases; i++) {
		struct fz_result res;

		fz_result_init(&res, b.cases[i].case_id);
		res.hdr.status = FZ_ST_SKIPPED;
		fz_m_send_result(m, &res, f->seq);
		fz_result_free(&res);
	}

	memset(&done, 0, sizeof(done));
	done.first_case_id = b.cases[0].case_id;
	done.n_cases = ran;
	done.n_anomalies = (uint32_t)(m->anomalies_total - anom_before);
	fz_m_send(m, FZ_MSG_BATCH_DONE, f->seq, &done, sizeof(done));
	fz_batch_free(&b);
}

/* ---- main ------------------------------------------------------------------- */

int main(int argc, char **argv)
{
	struct fz_mock *m = &g_mock;
	char **eal_argv;
	const char *mock_args = NULL;
	int eal_argc = 0, shm_fd = -1, i = 1, rc;

	memset(m, 0, sizeof(*m));
	m->fd = FZ_FD_FRAMES;
	m->rx_cqe_compact_en = 1;
	m->scratch_last = -1;
	m->dyn_timestamp = m->dyn_userdata = m->dyn_userdata2 = -1;
	snprintf(m->model, sizeof(m->model), "sp620");
	signal(SIGPIPE, SIG_IGN);

	while (i < argc && strcmp(argv[i], "--") != 0) {
		const char *a = argv[i];

		if (strcmp(a, "--fd") == 0 && i + 1 < argc) {
			m->fd = atoi(argv[++i]);
		} else if (strcmp(a, "--shm-fd") == 0 && i + 1 < argc) {
			shm_fd = atoi(argv[++i]);
		} else if (strcmp(a, "--bdf") == 0 && i + 1 < argc) {
			snprintf(m->bdf, sizeof(m->bdf), "%s", argv[++i]);
		} else if (strcmp(a, "--lcore") == 0 && i + 1 < argc) {
			++i;               /* the mock is single threaded */
		} else if (strcmp(a, "--mbuf-count") == 0 && i + 1 < argc) {
			m->mbuf_count = (uint32_t)strtoul(argv[++i], NULL, 0);
		} else if (strcmp(a, "--mbuf-cache") == 0 && i + 1 < argc) {
			m->mbuf_cache = (uint32_t)strtoul(argv[++i], NULL, 0);
		} else if (strcmp(a, "--data-room") == 0 && i + 1 < argc) {
			m->data_room = (uint32_t)strtoul(argv[++i], NULL, 0);
		} else if (strcmp(a, "--priv-size") == 0 && i + 1 < argc) {
			m->priv_size = (uint32_t)strtoul(argv[++i], NULL, 0);
		} else if (strcmp(a, "--no-huge") == 0) {
			m->no_huge = 1;
		} else if (strcmp(a, "--mock-args") == 0 && i + 1 < argc) {
			mock_args = argv[++i];
		} else {
			fprintf(stderr, "pmdfuzz-mock: unknown option %s\n", a);
			return 2;
		}
		i++;
	}
	if (i < argc)
		i++;                           /* the "--" */

	eal_argv = calloc((size_t)argc + 1, sizeof(*eal_argv));
	if (eal_argv == NULL)
		return 1;
	for (; i < argc; i++) {
		if (strchr(argv[i], '=') != NULL && fz_m_option(m, argv[i]))
			continue;
		if (strpbrk(argv[i], ", \t") != NULL && strchr(argv[i], '=') != NULL) {
			/* a token like "model=sp230,rx_cqe_compact_en=0" */
			char *copy = strdup(argv[i]);

			if (copy != NULL) {
				int ours = 0;
				char *save = NULL;
				char *tok;

				for (tok = strtok_r(copy, ", \t", &save); tok != NULL;
				     tok = strtok_r(NULL, ", \t", &save))
					ours |= fz_m_option(m, tok);
				free(copy);
				if (ours)
					continue;
			}
		}
		eal_argv[eal_argc++] = argv[i];
	}
	if (mock_args != NULL)
		fz_m_options(m, mock_args);
	eal_argv[eal_argc] = NULL;

	rc = rte_eal_init(eal_argc, eal_argv);
	if (rc < 0) {
		fprintf(stderr, "pmdfuzz-mock: rte_eal_init() failed\n");
		return 1;
	}

	if (shm_fd >= 0) {
		void *p = mmap(NULL, sizeof(struct fz_shm), PROT_READ | PROT_WRITE,
			       MAP_SHARED, shm_fd, 0);

		if (p == MAP_FAILED) {
			fprintf(stderr, "pmdfuzz-mock: cannot map the shared page: %s\n",
				strerror(errno));
		} else {
			m->shm = p;
			if (m->shm->magic != FZ_SHM_MAGIC ||
			    m->shm->version != FZ_SHM_VERSION) {
				fprintf(stderr, "pmdfuzz-mock: bad shared page\n");
				return 1;
			}
		}
	}
	if (m->shm == NULL) {
		m->shm = &m->shm_local;
		m->shm->magic = FZ_SHM_MAGIC;
		m->shm->version = FZ_SHM_VERSION;
	}
	m->shm->pid = (uint32_t)getpid();
	m->shm->state = FZ_WS_STARTING;
	snprintf(m->shm->bdf, sizeof(m->shm->bdf), "%s", m->bdf);
	fz_m_heartbeat(m);

	/* 24.11 has no timestamp / userdata members; the case's values go into
	 * dynamic fields registered under the usual names */
	m->dyn_timestamp = fz_m_dynfield("timestamp");
	m->dyn_userdata = fz_m_dynfield("userdata");
	m->dyn_userdata2 = fz_m_dynfield("userdata2");

	if (fz_m_dev_init(m) != 0) {
		fprintf(stderr, "pmdfuzz-mock: cannot set up the fake device\n");
		return 1;
	}
	m->shm->state = FZ_WS_READY;
	fz_m_heartbeat(m);

	for (;;) {
		struct fz_frame f;

		if (fz_frame_recv(m->fd, &f) < 0) {
			if (errno != ECONNRESET)
				fprintf(stderr, "pmdfuzz-mock: frame read failed: %s\n",
					strerror(errno));
			break;
		}
		fz_m_heartbeat(m);
		switch (f.type) {
		case FZ_MSG_HELLO:
			fz_m_handle_hello(m, &f);
			break;
		case FZ_MSG_CONFIGURE:
			fz_m_handle_configure(m, &f);
			break;
		case FZ_MSG_CASE_BATCH:
			fz_m_handle_batch(m, &f);
			break;
		case FZ_MSG_COV_SYNC:
			fz_m_cov_sync(f.data, f.len);
			fz_m_send(m, FZ_MSG_COV_SYNC_ACK, f.seq, NULL, 0);
			break;
		case FZ_MSG_COV_GET:
			if (fz_m_cov_map_size() == 0) {
				fz_m_send(m, FZ_MSG_COV_DATA, f.seq, NULL, 0);
			} else {
				uint8_t *bm = malloc(fz_m_cov_map_size());

				if (bm == NULL) {
					fz_m_send(m, FZ_MSG_COV_DATA, f.seq, NULL, 0);
				} else {
					fz_m_cov_get(bm, fz_m_cov_map_size());
					fz_m_send(m, FZ_MSG_COV_DATA, f.seq, bm,
						  fz_m_cov_map_size());
					free(bm);
				}
			}
			break;
		case FZ_MSG_PING:
			fz_m_send(m, FZ_MSG_PONG, f.seq, NULL, 0);
			break;
		case FZ_MSG_CLOSE:
			fz_frame_free(&f);
			goto out;
		default:
			fz_m_event(m, FZ_EV_LOG, 0, "unexpected message type %u", f.type);
			break;
		}
		fz_frame_free(&f);
	}

out:
	m->shm->state = FZ_WS_STOPPING;
	fz_m_heartbeat(m);
	fz_m_pending_release(m);
	fz_m_scratch_release(m);
	fz_m_flows_release(m);
	fz_m_dev_cleanup(m);
	free(m->log_buf);
	m->shm->state = FZ_WS_EXITED;
	rte_eal_cleanup();
	return 0;
}

/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Console connections: one session per connection. A session is either a
 * host session (the console talks to the supervisor) or a worker session
 * (the console talks to one worker and the supervisor relays).
 */
#include "supervisor.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct session *session_accept(struct sup *sp, int fd)
{
	struct session *s;

	if (sp->n_sessions >= sp->cfg.max_sessions)
		return NULL;
	s = calloc(1, sizeof(*s));
	if (s == NULL)
		return NULL;
	s->fd = fd;
	s->kind = FZ_SESS_NEW;
	s->id = ++sp->next_session_id;
	s->w.pid = -1;
	s->w.sock = -1;
	s->w.errfd = -1;
	s->w.shm_fd = -1;
	fz_conn_init(&s->conn, fd);
	s->next = sp->sessions;
	sp->sessions = s;
	sp->n_sessions++;
	return s;
}

int session_send(struct session *s, uint16_t type, uint32_t seq,
		 const void *payload, uint32_t len)
{
	if (s->dead)
		return -1;
	if (fz_conn_push(&s->conn, type, seq, payload, len) < 0) {
		fz_log(FZ_LOG_ERR, "session %u: cannot queue frame type %u: %s",
		       s->id, type, strerror(s->conn.err));
		session_mark_dead(s, "out of memory");
		return -1;
	}
	return 0;
}

int session_event(struct session *s, uint32_t code, uint64_t case_id,
		  const char *text)
{
	struct fz_event ev;
	size_t len = text != NULL ? strlen(text) : 0;
	uint8_t stack[2048];
	uint8_t *buf = stack;
	int rc;

	if (s->dead)
		return -1;
	if (len > FZ_MAX_FRAME - sizeof(ev))
		len = FZ_MAX_FRAME - sizeof(ev);
	ev.code = code;
	ev.epoch = s->kind == FZ_SESS_WORKER ? s->w.epoch : 0;
	ev.case_id = case_id;
	ev.len = (uint32_t)len;
	ev.reserved = 0;
	if (sizeof(ev) + len > sizeof(stack)) {
		buf = malloc(sizeof(ev) + len);
		if (buf == NULL) {
			ev.len = 0;
			return session_send(s, FZ_MSG_EVENT, 0, &ev, sizeof(ev));
		}
	}
	memcpy(buf, &ev, sizeof(ev));
	if (len > 0)
		memcpy(buf + sizeof(ev), text, len);
	rc = session_send(s, FZ_MSG_EVENT, 0, buf, (uint32_t)(sizeof(ev) + len));
	if (buf != stack)
		free(buf);
	return rc;
}

void session_mark_dead(struct session *s, const char *why)
{
	if (s->dead)
		return;
	fz_log(FZ_LOG_INFO, "session %u: %s", s->id, why);
	if (s->fd >= 0) {
		close(s->fd);
		s->fd = -1;
	}
	fz_conn_free(&s->conn);
	s->dead = 1;
	if (s->w.pid > 0) {
		/* nobody is left to receive an event: just make it go away */
		s->w.stopping = 1;
		s->w.pending_restart = 0;
		worker_kill(s);
	}
}

static void handle_open(struct sup *sp, struct session *s,
			const struct fz_frame *f)
{
	struct fz_open_req req;
	const struct fz_build *b;
	struct worker *w = &s->w;
	struct fz_open_ack ack;
	char path[320];
	char err[256];

	s->kind = FZ_SESS_WORKER;
	memset(&ack, 0, sizeof(ack));
	ack.session_id = s->id;
	ack.epoch = 1;
	if (f->len != sizeof(req)) {
		ack.status = EINVAL;
		fz_strlcpy(ack.message, "bad OPEN payload size", sizeof(ack.message));
		goto reply;
	}
	memcpy(&req, f->data, sizeof(req));
	req.port_bdf[sizeof(req.port_bdf) - 1] = '\0';
	req.build_id[sizeof(req.build_id) - 1] = '\0';
	req.eal_extra[sizeof(req.eal_extra) - 1] = '\0';
	w->req = req;
	b = fz_config_find_build(&sp->cfg, req.build_id);
	if (b == NULL) {
		ack.status = ENOENT;
		snprintf(ack.message, sizeof(ack.message), "unknown build id '%s'",
			 req.build_id);
		goto reply;
	}
	if (access(b->path, X_OK) != 0) {
		ack.status = ENOENT;
		snprintf(ack.message, sizeof(ack.message), "worker binary %s: %s",
			 b->path, strerror(errno));
		goto reply;
	}
	fz_strlcpy(w->build_path, b->path, sizeof(w->build_path));
	fz_strlcpy(w->bdf, req.port_bdf, sizeof(w->bdf));
	w->auto_restart = (req.flags & FZ_OPEN_F_AUTO_RESTART) != 0;
	w->watchdog_ms = req.watchdog_ms;
	if (req.lcore != 0)
		w->lcore = (int)req.lcore;
	else
		w->lcore = sp->n_lcores > 0 ?
			   sp->lcores[sp->lcore_next++ % (uint32_t)sp->n_lcores] : 0;
	if (!(req.flags & (FZ_OPEN_F_MOCK | FZ_OPEN_F_VDEV | FZ_OPEN_F_NO_PCI))) {
		if (!fz_bdf_valid(w->bdf)) {
			ack.status = EINVAL;
			fz_strlcpy(ack.message, "invalid PCI address",
				   sizeof(ack.message));
			goto reply;
		}
		snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s", w->bdf);
		if (!fz_path_exists(path)) {
			ack.status = ENOENT;
			fz_strlcpy(ack.message, "no such PCI device",
				   sizeof(ack.message));
			goto reply;
		}
	}
	if (worker_spawn(sp, s, err, sizeof(err)) < 0) {
		ack.status = EIO;
		snprintf(ack.message, sizeof(ack.message), "cannot start worker: %s",
			 err);
		goto reply;
	}
	ack.epoch = w->epoch;
	ack.worker_pid = (uint32_t)w->pid;
	fz_strlcpy(ack.message, "ok", sizeof(ack.message));
reply:
	session_send(s, FZ_MSG_OPEN_ACK, f->seq, &ack, sizeof(ack));
}

static void session_dispatch(struct sup *sp, struct session *s,
			     const struct fz_frame *f)
{
	struct worker *w = &s->w;

	if (s->kind == FZ_SESS_NEW) {
		if (f->type == FZ_MSG_HOST_HELLO) {
			s->kind = FZ_SESS_HOST;
			host_handle_frame(sp, s, f);
			return;
		}
		if (f->type == FZ_MSG_OPEN) {
			handle_open(sp, s, f);
			return;
		}
		fz_log(FZ_LOG_WARN,
		       "session %u: first frame must be HOST_HELLO or OPEN, got type %u",
		       s->id, f->type);
		session_mark_dead(s, "first frame is neither HOST_HELLO nor OPEN");
		return;
	}
	if (s->kind == FZ_SESS_HOST) {
		host_handle_frame(sp, s, f);
		return;
	}

	/* worker session */
	switch (f->type) {
	case FZ_MSG_CLOSE:
		s->closing = 1;
		worker_request_stop(s);
		return;
	case FZ_MSG_PING:
		if (w->pid > 0 && w->sock >= 0)
			break;      /* let the worker answer */
		session_send(s, FZ_MSG_PONG, f->seq, NULL, 0);
		return;
	default:
		break;
	}
	if (w->pid > 0 && w->sock >= 0) {
		if (fz_conn_push(&w->conn, f->type, f->seq, f->data, f->len) < 0)
			fz_log(FZ_LOG_ERR, "session %u: cannot queue to worker: %s",
			       s->id, strerror(w->conn.err));
		return;
	}
	{
		char text[128];

		snprintf(text, sizeof(text),
			 "frame type %u dropped: no worker is running (epoch %u)",
			 f->type, w->epoch);
		fz_log(FZ_LOG_WARN, "session %u: %s", s->id, text);
		session_event(s, FZ_EV_LOG, 0, text);
	}
}

void session_console_io(struct sup *sp, struct session *s, short revents)
{
	int r = 0;

	if (s->dead)
		return;
	if (revents & (POLLIN | POLLHUP | POLLERR)) {
		r = fz_conn_fill(&s->conn);
		if (r < 0 && !s->conn.eof)
			fz_log(FZ_LOG_WARN, "session %u: read error: %s", s->id,
			       strerror(s->conn.err));
		for (;;) {
			struct fz_frame f;
			int p;

			if (s->dead || s->closing || !sp->running)
				break;
			p = fz_conn_pop(&s->conn, &f);
			if (p == 0)
				break;
			if (p < 0) {
				session_mark_dead(s,
					"protocol error on the console connection");
				return;
			}
			session_dispatch(sp, s, &f);
			fz_frame_free(&f);
		}
		if (r < 0 && !s->dead) {
			session_mark_dead(s, s->conn.eof ?
				"console closed the connection" :
				"console read failed");
			return;
		}
	}
}

void session_worker_io(struct sup *sp, struct session *s, short revents)
{
	struct worker *w = &s->w;
	int r = 0;

	(void)sp;
	if (w->pid <= 0 || w->sock < 0)
		return;
	if (revents & (POLLIN | POLLHUP | POLLERR)) {
		r = fz_conn_fill(&w->conn);
		for (;;) {
			struct fz_frame f;
			int p = fz_conn_pop(&w->conn, &f);

			if (p == 0)
				break;
			if (p < 0) {
				fz_log(FZ_LOG_WARN,
				       "session %u: protocol error from the worker",
				       s->id);
				break;
			}
			if (!s->dead && !s->closing)
				session_send(s, f.type, f.seq, f.data, f.len);
			fz_frame_free(&f);
		}
		if (r < 0) {
			/* EOF or error: SIGCHLD carries the authoritative exit
			 * status, so stop polling this descriptor and wait */
			fz_log(FZ_LOG_DEBUG, "session %u: worker connection %s",
			       s->id, w->conn.eof ? "closed by the worker" :
			       "failed");
			close(w->sock);
			w->sock = -1;
			fz_conn_free(&w->conn);
		}
	}
}

void session_stderr_io(struct sup *sp, struct session *s, short revents)
{
	(void)sp;
	(void)revents;
	worker_drain_stderr(s);
}

void session_flush(struct session *s)
{
	struct worker *w = &s->w;

	if (s->dead)
		return;
	if (s->conn.woff < s->conn.wlen) {
		if (fz_conn_flush(&s->conn) < 0) {
			session_mark_dead(s, "console write failed");
			return;
		}
	}
	if (w->pid > 0 && w->sock >= 0 && w->conn.woff < w->conn.wlen) {
		if (fz_conn_flush(&w->conn) < 0) {
			fz_log(FZ_LOG_WARN, "session %u: write to worker failed: %s",
			       s->id, strerror(w->conn.err));
			close(w->sock);
			w->sock = -1;
			fz_conn_free(&w->conn);
		}
	}
}

void session_close(struct sup *sp, struct session *s)
{
	struct session **pp = &sp->sessions;

	while (*pp != NULL && *pp != s)
		pp = &(*pp)->next;
	if (*pp == s) {
		*pp = s->next;
		sp->n_sessions--;
	}
	worker_release(s);
	if (s->fd >= 0)
		close(s->fd);
	fz_conn_free(&s->conn);
	free(s);
}

/* Free the sessions that are finished: the console is gone and no worker is
 * running, or the session was closed cleanly and everything was flushed. */
void session_sweep(struct sup *sp)
{
	struct session *s = sp->sessions;

	while (s != NULL) {
		struct session *next = s->next;
		int done = 0;

		if (s->w.pid <= 0) {
			if (s->dead)
				done = 1;
			else if (s->closing && s->conn.woff >= s->conn.wlen)
				done = 1;
		}
		if (done)
			session_close(sp, s);
		s = next;
	}
}

void session_shutdown_all(struct sup *sp)
{
	struct session *s;
	uint64_t deadline;

	for (s = sp->sessions; s != NULL; s = s->next) {
		if (s->w.pid > 0) {
			s->w.stopping = 1;
			s->w.pending_restart = 0;
			kill(s->w.pid, SIGTERM);
		}
	}
	deadline = fz_mono_ns() + (uint64_t)FZ_KILL_GRACE_MS * 1000000ull;
	for (;;) {
		struct timespec ts = { 0, 10 * 1000 * 1000L };
		int status;
		pid_t pid = waitpid(-1, &status, WNOHANG);

		if (pid > 0) {
			for (s = sp->sessions; s != NULL; s = s->next) {
				if (s->w.pid == pid) {
					worker_exited(sp, s, status);
					break;
				}
			}
			continue;
		}
		if (pid < 0 && errno != EINTR)
			break;      /* no children left */
		if (fz_mono_ns() >= deadline)
			break;
		nanosleep(&ts, NULL);
	}
	for (s = sp->sessions; s != NULL; s = s->next) {
		if (s->w.pid > 0) {
			kill(s->w.pid, SIGKILL);
			fz_log(FZ_LOG_WARN, "session %u: worker %d killed at shutdown",
			       s->id, (int)s->w.pid);
		}
	}
	while (waitpid(-1, NULL, 0) > 0)
		;
	while (sp->sessions != NULL) {
		s = sp->sessions;
		sp->sessions = s->next;
		worker_release(s);
		if (s->fd >= 0)
			close(s->fd);
		fz_conn_free(&s->conn);
		free(s);
	}
	sp->n_sessions = 0;
}

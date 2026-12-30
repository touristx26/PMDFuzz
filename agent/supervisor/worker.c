/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Worker lifecycle: spawn, stop, reap, restart, watchdog.
 *
 * A worker is a separate process reached through a socketpair (frames) and
 * a shared page (case in flight, heartbeat). The supervisor never links
 * DPDK; the worker inherits exactly four descriptors: 0 from /dev/null, 1
 * and 2 on a pipe the supervisor reads, 3 the frames and 4 the shared page.
 */
#include "supervisor.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

static const char *const phase_names[] = {
	"idle", "configure", "build", "ops", "tx", "drain", "rx", "check"
};

static void set_nonblock(int fd)
{
	int fl = fcntl(fd, F_GETFL, 0);

	if (fl >= 0)
		fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

/* Keep a descriptor away from the numbers the child dup2()s onto. */
static int move_fd_above(int fd, int min)
{
	int nfd;

	if (fd >= min)
		return fd;
	nfd = fcntl(fd, F_DUPFD_CLOEXEC, min);
	if (nfd < 0)
		return -1;
	close(fd);
	return nfd;
}

static int shm_create(struct worker *w, char *err, size_t err_size)
{
	int fd = -1;

#ifdef __NR_memfd_create
	fd = (int)syscall(__NR_memfd_create, "pmdfuzz-shm", MFD_CLOEXEC);
#endif
	if (fd < 0) {
		char name[64];

		snprintf(name, sizeof(name), "/pmdfuzz-%d-%u", (int)getpid(),
			 (unsigned)(w->epoch + 1));
		fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
		if (fd >= 0)
			shm_unlink(name);
	}
	if (fd < 0) {
		snprintf(err, err_size, "cannot create the shared page: %s",
			 strerror(errno));
		return -1;
	}
	if (ftruncate(fd, (off_t)sizeof(struct fz_shm)) < 0) {
		snprintf(err, err_size, "cannot size the shared page: %s",
			 strerror(errno));
		close(fd);
		return -1;
	}
	w->shm = mmap(NULL, sizeof(struct fz_shm), PROT_READ | PROT_WRITE,
		      MAP_SHARED, fd, 0);
	if (w->shm == MAP_FAILED) {
		w->shm = NULL;
		snprintf(err, err_size, "cannot map the shared page: %s",
			 strerror(errno));
		close(fd);
		return -1;
	}
	w->shm_fd = fd;
	return 0;
}

/* Runs in the child between fork() and execv(). */
static void child_exec(const struct worker *w, int sock, int errw, int shmfd)
{
	char *argv[64];
	char nums[6][24];
	char lcore_s[16];
	char extra[sizeof(w->req.eal_extra) + 1];
	char *extra_argv[FZ_EAL_EXTRA_MAX];
	unsigned int flags = w->req.flags;
	int n = 0, nn = 0, ne, i, nul;
	sigset_t empty;

	/* the supervisor blocks these; the worker must not inherit that */
	sigemptyset(&empty);
	sigprocmask(SIG_SETMASK, &empty, NULL);
	signal(SIGPIPE, SIG_DFL);

	if (dup2(errw, STDOUT_FILENO) < 0 ||
	    dup2(errw, STDERR_FILENO) < 0 ||
	    dup2(sock, FZ_FD_FRAMES) < 0 ||
	    dup2(shmfd, FZ_FD_SHM) < 0)
		_exit(126);
	nul = open("/dev/null", O_RDONLY);
	if (nul >= 0) {
		if (nul > STDERR_FILENO)
			dup2(nul, STDIN_FILENO);
		if (nul > STDERR_FILENO)
			close(nul);
	}

	snprintf(lcore_s, sizeof(lcore_s), "%d", w->lcore);
	argv[n++] = (char *)w->build_path;
	argv[n++] = "--fd";
	argv[n++] = "3";
	argv[n++] = "--shm-fd";
	argv[n++] = "4";
	argv[n++] = "--bdf";
	argv[n++] = (char *)w->bdf;
	argv[n++] = "--lcore";
	argv[n++] = lcore_s;
	if (w->req.mempool_mbufs != 0) {
		snprintf(nums[nn], sizeof(nums[nn]), "%u", w->req.mempool_mbufs);
		argv[n++] = "--mbuf-count";
		argv[n++] = nums[nn++];
	}
	if (w->req.mempool_cache != 0) {
		snprintf(nums[nn], sizeof(nums[nn]), "%u", w->req.mempool_cache);
		argv[n++] = "--mbuf-cache";
		argv[n++] = nums[nn++];
	}
	if (w->req.data_room_size != 0) {
		snprintf(nums[nn], sizeof(nums[nn]), "%u", w->req.data_room_size);
		argv[n++] = "--data-room";
		argv[n++] = nums[nn++];
	}
	if (w->req.priv_size != 0) {
		snprintf(nums[nn], sizeof(nums[nn]), "%u", w->req.priv_size);
		argv[n++] = "--priv-size";
		argv[n++] = nums[nn++];
	}
	if (flags & FZ_OPEN_F_NO_HUGE)
		argv[n++] = "--no-huge";
	argv[n++] = "--";
	/* EAL arguments, as docs/INTERFACES.md specifies them */
	argv[n++] = "-l";
	argv[n++] = lcore_s;
	if (!(flags & (FZ_OPEN_F_MOCK | FZ_OPEN_F_VDEV | FZ_OPEN_F_NO_PCI)) &&
	    w->bdf[0] != '\0') {
		argv[n++] = "-a";
		argv[n++] = (char *)w->bdf;
	}
	argv[n++] = "--file-prefix";
	argv[n++] = (char *)w->file_prefix;
	if (flags & FZ_OPEN_F_NO_HUGE)
		argv[n++] = "--no-huge";
	if (flags & (FZ_OPEN_F_MOCK | FZ_OPEN_F_NO_PCI))
		argv[n++] = "--no-pci";
	memcpy(extra, w->req.eal_extra, sizeof(w->req.eal_extra));
	extra[sizeof(extra) - 1] = '\0';
	ne = fz_split_ws(extra, extra_argv, FZ_EAL_EXTRA_MAX);
	for (i = 0; i < ne && n < (int)(sizeof(argv) / sizeof(argv[0])) - 1; i++)
		argv[n++] = extra_argv[i];
	argv[n] = NULL;

	execv(w->build_path, argv);
	dprintf(STDERR_FILENO, "pmdfuzz-supervisor: cannot execute %s: %s\n",
		w->build_path, strerror(errno));
	_exit(127);
}

int worker_spawn(struct sup *sp, struct session *s, char *err, size_t err_size)
{
	struct worker *w = &s->w;
	int sv[2] = { -1, -1 };
	int ep[2] = { -1, -1 };
	int shmfd;
	struct fz_shm *shm;
	uint64_t now;
	pid_t pid;

	worker_release(s);
	w->pid = -1;
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0) {
		snprintf(err, err_size, "socketpair: %s", strerror(errno));
		return -1;
	}
	if (pipe2(ep, O_CLOEXEC) < 0) {
		snprintf(err, err_size, "pipe: %s", strerror(errno));
		goto fail;
	}
	if (shm_create(w, err, err_size) < 0)
		goto fail;
	shm = w->shm;
	shmfd = move_fd_above(w->shm_fd, 10);
	sv[1] = move_fd_above(sv[1], 10);
	ep[1] = move_fd_above(ep[1], 10);
	if (shmfd < 0 || sv[1] < 0 || ep[1] < 0) {
		snprintf(err, err_size, "cannot arrange descriptors: %s",
			 strerror(errno));
		goto fail;
	}
	w->shm_fd = shmfd;

	snprintf(w->file_prefix, sizeof(w->file_prefix), "fzsup%ue%u", s->id,
		 w->epoch + 1);
	now = fz_mono_ns();
	memset(shm, 0, sizeof(*shm));
	shm->magic = FZ_SHM_MAGIC;
	shm->version = FZ_SHM_VERSION;
	shm->epoch = w->epoch + 1;
	shm->state = FZ_WS_STARTING;
	shm->heartbeat_ns = now;
	fz_strlcpy(shm->bdf, w->bdf, sizeof(shm->bdf));

	pid = fork();
	if (pid < 0) {
		snprintf(err, err_size, "fork: %s", strerror(errno));
		goto fail;
	}
	if (pid == 0) {
		child_exec(w, sv[1], ep[1], shmfd);
		_exit(127);       /* not reached */
	}

	close(sv[1]);
	close(ep[1]);
	set_nonblock(sv[0]);
	set_nonblock(ep[0]);
	w->pid = pid;
	w->sock = sv[0];
	w->errfd = ep[0];
	w->epoch++;
	shm->epoch = w->epoch;
	shm->pid = (uint32_t)pid;
	w->start_ns = now;
	w->stopping = 0;
	w->term_deadline_ns = 0;
	w->kill_sent = 0;
	w->reported = 0;
	w->pending_restart = 0;
	fz_conn_init(&w->conn, w->sock);
	if (w->err_tail.data == NULL)
		fz_tail_init(&w->err_tail, FZ_ERR_TAIL_BYTES);
	else
		w->err_tail.len = 0;
	fz_log(FZ_LOG_INFO,
	       "session %u: worker pid %d (%s, bdf '%s', lcore %d, prefix %s, epoch %u)",
	       s->id, (int)pid, w->build_path, w->bdf, w->lcore,
	       w->file_prefix, w->epoch);
	return 0;

fail:
	if (sv[0] >= 0)
		close(sv[0]);
	if (sv[1] >= 0)
		close(sv[1]);
	if (ep[0] >= 0)
		close(ep[0]);
	if (ep[1] >= 0)
		close(ep[1]);
	if (w->shm != NULL) {
		munmap(w->shm, sizeof(struct fz_shm));
		w->shm = NULL;
	}
	if (w->shm_fd >= 0) {
		close(w->shm_fd);
		w->shm_fd = -1;
	}
	return -1;
}

void worker_kill(struct session *s)
{
	struct worker *w = &s->w;

	if (w->pid <= 0 || w->kill_sent)
		return;
	if (kill(w->pid, SIGKILL) == 0)
		w->kill_sent = 1;
	else
		fz_log(FZ_LOG_WARN, "session %u: cannot kill worker %d: %s",
		       s->id, (int)w->pid, strerror(errno));
}

void worker_request_stop(struct session *s)
{
	struct worker *w = &s->w;

	if (w->pid <= 0)
		return;
	w->stopping = 1;
	if (w->kill_sent)
		return;
	if (kill(w->pid, SIGTERM) != 0)
		fz_log(FZ_LOG_WARN, "session %u: cannot signal worker %d: %s",
		       s->id, (int)w->pid, strerror(errno));
	w->term_deadline_ns = fz_mono_ns() +
			      (uint64_t)FZ_KILL_GRACE_MS * 1000000ull;
}

/*
 * SIGKILL and wait for the exit. Used by the recovery path, where the device
 * must not be reset under a process that still has it open. Blocks the loop
 * for at most timeout_ms.
 */
int worker_stop_sync(struct sup *sp, struct session *s, uint32_t timeout_ms)
{
	struct worker *w = &s->w;
	uint64_t deadline;

	if (w->pid <= 0)
		return 0;
	w->stopping = 1;
	if (kill(w->pid, SIGKILL) != 0 && errno != ESRCH) {
		fz_log(FZ_LOG_WARN, "session %u: cannot kill worker %d: %s",
		       s->id, (int)w->pid, strerror(errno));
		return -1;
	}
	w->kill_sent = 1;
	deadline = fz_mono_ns() + (uint64_t)timeout_ms * 1000000ull;
	for (;;) {
		struct timespec ts = { 0, 5 * 1000 * 1000L };
		int status;
		pid_t r = waitpid(w->pid, &status, WNOHANG);

		if (r == w->pid) {
			worker_exited(sp, s, status);
			return 0;
		}
		if (r < 0 && errno != EINTR) {
			fz_log(FZ_LOG_WARN, "session %u: waitpid(%d): %s",
			       s->id, (int)w->pid, strerror(errno));
			return -1;
		}
		if (fz_mono_ns() >= deadline)
			return -1;
		nanosleep(&ts, NULL);
	}
}

void worker_drain_stderr(struct session *s)
{
	struct worker *w = &s->w;
	char buf[4096];

	if (w->errfd < 0)
		return;
	for (;;) {
		ssize_t n = read(w->errfd, buf, sizeof(buf));

		if (n > 0) {
			fz_tail_append(&w->err_tail, buf, (size_t)n);
			continue;
		}
		if (n == 0) {
			/* the worker closed its end: stop polling this pipe */
			close(w->errfd);
			w->errfd = -1;
			break;
		}
		if (errno == EINTR)
			continue;
		break;      /* EAGAIN */
	}
}

void worker_release(struct session *s)
{
	struct worker *w = &s->w;

	if (w->sock >= 0) {
		close(w->sock);
		w->sock = -1;
	}
	fz_conn_free(&w->conn);
	if (w->errfd >= 0) {
		close(w->errfd);
		w->errfd = -1;
	}
	if (w->shm != NULL) {
		munmap(w->shm, sizeof(struct fz_shm));
		w->shm = NULL;
	}
	if (w->shm_fd >= 0) {
		close(w->shm_fd);
		w->shm_fd = -1;
	}
	fz_tail_free(&w->err_tail);
}

static void report_exit(struct session *s, int status, pid_t pid,
			uint64_t case_id)
{
	struct worker *w = &s->w;
	char head[512];
	char *dmesg;
	char *text;
	size_t cap, len, dlen;
	int crashed = WIFSIGNALED(status) ||
		      (WIFEXITED(status) && WEXITSTATUS(status) != 0);
	uint32_t code = crashed ? FZ_EV_WORKER_CRASH : FZ_EV_WORKER_EXIT;
	uint32_t phase = w->shm != NULL ? w->shm->phase : 0;
	uint32_t state = w->shm != NULL ? w->shm->state : 0;
	uint32_t progress = w->shm != NULL ? w->shm->progress : 0;
	uint64_t done = w->shm != NULL ? w->shm->cases_done : 0;
	uint64_t anomalies = w->shm != NULL ? w->shm->anomalies : 0;

	if (WIFSIGNALED(status))
		snprintf(head, sizeof(head), "signal=%d (%s) pid=%d epoch=%u\n",
			 WTERMSIG(status), strsignal(WTERMSIG(status)),
			 (int)pid, w->epoch);
	else
		snprintf(head, sizeof(head), "exit=%d pid=%d epoch=%u\n",
			 WEXITSTATUS(status), (int)pid, w->epoch);
	len = (size_t)snprintf(head + strlen(head), sizeof(head) - strlen(head),
			       "case=%llu phase=%u (%s) state=%u progress=%u "
			       "cases_done=%llu anomalies=%llu\n",
			       (unsigned long long)case_id, phase,
			       phase < sizeof(phase_names) / sizeof(phase_names[0]) ?
			       phase_names[phase] : "?", state, progress,
			       (unsigned long long)done,
			       (unsigned long long)anomalies);

	dmesg = malloc(FZ_DMESG_BYTES);
	dlen = dmesg != NULL ? fz_capture_dmesg(dmesg, FZ_DMESG_BYTES) : 0;
	cap = strlen(head) + 64 + w->err_tail.len + 64 + dlen + 1;
	text = malloc(cap);
	if (text == NULL) {
		session_event(s, code, case_id, head);
		free(dmesg);
		return;
	}
	len = (size_t)snprintf(text, cap, "%s--- worker stderr (last %zu bytes) ---\n",
			       head, w->err_tail.len);
	if (w->err_tail.len > 0 && len + w->err_tail.len < cap) {
		memcpy(text + len, w->err_tail.data, w->err_tail.len);
		len += w->err_tail.len;
	}
	if (len < cap)
		len += (size_t)snprintf(text + len, cap - len,
					"\n--- dmesg (last 40 lines) ---\n%s\n",
					dmesg != NULL ? dmesg : "");
	session_event(s, code, case_id, text);
	free(text);
	free(dmesg);
}

static void restarted_event(struct session *s)
{
	char text[128];

	snprintf(text, sizeof(text), "pid=%d epoch=%u", (int)s->w.pid,
		 s->w.epoch);
	session_event(s, FZ_EV_WORKER_RESTARTED, 0, text);
}

void worker_notify_restarted(struct session *s)
{
	restarted_event(s);
}

void worker_exited(struct sup *sp, struct session *s, int status)
{
	struct worker *w = &s->w;
	uint64_t case_id = w->shm != NULL ? w->shm->case_id : 0;
	uint64_t now;
	pid_t pid = w->pid;

	worker_drain_stderr(s);
	if (w->sock >= 0) {
		close(w->sock);
		w->sock = -1;
	}
	fz_conn_free(&w->conn);
	if (w->errfd >= 0) {
		close(w->errfd);
		w->errfd = -1;
	}
	if (w->shm != NULL) {
		munmap(w->shm, sizeof(struct fz_shm));
		w->shm = NULL;
	}
	if (w->shm_fd >= 0) {
		close(w->shm_fd);
		w->shm_fd = -1;
	}
	w->pid = -1;
	w->kill_sent = 0;
	w->term_deadline_ns = 0;

	if (!w->stopping && !w->reported && !s->dead) {
		if (WIFSIGNALED(status))
			fz_log(FZ_LOG_ERR, "session %u: worker %d died from signal %d (%s), case %llu",
			       s->id, (int)pid, WTERMSIG(status),
			       strsignal(WTERMSIG(status)),
			       (unsigned long long)case_id);
		else
			fz_log(FZ_LOG_INFO, "session %u: worker %d exited with code %d, case %llu",
			       s->id, (int)pid, WEXITSTATUS(status),
			       (unsigned long long)case_id);
		report_exit(s, status, pid, case_id);
	}

	if (w->stopping || s->dead)
		return;         /* CLOSE, recovery or a vanished console */

	if (w->auto_restart && !w->give_up) {
		char text[160];
		uint64_t delay_ms;

		now = fz_mono_ns();
		if (now - w->window_start_ns >
		    (uint64_t)sp->cfg.restart_window_s * 1000000000ull) {
			w->window_start_ns = now;
			w->restarts = 0;
		}
		w->restarts++;
		if (w->restarts > sp->cfg.restart_limit) {
			w->give_up = 1;
			snprintf(text, sizeof(text),
				 "restart storm: %u restarts within %u s, giving up",
				 w->restarts - 1, sp->cfg.restart_window_s);
			fz_log(FZ_LOG_ERR, "session %u: %s", s->id, text);
			session_event(s, FZ_EV_WORKER_EXIT, case_id, text);
			s->closing = 1;
			return;
		}
		delay_ms = 200ull * w->restarts;
		if (delay_ms > 5000)
			delay_ms = 5000;
		w->pending_restart = 1;
		w->restart_at_ns = now + delay_ms * 1000000ull;
		return;
	}
	s->closing = 1;
}

static void watchdog_check(struct sup *sp, struct session *s, uint64_t now)
{
	struct worker *w = &s->w;
	uint64_t limit = w->watchdog_ms;
	uint64_t hb = w->shm->heartbeat_ns;
	char text[320];

	if (w->shm->state == FZ_WS_STARTING &&
	    limit < sp->cfg.startup_grace_ms)
		limit = sp->cfg.startup_grace_ms;
	if (hb == 0)
		hb = w->start_ns;
	if (now <= hb || now - hb <= limit * 1000000ull)
		return;
	snprintf(text, sizeof(text),
		 "no heartbeat for %llu ms (limit %llu ms): case=%llu phase=%u (%s) "
		 "state=%u progress=%u pid=%d",
		 (unsigned long long)((now - hb) / 1000000ull),
		 (unsigned long long)limit,
		 (unsigned long long)w->shm->case_id, w->shm->phase,
		 w->shm->phase < sizeof(phase_names) / sizeof(phase_names[0]) ?
		 phase_names[w->shm->phase] : "?", w->shm->state,
		 w->shm->progress, (int)w->pid);
	fz_log(FZ_LOG_ERR, "session %u: %s", s->id, text);
	session_event(s, FZ_EV_WORKER_HANG, w->shm->case_id, text);
	w->reported = 1;
	worker_kill(s);
}

void worker_tick(struct sup *sp, struct session *s, uint64_t now)
{
	struct worker *w = &s->w;
	char err[256];

	if (w->pid > 0) {
		if (w->term_deadline_ns != 0 && !w->kill_sent &&
		    now >= w->term_deadline_ns) {
			fz_log(FZ_LOG_WARN, "session %u: worker %d did not stop, killing it",
			       s->id, (int)w->pid);
			worker_kill(s);
		}
		if (!w->stopping && !w->kill_sent && w->watchdog_ms != 0 &&
		    w->shm != NULL && !s->dead)
			watchdog_check(sp, s, now);
		return;
	}
	if (!w->pending_restart || now < w->restart_at_ns)
		return;
	w->pending_restart = 0;
	fz_cleanup_runtime(sp->cfg.runtime_dir, w->file_prefix);
	if (worker_spawn(sp, s, err, sizeof(err)) < 0) {
		fz_log(FZ_LOG_ERR, "session %u: restart failed: %s", s->id, err);
		session_event(s, FZ_EV_WORKER_EXIT, 0, err);
		s->closing = 1;
		return;
	}
	restarted_event(s);
}

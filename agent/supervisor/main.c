/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * pmdfuzz-supervisor: options, the listening socket and the poll loop.
 */
#include "supervisor.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <unistd.h>

#define FZ_MAX_POLLFDS (3 + 3 * 1024)

enum {
	FZ_PFD_LISTEN = 0,
	FZ_PFD_SIGNAL,
	FZ_PFD_TIMER,
	FZ_PFD_CONSOLE,
	FZ_PFD_WORKER,
	FZ_PFD_STDERR,
};

static void usage(FILE *fp)
{
	fprintf(fp,
		"usage: pmdfuzz-supervisor [options]\n"
		"  --listen ADDR:PORT   listen address (default 0.0.0.0:5199)\n"
		"  --config PATH        configuration file (default %s)\n"
		"  --log PATH           append the log to PATH\n"
		"  --verbose            log debug messages\n"
		"  --version, --help\n"
		"\n"
		"Configuration: 'key = value' lines and 'build <id> <path>' lines.\n"
		"Keys: listen, lcores, default_build, rebind_driver, runtime_dir, log,\n"
		"      startup_grace_ms, restart_limit, restart_window_s, max_sessions,\n"
		"      host_log, verbose\n",
		FZ_DEFAULT_CONFIG);
}

static int make_listener(const char *host, uint16_t port)
{
	struct sockaddr_in addr;
	int fd, one = 1;

	fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons(port);
	if (strcmp(host, "localhost") == 0 || strcmp(host, "::1") == 0 ||
	    strcmp(host, "[::1]") == 0)
		host = "127.0.0.1";
	if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
		fz_log(FZ_LOG_ERR, "listen address '%s' is not IPv4", host);
		close(fd);
		errno = EINVAL;
		return -1;
	}
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	    listen(fd, 16) < 0) {
		int saved = errno;

		close(fd);
		errno = saved;
		return -1;
	}
	return fd;
}

static void accept_all(struct sup *sp)
{
	for (;;) {
		struct session *s;
		int fd = accept4(sp->listen_fd, NULL, NULL,
				 SOCK_NONBLOCK | SOCK_CLOEXEC);
		int one = 1;

		if (fd < 0) {
			if (errno == EINTR)
				continue;
			if (errno != EAGAIN && errno != EWOULDBLOCK)
				fz_log(FZ_LOG_ERR, "accept: %s", strerror(errno));
			return;
		}
		setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		s = session_accept(sp, fd);
		if (s == NULL) {
			fz_log(FZ_LOG_WARN,
			       "refusing a connection: %u sessions are already open",
			       sp->n_sessions);
			close(fd);
			continue;
		}
		fz_log(FZ_LOG_DEBUG, "session %u: connection accepted", s->id);
	}
}

static void handle_signals(struct sup *sp)
{
	struct signalfd_siginfo info;

	while (read(sp->sig_fd, &info, sizeof(info)) == (ssize_t)sizeof(info)) {
		if (info.ssi_signo == SIGTERM || info.ssi_signo == SIGINT) {
			fz_log(FZ_LOG_INFO, "received signal %u, shutting down",
			       info.ssi_signo);
			sp->running = 0;
		}
	}
	for (;;) {
		struct session *s;
		int status;
		pid_t pid = waitpid(-1, &status, WNOHANG);

		if (pid <= 0)
			break;
		for (s = sp->sessions; s != NULL; s = s->next) {
			if (s->w.pid == pid) {
				worker_exited(sp, s, status);
				break;
			}
		}
	}
}

static void handle_timer(struct sup *sp)
{
	uint64_t expirations;
	uint64_t now;
	struct session *s;

	if (read(sp->timer_fd, &expirations, sizeof(expirations)) < 0)
		return;
	now = fz_mono_ns();
	for (s = sp->sessions; s != NULL; s = s->next)
		worker_tick(sp, s, now);
}

int main(int argc, char **argv)
{
	struct sup sp;
	const char *listen_arg = NULL;
	const char *config_arg = NULL;
	const char *log_arg = NULL;
	const char *cfg_path;
	sigset_t mask;
	struct itimerspec its;
	int verbose = 0;
	int config_given = 0;
	int i;

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
			listen_arg = argv[++i];
		} else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
			config_arg = argv[++i];
			config_given = 1;
		} else if (strcmp(argv[i], "--log") == 0 && i + 1 < argc) {
			log_arg = argv[++i];
		} else if (strcmp(argv[i], "--verbose") == 0) {
			verbose = 1;
		} else if (strcmp(argv[i], "--help") == 0 ||
			   strcmp(argv[i], "-h") == 0) {
			usage(stdout);
			return 0;
		} else if (strcmp(argv[i], "--version") == 0) {
			printf("pmdfuzz-supervisor %s\n", FZ_SUP_VERSION);
			return 0;
		} else {
			fprintf(stderr, "pmdfuzz-supervisor: unknown option %s\n",
				argv[i]);
			usage(stderr);
			return 2;
		}
	}

	memset(&sp, 0, sizeof(sp));
	sp.listen_fd = -1;
	sp.sig_fd = -1;
	sp.timer_fd = -1;
	fz_config_defaults(&sp.cfg);
	cfg_path = config_arg != NULL ? config_arg : FZ_DEFAULT_CONFIG;
	if (fz_path_exists(cfg_path)) {
		char err[512];

		if (fz_config_load(&sp.cfg, cfg_path, err, sizeof(err)) < 0) {
			fprintf(stderr, "pmdfuzz-supervisor: %s\n", err);
			return 2;
		}
	} else if (config_given) {
		fprintf(stderr, "pmdfuzz-supervisor: cannot read %s\n", cfg_path);
		return 2;
	}
	if (listen_arg != NULL &&
	    fz_parse_listen(listen_arg, sp.cfg.listen_host,
			    sizeof(sp.cfg.listen_host), &sp.cfg.listen_port) < 0) {
		fprintf(stderr, "pmdfuzz-supervisor: bad listen address '%s'\n",
			listen_arg);
		return 2;
	}
	if (log_arg != NULL)
		fz_strlcpy(sp.cfg.log_path, log_arg, sizeof(sp.cfg.log_path));
	if (verbose)
		sp.cfg.verbose = 1;
	fz_log_set_verbose(sp.cfg.verbose);
	fz_log_open(sp.cfg.log_path);

	sp.n_lcores = fz_pick_lcores(sp.cfg.lcores, sp.lcores, FZ_MAX_LCORES);
	if (sp.n_lcores <= 0) {
		fz_log(FZ_LOG_WARN,
		       "no usable lcore list; workers will run on lcore 0");
		sp.n_lcores = 0;
	}

	sp.listen_fd = make_listener(sp.cfg.listen_host, sp.cfg.listen_port);
	if (sp.listen_fd < 0) {
		fz_log(FZ_LOG_ERR, "cannot listen on %s:%u: %s",
		       sp.cfg.listen_host, sp.cfg.listen_port, strerror(errno));
		return 1;
	}

	signal(SIGPIPE, SIG_IGN);
	sigemptyset(&mask);
	sigaddset(&mask, SIGCHLD);
	sigaddset(&mask, SIGTERM);
	sigaddset(&mask, SIGINT);
	sigprocmask(SIG_BLOCK, &mask, NULL);
	sp.sig_fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
	if (sp.sig_fd < 0) {
		fz_log(FZ_LOG_ERR, "signalfd: %s", strerror(errno));
		close(sp.listen_fd);
		return 1;
	}
	sp.timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
	if (sp.timer_fd < 0) {
		fz_log(FZ_LOG_ERR, "timerfd: %s", strerror(errno));
		close(sp.listen_fd);
		close(sp.sig_fd);
		return 1;
	}
	memset(&its, 0, sizeof(its));
	its.it_interval.tv_nsec = (long)FZ_TICK_MS * 1000000L;
	its.it_value.tv_nsec = (long)FZ_TICK_MS * 1000000L;
	timerfd_settime(sp.timer_fd, 0, &its, NULL);

	fz_log(FZ_LOG_INFO,
	       "pmdfuzz-supervisor %s listening on %s:%u, %u build(s), %d lcore(s), config %s",
	       FZ_SUP_VERSION, sp.cfg.listen_host, sp.cfg.listen_port,
	       sp.cfg.n_builds, sp.n_lcores,
	       fz_path_exists(cfg_path) ? cfg_path : "(defaults)");
	sp.running = 1;

	while (sp.running) {
		struct pollfd pfds[FZ_MAX_POLLFDS];
		struct session *owner[FZ_MAX_POLLFDS];
		int kind[FZ_MAX_POLLFDS];
		struct session *s;
		int n = 0;

		pfds[n].fd = sp.listen_fd;
		pfds[n].events = POLLIN;
		owner[n] = NULL;
		kind[n++] = FZ_PFD_LISTEN;
		pfds[n].fd = sp.sig_fd;
		pfds[n].events = POLLIN;
		owner[n] = NULL;
		kind[n++] = FZ_PFD_SIGNAL;
		pfds[n].fd = sp.timer_fd;
		pfds[n].events = POLLIN;
		owner[n] = NULL;
		kind[n++] = FZ_PFD_TIMER;
		for (s = sp.sessions; s != NULL && n + 3 <= FZ_MAX_POLLFDS;
		     s = s->next) {
			if (s->dead)
				continue;
			pfds[n].fd = s->fd;
			pfds[n].events = POLLIN |
				(s->conn.woff < s->conn.wlen ? POLLOUT : 0);
			owner[n] = s;
			kind[n++] = FZ_PFD_CONSOLE;
			if (s->w.pid > 0 && s->w.sock >= 0) {
				pfds[n].fd = s->w.sock;
				pfds[n].events = POLLIN |
					(s->w.conn.woff < s->w.conn.wlen ?
					 POLLOUT : 0);
				owner[n] = s;
				kind[n++] = FZ_PFD_WORKER;
			}
			if (s->w.pid > 0 && s->w.errfd >= 0) {
				pfds[n].fd = s->w.errfd;
				pfds[n].events = POLLIN;
				owner[n] = s;
				kind[n++] = FZ_PFD_STDERR;
			}
		}

		if (poll(pfds, (nfds_t)n, -1) < 0) {
			if (errno == EINTR)
				continue;
			fz_log(FZ_LOG_ERR, "poll: %s", strerror(errno));
			break;
		}
		for (i = 0; i < n && sp.running; i++) {
			short rev = pfds[i].revents;

			if (rev == 0)
				continue;
			switch (kind[i]) {
			case FZ_PFD_LISTEN:
				accept_all(&sp);
				break;
			case FZ_PFD_SIGNAL:
				handle_signals(&sp);
				break;
			case FZ_PFD_TIMER:
				handle_timer(&sp);
				break;
			case FZ_PFD_CONSOLE:
				session_console_io(&sp, owner[i], rev);
				break;
			case FZ_PFD_WORKER:
				session_worker_io(&sp, owner[i], rev);
				break;
			case FZ_PFD_STDERR:
				session_stderr_io(&sp, owner[i], rev);
				break;
			default:
				break;
			}
		}
		for (s = sp.sessions; s != NULL; s = s->next)
			session_flush(s);
		session_sweep(&sp);
	}

	session_shutdown_all(&sp);
	close(sp.listen_fd);
	close(sp.sig_fd);
	close(sp.timer_fd);
	fz_log(FZ_LOG_INFO, "pmdfuzz-supervisor stopped");
	return 0;
}

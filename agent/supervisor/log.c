/* SPDX-License-Identifier: BSD-3-Clause */
#include "supervisor.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static FILE *log_fp;
static int log_verbose;

static const char *const level_names[] = { "error", "warn", "info", "debug" };

void fz_log_open(const char *path)
{
	int fd;

	if (log_fp != NULL) {
		fclose(log_fp);
		log_fp = NULL;
	}
	if (path == NULL || path[0] == '\0')
		return;
	/* CLOEXEC: a worker must not inherit the log descriptor */
	fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
	if (fd < 0) {
		fprintf(stderr, "pmdfuzz-supervisor: cannot open log %s: %s\n",
			path, strerror(errno));
		return;
	}
	log_fp = fdopen(fd, "a");
	if (log_fp == NULL) {
		fprintf(stderr, "pmdfuzz-supervisor: cannot use log %s: %s\n",
			path, strerror(errno));
		close(fd);
	}
}

void fz_log_set_verbose(int verbose)
{
	log_verbose = verbose;
}

void fz_log(enum fz_log_level level, const char *fmt, ...)
{
	char text[2048];
	char stamp[32];
	struct timespec ts;
	struct tm tm;
	va_list ap;

	if (level == FZ_LOG_DEBUG && !log_verbose)
		return;
	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);

	if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
		ts.tv_sec = 0;
		ts.tv_nsec = 0;
	}
	if (localtime_r(&ts.tv_sec, &tm) == NULL)
		fz_strlcpy(stamp, "?", sizeof(stamp));
	else
		strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", &tm);

	fprintf(stderr, "%s.%03ld [%s] %s\n", stamp, ts.tv_nsec / 1000000L,
		level_names[level], text);
	fflush(stderr);
	if (log_fp != NULL) {
		fprintf(log_fp, "%s.%03ld [%s] %s\n", stamp, ts.tv_nsec / 1000000L,
			level_names[level], text);
		fflush(log_fp);
	}
}

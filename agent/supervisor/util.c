/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Helpers with no operating-system dependencies: string handling, parsing,
 * the stderr tail buffer and the configuration file. Kept free of POSIX
 * headers so that tests/c/test_supervisor_util.c can build and run it on a
 * development host.
 */
#include "supervisor.h"

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

/* ---- strings ------------------------------------------------------------ */

void fz_strlcpy(char *dst, const char *src, size_t size)
{
	size_t n;

	if (size == 0)
		return;
	if (src == NULL) {
		dst[0] = '\0';
		return;
	}
	n = strlen(src);
	if (n >= size)
		n = size - 1;
	memcpy(dst, src, n);
	dst[n] = '\0';
}

void fz_trim(char *s)
{
	char *start = s;
	size_t len;

	while (*start != '\0' && isspace((unsigned char)*start))
		start++;
	len = strlen(start);
	while (len > 0 && isspace((unsigned char)start[len - 1]))
		len--;
	if (start != s)
		memmove(s, start, len);
	s[len] = '\0';
}

int fz_parse_u32(const char *s, uint32_t *out)
{
	char *end;
	unsigned long v;

	if (s == NULL || *s == '\0' || !isdigit((unsigned char)*s))
		return -1;
	errno = 0;
	v = strtoul(s, &end, 10);
	if (errno != 0 || *end != '\0' || v > 0xffffffffUL)
		return -1;
	*out = (uint32_t)v;
	return 0;
}

/* "0000:3b:00.0" */
int fz_bdf_valid(const char *s)
{
	unsigned int domain, bus, dev, fn;
	char tail;

	if (s == NULL || strlen(s) > 15)
		return 0;
	if (sscanf(s, "%4x:%2x:%2x.%1x%c", &domain, &bus, &dev, &fn, &tail) != 4)
		return 0;
	return bus <= 0xff && dev <= 0x1f && fn <= 7;
}

/* "0.0.0.0:5199", "5199" (all interfaces) or "[::1]:5199" */
int fz_parse_listen(const char *spec, char *host, size_t host_size,
		    uint16_t *port)
{
	const char *colon;
	char portbuf[16];
	unsigned long p;
	char *end;
	size_t len;

	if (spec == NULL || *spec == '\0')
		return -1;
	colon = strrchr(spec, ':');
	if (colon == NULL) {
		fz_strlcpy(host, "0.0.0.0", host_size);
		fz_strlcpy(portbuf, spec, sizeof(portbuf));
	} else {
		len = (size_t)(colon - spec);
		if (len >= host_size)
			return -1;
		memcpy(host, spec, len);
		host[len] = '\0';
		if (len >= 2 && host[0] == '[' && host[len - 1] == ']') {
			memmove(host, host + 1, len - 2);
			host[len - 2] = '\0';
		}
		if (host[0] == '\0')
			fz_strlcpy(host, "0.0.0.0", host_size);
		fz_strlcpy(portbuf, colon + 1, sizeof(portbuf));
	}
	if (portbuf[0] == '\0' || !isdigit((unsigned char)portbuf[0]))
		return -1;
	errno = 0;
	p = strtoul(portbuf, &end, 10);
	if (errno != 0 || *end != '\0' || p == 0 || p > 65535)
		return -1;
	*port = (uint16_t)p;
	return 0;
}

/* "2-7", "1,3,5", "2-4,8": returns the number of CPUs written, -1 on error */
int fz_parse_lcores(const char *spec, int *out, int max)
{
	const char *p = spec;
	int n = 0;

	if (spec == NULL)
		return -1;
	while (*p != '\0') {
		char *end;
		long a, b, c;

		while (*p == ',' || isspace((unsigned char)*p))
			p++;
		if (*p == '\0')
			break;
		if (!isdigit((unsigned char)*p))
			return -1;
		a = strtol(p, &end, 10);
		if (end == p)
			return -1;
		p = end;
		b = a;
		if (*p == '-') {
			p++;
			if (!isdigit((unsigned char)*p))
				return -1;
			b = strtol(p, &end, 10);
			if (end == p)
				return -1;
			p = end;
		}
		if (a < 0 || b < a || b > 4095)
			return -1;
		for (c = a; c <= b && n < max; c++)
			out[n++] = (int)c;
		if (*p != '\0' && *p != ',' && !isspace((unsigned char)*p))
			return -1;
	}
	return n;
}

/* "00:19:e5:01:02:03" */
int fz_parse_mac(const char *s, uint8_t mac[6])
{
	unsigned int b[6];
	char tail;
	int i;

	if (s == NULL)
		return -1;
	if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x%c",
		   &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &tail) != 6)
		return -1;
	for (i = 0; i < 6; i++) {
		if (b[i] > 0xff)
			return -1;
		mac[i] = (uint8_t)b[i];
	}
	return 0;
}

/* PCI class 0x02xx: network controller */
int fz_pci_class_is_network(uint32_t cls)
{
	return ((cls >> 16) & 0xff) == 0x02;
}

size_t fz_json_escape(char *dst, size_t dst_size, const char *src)
{
	size_t o = 0;

	if (dst_size == 0)
		return 0;
	if (src == NULL)
		src = "";
	for (; *src != '\0'; src++) {
		unsigned char c = (unsigned char)*src;
		const char *rep = NULL;
		char buf[8];
		size_t len;

		switch (c) {
		case '"':
			rep = "\\\"";
			break;
		case '\\':
			rep = "\\\\";
			break;
		case '\n':
			rep = "\\n";
			break;
		case '\r':
			rep = "\\r";
			break;
		case '\t':
			rep = "\\t";
			break;
		default:
			if (c < 0x20) {
				snprintf(buf, sizeof(buf), "\\u%04x", c);
				rep = buf;
			}
			break;
		}
		if (rep == NULL) {
			if (o + 1 >= dst_size)
				break;
			dst[o++] = (char)c;
			continue;
		}
		len = strlen(rep);
		if (o + len >= dst_size)
			break;
		memcpy(dst + o, rep, len);
		o += len;
	}
	dst[o] = '\0';
	return o;
}

/* Split on whitespace in place; returns the number of tokens stored */
int fz_split_ws(char *s, char **argv, int max)
{
	char *p = s;
	int n = 0;

	if (s == NULL)
		return 0;
	while (*p != '\0' && n < max) {
		while (*p != '\0' && isspace((unsigned char)*p))
			p++;
		if (*p == '\0')
			break;
		argv[n++] = p;
		while (*p != '\0' && !isspace((unsigned char)*p))
			p++;
		if (*p != '\0')
			*p++ = '\0';
	}
	return n;
}

/* ---- stderr tail -------------------------------------------------------- */

int fz_tail_init(struct fz_tail *t, size_t cap)
{
	t->data = malloc(cap + 1);
	if (t->data == NULL)
		return -1;
	t->cap = cap;
	t->len = 0;
	t->data[0] = '\0';
	return 0;
}

void fz_tail_free(struct fz_tail *t)
{
	free(t->data);
	t->data = NULL;
	t->len = 0;
	t->cap = 0;
}

void fz_tail_append(struct fz_tail *t, const void *data, size_t n)
{
	const char *src = data;

	if (t->data == NULL || n == 0)
		return;
	if (n >= t->cap) {
		memcpy(t->data, src + (n - t->cap), t->cap);
		t->len = t->cap;
	} else {
		if (t->len + n > t->cap) {
			size_t drop = t->len + n - t->cap;

			memmove(t->data, t->data + drop, t->len - drop);
			t->len -= drop;
		}
		memcpy(t->data + t->len, src, n);
		t->len += n;
	}
	t->data[t->len] = '\0';
}

/* ---- configuration ------------------------------------------------------ */

void fz_config_defaults(struct fz_config *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	fz_strlcpy(cfg->listen_host, "0.0.0.0", sizeof(cfg->listen_host));
	cfg->listen_port = FZ_DEFAULT_PORT;
	fz_strlcpy(cfg->default_build, "rel", sizeof(cfg->default_build));
	fz_strlcpy(cfg->rebind_driver, "vfio-pci", sizeof(cfg->rebind_driver));
	fz_strlcpy(cfg->runtime_dir, "/var/run/dpdk", sizeof(cfg->runtime_dir));
	cfg->startup_grace_ms = 60000;
	cfg->restart_limit = 5;
	cfg->restart_window_s = 60;
	cfg->max_sessions = 64;
}

/* 0 = set, -1 = bad value, 1 = unknown key */
static int config_set(struct fz_config *cfg, const char *key, const char *val)
{
	uint32_t u;

	if (strcmp(key, "listen") == 0)
		return fz_parse_listen(val, cfg->listen_host,
				       sizeof(cfg->listen_host),
				       &cfg->listen_port) == 0 ? 0 : -1;
	if (strcmp(key, "lcores") == 0) {
		if (strlen(val) >= sizeof(cfg->lcores))
			return -1;
		fz_strlcpy(cfg->lcores, val, sizeof(cfg->lcores));
		return 0;
	}
	if (strcmp(key, "default_build") == 0) {
		if (strlen(val) >= sizeof(cfg->default_build))
			return -1;
		fz_strlcpy(cfg->default_build, val, sizeof(cfg->default_build));
		return 0;
	}
	if (strcmp(key, "rebind_driver") == 0) {
		if (strlen(val) >= sizeof(cfg->rebind_driver))
			return -1;
		fz_strlcpy(cfg->rebind_driver, val, sizeof(cfg->rebind_driver));
		return 0;
	}
	if (strcmp(key, "runtime_dir") == 0) {
		if (strlen(val) >= sizeof(cfg->runtime_dir))
			return -1;
		fz_strlcpy(cfg->runtime_dir, val, sizeof(cfg->runtime_dir));
		return 0;
	}
	if (strcmp(key, "log") == 0) {
		if (strlen(val) >= sizeof(cfg->log_path))
			return -1;
		fz_strlcpy(cfg->log_path, val, sizeof(cfg->log_path));
		return 0;
	}
	if (strcmp(key, "startup_grace_ms") == 0) {
		if (fz_parse_u32(val, &u) < 0)
			return -1;
		cfg->startup_grace_ms = u;
		return 0;
	}
	if (strcmp(key, "restart_limit") == 0) {
		if (fz_parse_u32(val, &u) < 0)
			return -1;
		cfg->restart_limit = u;
		return 0;
	}
	if (strcmp(key, "restart_window_s") == 0) {
		if (fz_parse_u32(val, &u) < 0)
			return -1;
		cfg->restart_window_s = u;
		return 0;
	}
	if (strcmp(key, "max_sessions") == 0) {
		if (fz_parse_u32(val, &u) < 0 || u == 0)
			return -1;
		cfg->max_sessions = u > 1024 ? 1024 : u;
		return 0;
	}
	if (strcmp(key, "host_log") == 0) {
		if (fz_parse_u32(val, &u) < 0)
			return -1;
		cfg->host_log = u != 0;
		return 0;
	}
	if (strcmp(key, "verbose") == 0) {
		if (fz_parse_u32(val, &u) < 0)
			return -1;
		cfg->verbose = u != 0;
		return 0;
	}
	return 1;
}

/* "build <id> <path> [dpdk_version=X] [flags=N]" */
static int config_build(struct fz_config *cfg, char *rest)
{
	char *tok[8];
	int n = fz_split_ws(rest, tok, 8);
	struct fz_build *b;
	int i;

	if (n < 2 || cfg->n_builds >= FZ_MAX_BUILDS)
		return -1;
	b = &cfg->builds[cfg->n_builds];
	memset(b, 0, sizeof(*b));
	if (strlen(tok[0]) >= sizeof(b->id) || strlen(tok[1]) >= sizeof(b->path))
		return -1;
	fz_strlcpy(b->id, tok[0], sizeof(b->id));
	fz_strlcpy(b->path, tok[1], sizeof(b->path));
	for (i = 2; i < n; i++) {
		if (strncmp(tok[i], "dpdk_version=", 13) == 0) {
			fz_strlcpy(b->dpdk_version, tok[i] + 13,
				   sizeof(b->dpdk_version));
		} else if (strncmp(tok[i], "flags=", 6) == 0) {
			uint32_t u;

			if (fz_parse_u32(tok[i] + 6, &u) < 0)
				return -1;
			b->flags = u;
		} else {
			return -1;
		}
	}
	cfg->n_builds++;
	return 0;
}

int fz_config_parse(struct fz_config *cfg, FILE *fp, int *err_line)
{
	char line[1024];
	int ln = 0;

	if (err_line != NULL)
		*err_line = 0;
	while (fgets(line, sizeof(line), fp) != NULL) {
		char *hash, *eq, *key, *val;
		int rc;

		ln++;
		hash = strchr(line, '#');
		if (hash != NULL)
			*hash = '\0';
		fz_trim(line);
		if (line[0] == '\0')
			continue;
		if (strncmp(line, "build ", 6) == 0) {
			if (config_build(cfg, line + 6) < 0)
				goto bad;
			continue;
		}
		eq = strchr(line, '=');
		if (eq == NULL)
			goto bad;
		*eq = '\0';
		key = line;
		val = eq + 1;
		fz_trim(key);
		fz_trim(val);
		rc = config_set(cfg, key, val);
		if (rc < 0)
			goto bad;
		if (rc > 0)
			fz_log(FZ_LOG_WARN, "config line %d: unknown key '%s'", ln, key);
	}
	return 0;

bad:
	if (err_line != NULL)
		*err_line = ln;
	return -1;
}

int fz_config_load(struct fz_config *cfg, const char *path, char *err,
		   size_t err_size)
{
	FILE *fp = fopen(path, "r");
	int line = 0;
	int rc;

	if (fp == NULL) {
		snprintf(err, err_size, "%s: %s", path, strerror(errno));
		return -1;
	}
	rc = fz_config_parse(cfg, fp, &line);
	fclose(fp);
	if (rc < 0) {
		snprintf(err, err_size, "%s:%d: malformed line", path, line);
		return -1;
	}
	return 0;
}

const struct fz_build *fz_config_find_build(const struct fz_config *cfg,
					    const char *id)
{
	uint32_t i;

	if (id == NULL || id[0] == '\0')
		id = cfg->default_build;
	for (i = 0; i < cfg->n_builds; i++) {
		if (strcmp(cfg->builds[i].id, id) == 0)
			return &cfg->builds[i];
	}
	return NULL;
}

/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Unit tests for the supervisor's OS-independent helpers
 * (agent/supervisor/util.c). Builds and runs on the development host: no
 * DPDK, no POSIX.
 *
 *   cc -std=gnu11 -Iproto -Iagent/include -Iagent/supervisor \
 *      -o test_supervisor_util tests/c/test_supervisor_util.c agent/supervisor/util.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "supervisor.h"

static int failures;
static int checks;

#define CHECK(cond) do { \
	checks++; \
	if (!(cond)) { \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

/* the real implementations live in log.c, which needs POSIX */
void fz_log_open(const char *path) { (void)path; }
void fz_log_set_verbose(int verbose) { (void)verbose; }
void fz_log(enum fz_log_level level, const char *fmt, ...) { (void)level; (void)fmt; }

static void test_strings(void)
{
	char buf[8];
	char trim[] = "  \t hello world \n ";
	uint32_t u;

	fz_strlcpy(buf, "abc", sizeof(buf));
	CHECK(strcmp(buf, "abc") == 0);
	fz_strlcpy(buf, "0123456789", sizeof(buf));
	CHECK(strcmp(buf, "0123456") == 0);
	fz_strlcpy(buf, NULL, sizeof(buf));
	CHECK(buf[0] == '\0');

	fz_trim(trim);
	CHECK(strcmp(trim, "hello world") == 0);

	CHECK(fz_parse_u32("0", &u) == 0 && u == 0);
	CHECK(fz_parse_u32("65535", &u) == 0 && u == 65535);
	CHECK(fz_parse_u32("4294967295", &u) == 0 && u == 4294967295u);
	CHECK(fz_parse_u32("4294967296", &u) < 0);
	CHECK(fz_parse_u32("-1", &u) < 0);
	CHECK(fz_parse_u32("12x", &u) < 0);
	CHECK(fz_parse_u32("", &u) < 0);
	CHECK(fz_parse_u32(NULL, &u) < 0);
}

static void test_bdf(void)
{
	CHECK(fz_bdf_valid("0000:3b:00.0"));
	CHECK(fz_bdf_valid("0000:3b:00.7"));
	CHECK(fz_bdf_valid("ffff:ff:1f.7"));
	CHECK(!fz_bdf_valid("3b:00.0"));
	CHECK(!fz_bdf_valid("0000:3b:00.8"));
	CHECK(!fz_bdf_valid("0000:3b:20.0"));
	CHECK(!fz_bdf_valid("0000:100:00.0"));
	CHECK(!fz_bdf_valid(""));
	CHECK(!fz_bdf_valid(NULL));
	CHECK(!fz_bdf_valid("../../etc/passwd"));
	CHECK(!fz_bdf_valid("0000:3b:00.0; rm -rf /"));
}

static void test_listen(void)
{
	char host[64];
	uint16_t port = 0;

	CHECK(fz_parse_listen("0.0.0.0:5199", host, sizeof(host), &port) == 0);
	CHECK(strcmp(host, "0.0.0.0") == 0 && port == 5199);
	CHECK(fz_parse_listen("5199", host, sizeof(host), &port) == 0);
	CHECK(strcmp(host, "0.0.0.0") == 0 && port == 5199);
	CHECK(fz_parse_listen("127.0.0.1:1", host, sizeof(host), &port) == 0);
	CHECK(strcmp(host, "127.0.0.1") == 0 && port == 1);
	CHECK(fz_parse_listen("[::1]:1234", host, sizeof(host), &port) == 0);
	CHECK(strcmp(host, "::1") == 0 && port == 1234);
	CHECK(fz_parse_listen(":7000", host, sizeof(host), &port) == 0);
	CHECK(strcmp(host, "0.0.0.0") == 0 && port == 7000);
	CHECK(fz_parse_listen("0.0.0.0:0", host, sizeof(host), &port) < 0);
	CHECK(fz_parse_listen("0.0.0.0:70000", host, sizeof(host), &port) < 0);
	CHECK(fz_parse_listen("host:abc", host, sizeof(host), &port) < 0);
	CHECK(fz_parse_listen("0.0.0.0:", host, sizeof(host), &port) < 0);
	CHECK(fz_parse_listen("", host, sizeof(host), &port) < 0);
}

static void test_lcores(void)
{
	int out[16];

	CHECK(fz_parse_lcores("2-7", out, 16) == 6);
	CHECK(out[0] == 2 && out[5] == 7);
	CHECK(fz_parse_lcores("1,3,5", out, 16) == 3);
	CHECK(out[0] == 1 && out[1] == 3 && out[2] == 5);
	CHECK(fz_parse_lcores("2-4,8", out, 16) == 4);
	CHECK(out[0] == 2 && out[2] == 4 && out[3] == 8);
	CHECK(fz_parse_lcores("1 2", out, 16) == 2);
	CHECK(fz_parse_lcores("", out, 16) == 0);
	CHECK(fz_parse_lcores("0-63", out, 4) == 4);
	CHECK(fz_parse_lcores("a", out, 16) < 0);
	CHECK(fz_parse_lcores("7-2", out, 16) < 0);
	CHECK(fz_parse_lcores("3-", out, 16) < 0);
	CHECK(fz_parse_lcores("1;2", out, 16) < 0);
	CHECK(fz_parse_lcores("-1", out, 16) < 0);
	CHECK(fz_parse_lcores(NULL, out, 16) < 0);
}

static void test_mac_and_class(void)
{
	uint8_t mac[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

	CHECK(fz_parse_mac("00:19:e5:01:02:03", mac) == 0);
	CHECK(mac[0] == 0x00 && mac[1] == 0x19 && mac[2] == 0xe5);
	CHECK(mac[3] == 0x01 && mac[4] == 0x02 && mac[5] == 0x03);
	CHECK(fz_parse_mac("00:19:e5:01:02", mac) < 0);
	CHECK(fz_parse_mac("00:19:e5:01:02:03:04", mac) < 0);
	CHECK(fz_parse_mac("", mac) < 0);
	CHECK(fz_parse_mac(NULL, mac) < 0);

	CHECK(fz_pci_class_is_network(0x020000));
	CHECK(fz_pci_class_is_network(0x028000));
	CHECK(!fz_pci_class_is_network(0x010000));
	CHECK(!fz_pci_class_is_network(0x0c0330));
	CHECK(!fz_pci_class_is_network(0));
}

static void test_json_and_split(void)
{
	char out[64];
	char text[] = "a\"b\\c\nd\te";
	char *argv[8];
	int n;

	fz_json_escape(out, sizeof(out), text);
	CHECK(strcmp(out, "a\\\"b\\\\c\\nd\\te") == 0);
	fz_json_escape(out, sizeof(out), "\x01");
	CHECK(strcmp(out, "\\u0001") == 0);
	fz_json_escape(out, 4, "abcdefgh");
	CHECK(strlen(out) == 3);
	fz_json_escape(out, 1, "abc");
	CHECK(out[0] == '\0');
	fz_json_escape(out, sizeof(out), NULL);
	CHECK(out[0] == '\0');

	{
		char ws[] = "  one two\tthree  ";
		n = fz_split_ws(ws, argv, 8);
		CHECK(n == 3);
		CHECK(strcmp(argv[0], "one") == 0 && strcmp(argv[2], "three") == 0);
	}
	{
		char ws[] = "a b c d";
		n = fz_split_ws(ws, argv, 2);
		CHECK(n == 2 && strcmp(argv[1], "b") == 0);
	}
	{
		char ws[] = "   ";
		CHECK(fz_split_ws(ws, argv, 8) == 0);
	}
	CHECK(fz_split_ws(NULL, argv, 8) == 0);
}

static void test_tail(void)
{
	struct fz_tail t;

	CHECK(fz_tail_init(&t, 10) == 0);
	fz_tail_append(&t, "12345", 5);
	fz_tail_append(&t, "67890", 5);
	CHECK(t.len == 10 && strcmp(t.data, "1234567890") == 0);
	fz_tail_append(&t, "abc", 3);
	CHECK(t.len == 10 && strcmp(t.data, "4567890abc") == 0);
	fz_tail_append(&t, "ABCDEFGHIJKL", 12);
	CHECK(t.len == 10 && strcmp(t.data, "CDEFGHIJKL") == 0);
	fz_tail_append(&t, "", 0);
	CHECK(t.len == 10);
	fz_tail_free(&t);
	fz_tail_append(&t, "x", 1);       /* must not touch freed memory */
	CHECK(t.data == NULL);
}

static FILE *config_file(const char *text)
{
	FILE *fp = tmpfile();

	if (fp == NULL) {
		printf("FAIL: tmpfile() failed\n");
		failures++;
		return NULL;
	}
	fputs(text, fp);
	rewind(fp);
	return fp;
}

static void test_config(void)
{
	struct fz_config cfg;
	const struct fz_build *b;
	FILE *fp;
	int line = 0;

	fz_config_defaults(&cfg);
	CHECK(strcmp(cfg.listen_host, "0.0.0.0") == 0);
	CHECK(cfg.listen_port == FZ_DEFAULT_PORT);
	CHECK(strcmp(cfg.default_build, "rel") == 0);
	CHECK(cfg.restart_limit == 5 && cfg.restart_window_s == 60);
	CHECK(cfg.startup_grace_ms == 60000 && cfg.max_sessions == 64);
	CHECK(cfg.n_builds == 0);
	CHECK(fz_config_find_build(&cfg, NULL) == NULL);

	fp = config_file("# comment\n"
			 "listen = 127.0.0.1:6000   # trailing comment\n"
			 "\n"
			 "build rel /opt/pmdfuzz/bin/pmdfuzz-worker dpdk_version=24.11.7 flags=3\n"
			 "build mock /opt/pmdfuzz/bin/pmdfuzz-mock\n"
			 "default_build = mock\n"
			 "lcores = 2-5\n"
			 "restart_limit = 2\n"
			 "host_log = 1\n"
			 "unknown_key = 7\n");
	CHECK(fp != NULL);
	if (fp == NULL)
		return;
	CHECK(fz_config_parse(&cfg, fp, &line) == 0);
	fclose(fp);
	CHECK(strcmp(cfg.listen_host, "127.0.0.1") == 0);
	CHECK(cfg.listen_port == 6000);
	CHECK(cfg.n_builds == 2);
	b = fz_config_find_build(&cfg, "rel");
	CHECK(b != NULL);
	if (b != NULL) {
		CHECK(strcmp(b->path, "/opt/pmdfuzz/bin/pmdfuzz-worker") == 0);
		CHECK(strcmp(b->dpdk_version, "24.11.7") == 0);
		CHECK(b->flags == 3);
	}
	b = fz_config_find_build(&cfg, NULL);     /* default_build = mock */
	CHECK(b != NULL && strcmp(b->id, "mock") == 0);
	CHECK(fz_config_find_build(&cfg, "nope") == NULL);
	CHECK(strcmp(cfg.lcores, "2-5") == 0);
	CHECK(cfg.restart_limit == 2);
	CHECK(cfg.host_log == 1);

	fp = config_file("listen = 0.0.0.0:5199\nrestart_limit = many\n");
	CHECK(fp != NULL);
	if (fp != NULL) {
		line = 0;
		CHECK(fz_config_parse(&cfg, fp, &line) == -1 && line == 2);
		fclose(fp);
	}
	fp = config_file("build onlyid\n");
	CHECK(fp != NULL);
	if (fp != NULL) {
		line = 0;
		CHECK(fz_config_parse(&cfg, fp, &line) == -1 && line == 1);
		fclose(fp);
	}
	fp = config_file("no equals sign here\n");
	CHECK(fp != NULL);
	if (fp != NULL) {
		line = 0;
		CHECK(fz_config_parse(&cfg, fp, &line) == -1 && line == 1);
		fclose(fp);
	}
	fp = config_file("max_sessions = 0\n");
	CHECK(fp != NULL);
	if (fp != NULL) {
		CHECK(fz_config_parse(&cfg, fp, &line) == -1);
		fclose(fp);
	}
}

int main(void)
{
	test_strings();
	test_bdf();
	test_listen();
	test_lcores();
	test_mac_and_class();
	test_json_and_split();
	test_tail();
	test_config();
	if (failures == 0)
		printf("supervisor util: %d checks passed\n", checks);
	else
		printf("supervisor util: %d of %d checks FAILED\n", failures, checks);
	return failures == 0 ? 0 : 1;
}

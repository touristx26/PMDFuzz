/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * pmdfuzz-supervisor: the stable endpoint between the console and the
 * short-lived worker processes.
 *
 * It owns the TCP connections, starts and stops one worker per port, turns a
 * worker's death into an event that names the case that was in flight, and
 * restarts it. It never links DPDK and never touches a device except the one
 * a RECOVER request names.
 *
 * Threading: one thread, one poll() loop. Nothing blocks except the bounded
 * waits in the recovery path.
 */
#ifndef FZ_SUPERVISOR_H
#define FZ_SUPERVISOR_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>

#include "fuzzproto.h"
#include "fz_frame.h"
#include "fz_shm.h"

#define FZ_SUP_VERSION     "0.1.0"
#define FZ_DEFAULT_PORT    5199
#define FZ_DEFAULT_CONFIG  "/etc/pmdfuzz/supervisor.conf"
#define FZ_MAX_BUILDS      32
#define FZ_MAX_LCORES      256
#define FZ_MAX_PCI_DEVS    128
#define FZ_EAL_EXTRA_MAX   32
#define FZ_ERR_TAIL_BYTES  16384
#define FZ_DMESG_BYTES     8192
#define FZ_TICK_MS         200
#define FZ_KILL_GRACE_MS   2000
#define FZ_RECOVER_WAIT_MS 10000

/*
 * fz_pci_dev.reserved[0] carries FZ_PCIDEV_F_NIC_CDEV / FZ_PCIDEV_F_BIFUR_CDEV
 * (defined in fuzzproto.h): the presence of /sys/class/nic_cdev/nic_cdev!<BDF>
 * and /sys/class/bifur_cdev/bifur_cdev!<BDF>. They select the hinic3 PMD's
 * qpool and bifur modes (docs/PMD_NOTES.md 2.1).
 */

/* ---- configuration ------------------------------------------------------ */

struct fz_build {
	char     id[64];
	char     path[256];
	char     dpdk_version[32];
	uint32_t flags;
};

struct fz_config {
	char     listen_host[64];
	uint16_t listen_port;
	char     lcores[128];          /* "2-7" or "1,3,5"; empty = pick */
	char     default_build[64];
	char     rebind_driver[32];
	char     runtime_dir[128];
	char     log_path[256];
	uint32_t startup_grace_ms;
	uint32_t restart_limit;
	uint32_t restart_window_s;
	uint32_t max_sessions;
	int      host_log;
	int      verbose;
	uint32_t n_builds;
	struct fz_build builds[FZ_MAX_BUILDS];
};

/* ---- logging ------------------------------------------------------------ */

enum fz_log_level {
	FZ_LOG_ERR = 0,
	FZ_LOG_WARN,
	FZ_LOG_INFO,
	FZ_LOG_DEBUG,
};

void fz_log_open(const char *path);
void fz_log_set_verbose(int verbose);
void fz_log(enum fz_log_level level, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

/* ---- small helpers (util.c, no OS dependencies) ------------------------- */

struct fz_tail {
	char  *data;   /* cap + 1 bytes, always NUL terminated */
	size_t len;
	size_t cap;
};

void   fz_strlcpy(char *dst, const char *src, size_t size);
void   fz_trim(char *s);
int    fz_bdf_valid(const char *s);
int    fz_parse_listen(const char *spec, char *host, size_t host_size,
		       uint16_t *port);
int    fz_parse_lcores(const char *spec, int *out, int max);
int    fz_parse_mac(const char *s, uint8_t mac[6]);
int    fz_parse_u32(const char *s, uint32_t *out);
int    fz_pci_class_is_network(uint32_t cls);
size_t fz_json_escape(char *dst, size_t dst_size, const char *src);
int    fz_split_ws(char *s, char **argv, int max);

int  fz_tail_init(struct fz_tail *t, size_t cap);
void fz_tail_free(struct fz_tail *t);
void fz_tail_append(struct fz_tail *t, const void *data, size_t n);

void fz_config_defaults(struct fz_config *cfg);
int  fz_config_parse(struct fz_config *cfg, FILE *fp, int *err_line);
int  fz_config_load(struct fz_config *cfg, const char *path, char *err,
		    size_t err_size);
const struct fz_build *fz_config_find_build(const struct fz_config *cfg,
					    const char *id);

/* ---- host inspection (sysfs.c) ------------------------------------------ */

int  fz_read_file(const char *path, char *buf, size_t size);
int  fz_read_u64_file(const char *path, uint64_t *out);
int  fz_read_hex_file(const char *path, uint32_t *out);
int  fz_path_exists(const char *path);
int  fz_link_basename(const char *path, char *buf, size_t size);
int  fz_is_dpdk_driver(const char *name);
int  fz_pick_lcores(const char *spec, int *out, int max);
size_t fz_host_info_json(char *buf, size_t size, const struct fz_config *cfg);
int  fz_list_pci(struct fz_pci_dev *out, int max, char *notes,
		 size_t notes_size);

/* ---- device recovery (recover.c) ---------------------------------------- */

int    fz_write_str_file(const char *path, const char *value, char *msg,
			 size_t msg_size);
int    fz_pci_flr(const char *bdf, char *msg, size_t msg_size);
int    fz_pci_rebind(const char *bdf, const char *default_driver, char *msg,
		     size_t msg_size);
size_t fz_capture_dmesg(char *buf, size_t size);
void   fz_cleanup_runtime(const char *runtime_dir, const char *prefix);

/* ---- sessions and workers ----------------------------------------------- */

enum fz_session_kind {
	FZ_SESS_NEW = 0,     /* nothing received yet */
	FZ_SESS_HOST,
	FZ_SESS_WORKER,
};

struct worker {
	pid_t  pid;              /* <= 0 when not running */
	int    sock;             /* supervisor end of the socketpair */
	int    errfd;            /* read end of the worker's stderr pipe */
	int    shm_fd;
	struct fz_conn conn;     /* frames to and from the worker */
	struct fz_shm *shm;
	struct fz_open_req req;
	char   build_path[256];
	char   file_prefix[64];
	char   bdf[16];
	int    lcore;
	int    auto_restart;
	uint32_t watchdog_ms;
	uint32_t epoch;

	uint64_t start_ns;
	int    stopping;         /* the supervisor asked it to stop: no exit event */
	uint64_t term_deadline_ns; /* SIGKILL follows when this passes; 0 = none */
	int    kill_sent;
	uint64_t kill_deadline_ns;
	int    reported;         /* an event for this run was already sent */
	int    pending_restart;  /* respawn at restart_at_ns */
	uint64_t restart_at_ns;
	uint32_t restarts;
	uint64_t window_start_ns;
	int    give_up;

	struct fz_tail err_tail;
};

struct session {
	int    fd;               /* console connection */
	struct fz_conn conn;
	enum fz_session_kind kind;
	uint32_t id;
	int    closing;          /* flush what is queued, then close */
	int    dead;             /* console connection is gone */
	struct worker w;
	struct session *next;
};

struct sup {
	struct fz_config cfg;
	int      listen_fd;
	int      sig_fd;
	int      timer_fd;
	struct session *sessions;
	uint32_t n_sessions;
	uint32_t next_session_id;
	int      lcores[FZ_MAX_LCORES];
	int      n_lcores;
	uint32_t lcore_next;
	int      running;
};

/* worker.c */
int  worker_spawn(struct sup *sp, struct session *s, char *err, size_t err_size);
void worker_request_stop(struct session *s);
void worker_kill(struct session *s);
int  worker_stop_sync(struct sup *sp, struct session *s, uint32_t timeout_ms);
void worker_exited(struct sup *sp, struct session *s, int status);
void worker_tick(struct sup *sp, struct session *s, uint64_t now);
void worker_drain_stderr(struct session *s);
void worker_release(struct session *s);
void worker_notify_restarted(struct session *s);

/* session.c */
struct session *session_accept(struct sup *sp, int fd);
void session_console_io(struct sup *sp, struct session *s, short revents);
void session_worker_io(struct sup *sp, struct session *s, short revents);
void session_stderr_io(struct sup *sp, struct session *s, short revents);
void session_flush(struct session *s);
int  session_send(struct session *s, uint16_t type, uint32_t seq,
		  const void *payload, uint32_t len);
int  session_event(struct session *s, uint32_t code, uint64_t case_id,
		   const char *text);
void session_mark_dead(struct session *s, const char *why);
void session_close(struct sup *sp, struct session *s);
void session_sweep(struct sup *sp);
void session_shutdown_all(struct sup *sp);

/* host.c */
void host_handle_frame(struct sup *sp, struct session *s,
		       const struct fz_frame *f);

#endif /* FZ_SUPERVISOR_H */

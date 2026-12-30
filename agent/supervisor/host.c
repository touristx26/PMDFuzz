/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Host session: what the console can ask the supervisor itself.
 */
#include "supervisor.h"

#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

static struct session *find_worker_session(struct sup *sp, uint32_t id,
					   const char *bdf)
{
	struct session *s;

	for (s = sp->sessions; s != NULL; s = s->next) {
		if (s->kind != FZ_SESS_WORKER)
			continue;
		if (id != 0) {
			if (s->id == id)
				return s;
		} else if (bdf[0] != '\0' && strcmp(s->w.bdf, bdf) == 0) {
			return s;
		}
	}
	return NULL;
}

static size_t msg_add(char *buf, size_t size, size_t o, const char *fmt, ...)
{
	va_list ap;
	int n;

	if (o + 1 >= size)
		return size - 1;
	va_start(ap, fmt);
	n = vsnprintf(buf + o, size - o, fmt, ap);
	va_end(ap);
	if (n < 0)
		return o;
	if ((size_t)n >= size - o)
		return size - 1;
	return o + (size_t)n;
}

static void ack_recover(struct session *s, uint32_t seq, uint32_t status,
			uint32_t level_done, const char *msg)
{
	struct fz_recover_ack ack;

	memset(&ack, 0, sizeof(ack));
	ack.status = status;
	ack.level_done = level_done;
	fz_strlcpy(ack.message, msg, sizeof(ack.message));
	session_send(s, FZ_MSG_RECOVER_ACK, seq, &ack, sizeof(ack));
}

/*
 * Recovery ladder. The console decides how far to climb by the level it
 * asks for; the supervisor does exactly that much on exactly one device,
 * the one the named session owns, and reports what worked.
 *
 *   RESTART  stop the worker, start it again
 *   FLR      ... after a PCI function-level reset
 *   REBIND   ... after unbinding and rebinding the driver
 *
 * The worker is always stopped first: a device must not be reset under a
 * process that still has it mapped.
 */
static void host_recover(struct sup *sp, struct session *s,
			 const struct fz_frame *f)
{
	struct fz_recover_req req;
	struct session *t;
	char msg[232];
	char step[160];
	char err[256];
	size_t o = 0;
	uint32_t level_done = FZ_RECOVER_NONE;
	uint32_t status = 0;
	int is_mock;

	if (f->len != sizeof(req)) {
		ack_recover(s, f->seq, EINVAL, 0, "bad RECOVER payload size");
		return;
	}
	memcpy(&req, f->data, sizeof(req));
	req.bdf[sizeof(req.bdf) - 1] = '\0';
	if (req.level > FZ_RECOVER_REBIND) {
		ack_recover(s, f->seq, EINVAL, 0, "unknown recovery level");
		return;
	}
	t = find_worker_session(sp, req.session_id, req.bdf);
	if (t == NULL) {
		ack_recover(s, f->seq, ENOENT, 0,
			    "no worker session for this request");
		return;
	}
	if (req.bdf[0] != '\0' && strcmp(req.bdf, t->w.bdf) != 0) {
		ack_recover(s, f->seq, EINVAL, 0,
			    "the device is not the one that session uses");
		return;
	}
	if (req.level == FZ_RECOVER_NONE) {
		ack_recover(s, f->seq, 0, 0, "nothing to do");
		return;
	}

	if (t->w.pid > 0 &&
	    worker_stop_sync(sp, t, FZ_RECOVER_WAIT_MS) < 0) {
		ack_recover(s, f->seq, EBUSY, 0,
			    "the worker did not exit; try again");
		return;
	}

	is_mock = (t->w.req.flags & FZ_OPEN_F_MOCK) != 0;
	msg[0] = '\0';
	if (req.level >= FZ_RECOVER_FLR) {
		if (is_mock || !fz_bdf_valid(t->w.bdf)) {
			o = msg_add(msg, sizeof(msg), o, "flr=skipped (no device) ");
		} else if (fz_pci_flr(t->w.bdf, step, sizeof(step)) == 0) {
			level_done = FZ_RECOVER_FLR;
			o = msg_add(msg, sizeof(msg), o, "flr=ok ");
		} else {
			o = msg_add(msg, sizeof(msg), o, "flr=failed (%s) ", step);
		}
	}
	if (req.level >= FZ_RECOVER_REBIND) {
		if (is_mock || !fz_bdf_valid(t->w.bdf)) {
			o = msg_add(msg, sizeof(msg), o, "rebind=skipped (no device) ");
		} else if (fz_pci_rebind(t->w.bdf, sp->cfg.rebind_driver, step,
					 sizeof(step)) == 0) {
			level_done = FZ_RECOVER_REBIND;
			o = msg_add(msg, sizeof(msg), o, "rebind=%s ", step);
		} else {
			o = msg_add(msg, sizeof(msg), o, "rebind=failed (%s) ", step);
		}
	}

	t->w.pending_restart = 0;
	fz_cleanup_runtime(sp->cfg.runtime_dir, t->w.file_prefix);
	if (worker_spawn(sp, t, err, sizeof(err)) < 0) {
		status = EIO;
		snprintf(msg + o, sizeof(msg) - o, "restart=failed (%s)", err);
		fz_log(FZ_LOG_ERR, "session %u: recovery could not restart the worker: %s",
		       t->id, err);
	} else {
		if (level_done == FZ_RECOVER_NONE)
			level_done = FZ_RECOVER_RESTART;
		snprintf(msg + o, sizeof(msg) - o, "restart=ok pid=%d epoch=%u",
			 (int)t->w.pid, t->w.epoch);
		worker_notify_restarted(t);
	}
	fz_log(FZ_LOG_INFO, "session %u: recover level %u: %s", t->id,
	       req.level, msg);
	ack_recover(s, f->seq, status, level_done, msg);
}

void host_handle_frame(struct sup *sp, struct session *s,
		       const struct fz_frame *f)
{
	switch (f->type) {
	case FZ_MSG_HOST_HELLO: {
		char json[16384];
		size_t n = fz_host_info_json(json, sizeof(json), &sp->cfg);

		session_send(s, FZ_MSG_HOST_INFO, f->seq, json, (uint32_t)n);
		break;
	}
	case FZ_MSG_LIST_PCI: {
		struct fz_pci_dev *devs = calloc(FZ_MAX_PCI_DEVS, sizeof(*devs));
		char notes[4096];
		int n;

		if (devs == NULL) {
			session_send(s, FZ_MSG_PCI_LIST, f->seq, NULL, 0);
			break;
		}
		notes[0] = '\0';
		n = fz_list_pci(devs, FZ_MAX_PCI_DEVS, notes, sizeof(notes));
		if (n < 0) {
			fz_log(FZ_LOG_WARN, "cannot read /sys/bus/pci/devices: %s",
			       strerror(errno));
			n = 0;
		}
		session_send(s, FZ_MSG_PCI_LIST, f->seq, devs,
			     (uint32_t)n * (uint32_t)sizeof(*devs));
		if (sp->cfg.host_log && notes[0] != '\0')
			session_send(s, FZ_MSG_HOST_LOG, 0, notes,
				     (uint32_t)strlen(notes));
		free(devs);
		break;
	}
	case FZ_MSG_RECOVER:
		host_recover(sp, s, f);
		break;
	case FZ_MSG_PING:
		session_send(s, FZ_MSG_PONG, f->seq, NULL, 0);
		break;
	case FZ_MSG_HOST_BYE:
		fz_log(FZ_LOG_INFO, "host session %u asked the supervisor to exit",
		       s->id);
		sp->running = 0;
		break;
	default:
		fz_log(FZ_LOG_WARN, "host session %u: unexpected frame type %u",
		       s->id, f->type);
		break;
	}
}

/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Device recovery and log capture. Every function here acts on exactly one
 * device, the BDF it is given, and nothing else.
 */
#include "supervisor.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int fz_write_str_file(const char *path, const char *value, char *msg,
		      size_t msg_size)
{
	size_t len = strlen(value);
	ssize_t n;
	int fd;

	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0) {
		snprintf(msg, msg_size, "open %s: %s", path, strerror(errno));
		return -1;
	}
	do {
		n = write(fd, value, len);
	} while (n < 0 && errno == EINTR);
	if (n < 0)
		snprintf(msg, msg_size, "write %s: %s", path, strerror(errno));
	else if ((size_t)n != len)
		snprintf(msg, msg_size, "short write to %s", path);
	close(fd);
	return n == (ssize_t)len ? 0 : -1;
}

/*
 * PCI function-level reset through sysfs.
 *
 * Refused when a kernel driver owns the function: the reset would race with
 * that driver's own state, and on a PF it can take other functions down with
 * it. With no driver, or with a DPDK driver that has already released the
 * device, the PCI core handles it.
 */
int fz_pci_flr(const char *bdf, char *msg, size_t msg_size)
{
	char path[320];
	char driver[64];
	char methods[128];

	snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/driver", bdf);
	if (fz_link_basename(path, driver, sizeof(driver)) == 0 &&
	    !fz_is_dpdk_driver(driver)) {
		snprintf(msg, msg_size,
			 "skipped: bound to kernel driver %s, not resetting it",
			 driver);
		return -1;
	}
	snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/reset_method", bdf);
	if (fz_read_file(path, methods, sizeof(methods)) >= 0 &&
	    strstr(methods, "flr") == NULL) {
		snprintf(msg, msg_size, "unsupported: reset methods are '%s'",
			 methods);
		return -1;
	}
	snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/reset", bdf);
	if (!fz_path_exists(path)) {
		snprintf(msg, msg_size, "unsupported: no reset attribute");
		return -1;
	}
	if (fz_write_str_file(path, "1", msg, msg_size) < 0)
		return -1;
	snprintf(msg, msg_size, "ok");
	return 0;
}

/*
 * Unbind the function from its driver and bind it again, to the same driver
 * when there was one, otherwise to default_driver. driver_override is needed
 * because vfio-pci does not match devices by modalias.
 */
int fz_pci_rebind(const char *bdf, const char *default_driver, char *msg,
		  size_t msg_size)
{
	char path[320];
	char driver[64];
	char target[64];
	char bound[64];
	char step[160];

	snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/driver", bdf);
	if (fz_link_basename(path, driver, sizeof(driver)) < 0)
		driver[0] = '\0';
	if (driver[0] != '\0')
		fz_strlcpy(target, driver, sizeof(target));
	else if (default_driver != NULL && default_driver[0] != '\0')
		fz_strlcpy(target, default_driver, sizeof(target));
	else
		fz_strlcpy(target, "vfio-pci", sizeof(target));

	if (driver[0] != '\0') {
		snprintf(path, sizeof(path), "/sys/bus/pci/drivers/%s/unbind",
			 driver);
		if (fz_write_str_file(path, bdf, step, sizeof(step)) < 0) {
			snprintf(msg, msg_size, "unbind from %s failed: %s", driver,
				 step);
			return -1;
		}
	}
	snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/driver_override",
		 bdf);
	if (fz_write_str_file(path, target, step, sizeof(step)) < 0) {
		snprintf(msg, msg_size, "driver_override failed: %s", step);
		return -1;
	}
	snprintf(path, sizeof(path), "/sys/bus/pci/drivers/%s/bind", target);
	if (fz_write_str_file(path, bdf, step, sizeof(step)) < 0) {
		snprintf(msg, msg_size, "bind to %s failed: %s", target, step);
		return -1;
	}
	/* an empty write clears the override */
	snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/driver_override",
		 bdf);
	fz_write_str_file(path, "\n", step, sizeof(step));

	snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/driver", bdf);
	if (fz_link_basename(path, bound, sizeof(bound)) < 0 ||
	    strcmp(bound, target) != 0) {
		snprintf(msg, msg_size, "bind to %s did not take", target);
		return -1;
	}
	snprintf(msg, msg_size, "ok (%s)", target);
	return 0;
}

/* The last lines of the kernel log, or a note that they are unavailable. */
size_t fz_capture_dmesg(char *buf, size_t size)
{
	FILE *p;
	size_t n;

	if (size == 0)
		return 0;
	buf[0] = '\0';
	p = popen("timeout 5 sh -c 'dmesg --ctime 2>/dev/null | tail -n 40' "
		  "2>/dev/null", "r");
	if (p == NULL) {
		fz_strlcpy(buf, "(dmesg unavailable)", size);
		return strlen(buf);
	}
	n = fread(buf, 1, size - 1, p);
	buf[n] = '\0';
	pclose(p);
	if (n == 0)
		fz_strlcpy(buf, "(no kernel log available)", size);
	return strlen(buf);
}

/*
 * Remove the runtime files a dead worker left behind under its own
 * --file-prefix. Only paths that contain the prefix are touched.
 */
void fz_cleanup_runtime(const char *runtime_dir, const char *prefix)
{
	char path[512];

	if (prefix == NULL || prefix[0] == '\0')
		return;
	snprintf(path, sizeof(path), "%s/%s/rte/config", runtime_dir, prefix);
	unlink(path);
	snprintf(path, sizeof(path), "%s/%s/rte/map", runtime_dir, prefix);
	unlink(path);
	snprintf(path, sizeof(path), "%s/%s/hugepage_info", runtime_dir, prefix);
	unlink(path);
	snprintf(path, sizeof(path), "%s/%s/rte", runtime_dir, prefix);
	rmdir(path);
	snprintf(path, sizeof(path), "%s/%s", runtime_dir, prefix);
	rmdir(path);
	/* layout of DPDK releases before 20.11 */
	snprintf(path, sizeof(path), "%s/rte.%s", runtime_dir, prefix);
	unlink(path);
}

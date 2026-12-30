/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * What the supervisor can learn about the host without DPDK: sysfs, procfs,
 * uname. Everything here is read-only.
 */
#include "supervisor.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

int fz_read_file(const char *path, char *buf, size_t size)
{
	int fd;
	ssize_t n;

	if (size == 0)
		return -1;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	do {
		n = read(fd, buf, size - 1);
	} while (n < 0 && errno == EINTR);
	close(fd);
	if (n < 0)
		return -1;
	buf[n] = '\0';
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
			 buf[n - 1] == ' ' || buf[n - 1] == '\t'))
		buf[--n] = '\0';
	return (int)n;
}

int fz_read_u64_file(const char *path, uint64_t *out)
{
	char buf[64];
	char *end;
	long long v;

	if (fz_read_file(path, buf, sizeof(buf)) < 0 || buf[0] == '\0')
		return -1;
	errno = 0;
	v = strtoll(buf, &end, 0);
	if (end == buf || errno != 0 || v < 0)
		return -1;
	*out = (uint64_t)v;
	return 0;
}

int fz_read_hex_file(const char *path, uint32_t *out)
{
	char buf[64];
	char *end;
	unsigned long v;

	if (fz_read_file(path, buf, sizeof(buf)) < 0 || buf[0] == '\0')
		return -1;
	errno = 0;
	v = strtoul(buf, &end, 16);
	if (end == buf || errno != 0 || v > 0xffffffffUL)
		return -1;
	*out = (uint32_t)v;
	return 0;
}

int fz_path_exists(const char *path)
{
	struct stat st;

	return stat(path, &st) == 0;
}

int fz_link_basename(const char *path, char *buf, size_t size)
{
	char tmp[512];
	const char *slash;
	ssize_t n;

	if (size == 0)
		return -1;
	n = readlink(path, tmp, sizeof(tmp) - 1);
	if (n < 0)
		return -1;
	tmp[n] = '\0';
	slash = strrchr(tmp, '/');
	fz_strlcpy(buf, slash != NULL ? slash + 1 : tmp, size);
	return 0;
}

int fz_is_dpdk_driver(const char *name)
{
	return strcmp(name, "vfio-pci") == 0 ||
	       strcmp(name, "uio_pci_generic") == 0 ||
	       strcmp(name, "igb_uio") == 0;
}

/*
 * The lcores workers may use. With no configuration: every online CPU
 * except the first, which usually takes the interrupts.
 */
int fz_pick_lcores(const char *spec, int *out, int max)
{
	char online[256];
	int n;

	if (spec != NULL && spec[0] != '\0') {
		n = fz_parse_lcores(spec, out, max);
		return n > 0 ? n : -1;
	}
	if (fz_read_file("/sys/devices/system/cpu/online", online,
			 sizeof(online)) < 0)
		return -1;
	n = fz_parse_lcores(online, out, max);
	if (n <= 0)
		return -1;
	if (n > 1) {
		memmove(out, out + 1, (size_t)(n - 1) * sizeof(out[0]));
		n--;
	}
	return n;
}

/* ---- HOST_INFO ---------------------------------------------------------- */

static void read_hugepages(uint64_t *total, uint64_t *free_pages)
{
	FILE *fp = fopen("/proc/meminfo", "r");
	char line[256];

	*total = 0;
	*free_pages = 0;
	if (fp == NULL)
		return;
	while (fgets(line, sizeof(line), fp) != NULL) {
		unsigned long long v;

		if (sscanf(line, "HugePages_Total: %llu", &v) == 1)
			*total = v;
		else if (sscanf(line, "HugePages_Free: %llu", &v) == 1)
			*free_pages = v;
	}
	fclose(fp);
}

static int count_numa_nodes(void)
{
	DIR *d = opendir("/sys/devices/system/node");
	struct dirent *e;
	int n = 0;

	if (d == NULL)
		return 0;
	while ((e = readdir(d)) != NULL) {
		if (strncmp(e->d_name, "node", 4) == 0 &&
		    isdigit((unsigned char)e->d_name[4]))
			n++;
	}
	closedir(d);
	return n;
}

static void json_add(char *buf, size_t size, size_t *o, const char *fmt, ...)
{
	va_list ap;
	int n;

	if (*o + 1 >= size)
		return;
	va_start(ap, fmt);
	n = vsnprintf(buf + *o, size - *o, fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	if ((size_t)n >= size - *o)
		*o = size - 1;
	else
		*o += (size_t)n;
}

static void json_str(char *buf, size_t size, size_t *o, const char *s)
{
	char esc[1024];

	fz_json_escape(esc, sizeof(esc), s);
	json_add(buf, size, o, "\"%s\"", esc);
}

size_t fz_host_info_json(char *buf, size_t size, const struct fz_config *cfg)
{
	char hostname[64];
	char kernel[128];
	struct utsname uts;
	uint64_t hp_total = 0, hp_free = 0;
	int numa;
	size_t o = 0;
	uint32_t i;

	if (size == 0)
		return 0;
	buf[0] = '\0';
	hostname[0] = '\0';
	kernel[0] = '\0';
	if (gethostname(hostname, sizeof(hostname) - 1) != 0)
		hostname[0] = '\0';
	if (uname(&uts) == 0)
		fz_strlcpy(kernel, uts.release, sizeof(kernel));
	read_hugepages(&hp_total, &hp_free);
	numa = count_numa_nodes();

	json_add(buf, size, &o, "{\"hostname\":");
	json_str(buf, size, &o, hostname);
	json_add(buf, size, &o, ",\"kernel\":");
	json_str(buf, size, &o, kernel);
	json_add(buf, size, &o,
		 ",\"hugepages_free\":%llu,\"hugepages_total\":%llu,"
		 "\"numa_nodes\":%d,\"bifur_gdev\":%s,\"pid\":%d,"
		 "\"version\":\"%s\",\"builds\":[",
		 (unsigned long long)hp_free, (unsigned long long)hp_total,
		 numa, fz_path_exists("/dev/bifur_gdev") ? "true" : "false",
		 (int)getpid(), FZ_SUP_VERSION);
	for (i = 0; i < cfg->n_builds; i++) {
		const struct fz_build *b = &cfg->builds[i];

		json_add(buf, size, &o, "%s{\"id\":", i ? "," : "");
		json_str(buf, size, &o, b->id);
		json_add(buf, size, &o, ",\"worker\":");
		json_str(buf, size, &o, b->path);
		json_add(buf, size, &o, ",\"dpdk_version\":");
		json_str(buf, size, &o, b->dpdk_version);
		json_add(buf, size, &o, ",\"flags\":%u}", b->flags);
	}
	json_add(buf, size, &o, "]}");
	return o;
}

/* ---- PCI listing -------------------------------------------------------- */

/* /sys/class/<name>/<name>!<BDF>, with or without the PCI domain */
static int cdev_present(const char *class_dir, const char *bdf)
{
	DIR *d = opendir(class_dir);
	struct dirent *e;
	const char *short_bdf = strchr(bdf, ':');
	int found = 0;

	if (d == NULL)
		return 0;
	if (short_bdf != NULL)
		short_bdf++;
	else
		short_bdf = bdf;
	while ((e = readdir(d)) != NULL) {
		const char *bang = strchr(e->d_name, '!');
		const char *tail = bang != NULL ? bang + 1 : e->d_name;

		if (strcmp(tail, bdf) == 0 || strcmp(tail, short_bdf) == 0) {
			found = 1;
			break;
		}
	}
	closedir(d);
	return found;
}

static void fill_netdev(const char *base, struct fz_pci_dev *dv)
{
	char path[512];
	char buf[128];
	DIR *d;
	struct dirent *e;
	uint64_t v;

	snprintf(path, sizeof(path), "%s/net", base);
	d = opendir(path);
	if (d == NULL)
		return;
	while ((e = readdir(d)) != NULL) {
		if (e->d_name[0] == '.')
			continue;
		fz_strlcpy(dv->netdev, e->d_name, sizeof(dv->netdev));
		dv->has_netdev = 1;
		break;
	}
	closedir(d);
	if (!dv->has_netdev)
		return;
	snprintf(path, sizeof(path), "%s/net/%s/address", base, dv->netdev);
	if (fz_read_file(path, buf, sizeof(buf)) >= 0)
		fz_parse_mac(buf, dv->mac);
	snprintf(path, sizeof(path), "%s/net/%s/operstate", base, dv->netdev);
	if (fz_read_file(path, buf, sizeof(buf)) >= 0)
		dv->link_up = strcmp(buf, "up") == 0;
	snprintf(path, sizeof(path), "%s/net/%s/speed", base, dv->netdev);
	if (fz_read_u64_file(path, &v) == 0 && v <= 0xffffffffULL)
		dv->speed_mbps = (uint32_t)v;
}

static void note_add(char *notes, size_t size, size_t *o, const char *fmt, ...)
{
	va_list ap;
	int n;

	if (notes == NULL || *o + 1 >= size)
		return;
	va_start(ap, fmt);
	n = vsnprintf(notes + *o, size - *o, fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	if ((size_t)n >= size - *o)
		*o = size - 1;
	else
		*o += (size_t)n;
}

int fz_list_pci(struct fz_pci_dev *out, int max, char *notes, size_t notes_size)
{
	DIR *d = opendir("/sys/bus/pci/devices");
	struct dirent *e;
	size_t no = 0;
	int n = 0;

	if (notes != NULL && notes_size > 0)
		notes[0] = '\0';
	if (d == NULL)
		return -1;
	while ((e = readdir(d)) != NULL) {
		char base[256];
		char path[320];
		struct fz_pci_dev *dv;
		uint32_t cls, u;
		uint64_t v;

		if (e->d_name[0] == '.' || !fz_bdf_valid(e->d_name))
			continue;
		if (n >= max)
			break;
		snprintf(base, sizeof(base), "/sys/bus/pci/devices/%s", e->d_name);
		snprintf(path, sizeof(path), "%s/class", base);
		if (fz_read_hex_file(path, &cls) < 0 ||
		    !fz_pci_class_is_network(cls))
			continue;

		dv = &out[n];
		memset(dv, 0, sizeof(*dv));
		fz_strlcpy(dv->bdf, e->d_name, sizeof(dv->bdf));
		snprintf(path, sizeof(path), "%s/vendor", base);
		if (fz_read_hex_file(path, &u) == 0)
			dv->vendor_id = (uint16_t)u;
		snprintf(path, sizeof(path), "%s/device", base);
		if (fz_read_hex_file(path, &u) == 0)
			dv->device_id = (uint16_t)u;
		snprintf(path, sizeof(path), "%s/subsystem_vendor", base);
		if (fz_read_hex_file(path, &u) == 0)
			dv->subsystem_vendor_id = (uint16_t)u;
		snprintf(path, sizeof(path), "%s/subsystem_device", base);
		if (fz_read_hex_file(path, &u) == 0)
			dv->subsystem_device_id = (uint16_t)u;
		snprintf(path, sizeof(path), "%s/numa_node", base);
		if (fz_read_u64_file(path, &v) == 0 && v < 256)
			dv->numa_node = (uint8_t)v;
		snprintf(path, sizeof(path), "%s/iommu_group", base);
		fz_link_basename(path, dv->iommu_group, sizeof(dv->iommu_group));
		snprintf(path, sizeof(path), "%s/driver", base);
		if (fz_link_basename(path, dv->driver, sizeof(dv->driver)) == 0)
			dv->dpdk_bound = fz_is_dpdk_driver(dv->driver);
		fill_netdev(base, dv);
		dv->is_huawei = dv->vendor_id == 0x19e5;
		if (cdev_present("/sys/class/nic_cdev", dv->bdf))
			dv->reserved[0] |= FZ_PCIDEV_F_NIC_CDEV;
		if (cdev_present("/sys/class/bifur_cdev", dv->bdf))
			dv->reserved[0] |= FZ_PCIDEV_F_BIFUR_CDEV;
		if (dv->reserved[0] != 0)
			note_add(notes, notes_size, &no, "%s%s: %s%s\n", no ? "" : "",
				 dv->bdf,
				 (dv->reserved[0] & FZ_PCIDEV_F_NIC_CDEV) ?
				 "nic_cdev present (qpool mode) " : "",
				 (dv->reserved[0] & FZ_PCIDEV_F_BIFUR_CDEV) ?
				 "bifur_cdev present" : "");
		n++;
	}
	closedir(d);
	return n;
}

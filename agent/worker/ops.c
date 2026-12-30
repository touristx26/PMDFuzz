/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * pmdfuzz-worker: control-plane and mbuf-library operations.
 *
 * Every FZ_OP_* of the protocol is executed against the public DPDK API of
 * the port (or, for the mbuf operations, against a small scratch table of
 * mbufs that is emptied at the end of the case). An operation that the
 * running DPDK does not have returns ENOTSUP; an operation that fails
 * returns its errno and is recorded as an informational anomaly. Nothing
 * here is allowed to hand the PMD a pointer that is not backed by memory
 * this file owns.
 */
#include "worker.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <rte_errno.h>

/* ---- little helpers -------------------------------------------------------- */

static uint16_t get_u16(const uint8_t *a, uint32_t off)
{
	uint16_t v;

	memcpy(&v, a + off, sizeof(v));
	return v;
}

static uint32_t get_u32(const uint8_t *a, uint32_t off)
{
	uint32_t v;

	memcpy(&v, a + off, sizeof(v));
	return v;
}

static uint64_t get_u64(const uint8_t *a, uint32_t off)
{
	uint64_t v;

	memcpy(&v, a + off, sizeof(v));
	return v;
}

#define NEED(n) \
	do { \
		if (len < (uint32_t)(n)) { \
			rc = -EINVAL; \
			goto done; \
		} \
	} while (0)

static const char *op_name(uint16_t opcode)
{
	switch (opcode) {
	case FZ_OP_NOP: return "NOP";
	case FZ_OP_DEV_START: return "DEV_START";
	case FZ_OP_DEV_STOP: return "DEV_STOP";
	case FZ_OP_DEV_RESET: return "DEV_RESET";
	case FZ_OP_MTU_SET: return "MTU_SET";
	case FZ_OP_MAC_SET: return "MAC_SET";
	case FZ_OP_MAC_ADD: return "MAC_ADD";
	case FZ_OP_MAC_REMOVE: return "MAC_REMOVE";
	case FZ_OP_VLAN_FILTER_SET: return "VLAN_FILTER_SET";
	case FZ_OP_VLAN_OFFLOAD_SET: return "VLAN_OFFLOAD_SET";
	case FZ_OP_VLAN_TPID_SET: return "VLAN_TPID_SET";
	case FZ_OP_RSS_RETA_UPDATE: return "RSS_RETA_UPDATE";
	case FZ_OP_RSS_HASH_UPDATE: return "RSS_HASH_UPDATE";
	case FZ_OP_FLOW_VALIDATE: return "FLOW_VALIDATE";
	case FZ_OP_FLOW_CREATE: return "FLOW_CREATE";
	case FZ_OP_FLOW_DESTROY: return "FLOW_DESTROY";
	case FZ_OP_FLOW_FLUSH: return "FLOW_FLUSH";
	case FZ_OP_FLOW_QUERY: return "FLOW_QUERY";
	case FZ_OP_UDP_TUNNEL_PORT_ADD: return "UDP_TUNNEL_PORT_ADD";
	case FZ_OP_UDP_TUNNEL_PORT_DEL: return "UDP_TUNNEL_PORT_DEL";
	case FZ_OP_PRIORITY_FLOW_CTRL_SET: return "PRIORITY_FLOW_CTRL_SET";
	case FZ_OP_EEPROM_READ: return "EEPROM_READ";
	case FZ_OP_EEPROM_WRITE: return "EEPROM_WRITE";
	case FZ_OP_READ_CLOCK: return "READ_CLOCK";
	case FZ_OP_RX_BURST_MODE_GET: return "RX_BURST_MODE_GET";
	case FZ_OP_TX_BURST_MODE_GET: return "TX_BURST_MODE_GET";
	case FZ_OP_STATS_GET: return "STATS_GET";
	case FZ_OP_LINK_GET: return "LINK_GET";
	case FZ_OP_QUEUE_STATE: return "QUEUE_STATE";
	case FZ_OP_HARDWARE_RESET: return "HARDWARE_RESET";
	case FZ_OP_MBUF_ALLOC: return "MBUF_ALLOC";
	case FZ_OP_MBUF_CLONE: return "MBUF_CLONE";
	case FZ_OP_MBUF_ATTACH: return "MBUF_ATTACH";
	case FZ_OP_MBUF_ATTACH_EXTBUF: return "MBUF_ATTACH_EXTBUF";
	case FZ_OP_MBUF_FREE: return "MBUF_FREE";
	case FZ_OP_MBUF_FREE_SEG: return "MBUF_FREE_SEG";
	case FZ_OP_MBUF_READ: return "MBUF_READ";
	case FZ_OP_MBUF_COPY: return "MBUF_COPY";
	case FZ_OP_MBUF_LINEARIZE: return "MBUF_LINEARIZE";
	case FZ_OP_MBUF_CONTIGUOUS: return "MBUF_CONTIGUOUS";
	case FZ_OP_MBUF_PREPEND: return "MBUF_PREPEND";
	case FZ_OP_MBUF_APPEND: return "MBUF_APPEND";
	case FZ_OP_MBUF_ADJ: return "MBUF_ADJ";
	case FZ_OP_MBUF_TRIM: return "MBUF_TRIM";
	case FZ_OP_MBUF_SANITY: return "MBUF_SANITY";
	case FZ_OP_MBUF_DUMP: return "MBUF_DUMP";
	case FZ_OP_MBUF_REALLOC: return "MBUF_REALLOC";
	case FZ_OP_MBUF_CHAIN: return "MBUF_CHAIN";
	case FZ_OP_MBUF_DYNFIELD_REGISTER: return "MBUF_DYNFIELD_REGISTER";
	case FZ_OP_MBUF_DYNFIELD_GET: return "MBUF_DYNFIELD_GET";
	case FZ_OP_MBUF_DYNFIELD_SET: return "MBUF_DYNFIELD_SET";
	default: return "OP";
	}
}

static void op_result(struct fz_run *run, uint16_t opcode, int rc,
		      const void *data, uint32_t len)
{
	uint16_t status = 0;

	if (rc != 0) {
		int e = rc < 0 ? -rc : rc;

		status = (uint16_t)(e > 0xFFFF ? 0xFFFF : e);
		fz_run_anomaly(run, FZ_ANOM_OP_ERROR, FZ_SEV_INFO,
			       "%s failed: %s (errno %d)", op_name(opcode),
			       strerror(e), e);
		data = NULL;
		len = 0;
	}
	fz_result_op(run->res, opcode, status, data, len);
}

/* ---- scratch mbufs --------------------------------------------------------- */

/*
 * A flow handle is opaque to the console: table slot plus a generation, so a
 * stale handle cannot reach a newer rule. An mbuf handle is simply the index
 * of the mbuf in the scratch table: MBUF_ALLOC with n on an empty table
 * returns 0 and fills 0..n-1, a clone or a copy returns the next free index,
 * and a handle stays valid until that mbuf is freed.
 */
static uint64_t flow_handle(uint32_t slot, uint32_t gen)
{
	return ((uint64_t)gen << 32) | (uint64_t)(slot + 1);
}

static struct rte_mbuf *scratch_get(struct fz_worker *w, uint64_t h,
				    uint32_t *slot_out)
{
	uint32_t slot = (uint32_t)h;

	if (h >= FZ_W_MAX_SCRATCH || w->scratch[slot] == NULL)
		return NULL;
	if (slot_out != NULL)
		*slot_out = slot;
	return w->scratch[slot];
}

static int scratch_put(struct fz_worker *w, struct rte_mbuf *m, uint64_t *handle)
{
	uint32_t i;

	for (i = 0; i < FZ_W_MAX_SCRATCH; i++) {
		if (w->scratch[i] == NULL) {
			w->scratch[i] = m;
			*handle = i;
			return 0;
		}
	}
	return -ENOSPC;
}

void fz_ops_release(struct fz_worker *w)
{
	uint32_t i;

	for (i = 0; i < FZ_W_MAX_SCRATCH; i++) {
		if (w->scratch[i] != NULL) {
			rte_pktmbuf_free(w->scratch[i]);
			w->scratch[i] = NULL;
		}
	}
}

/* ---- flow handles ---------------------------------------------------------- */

static struct rte_flow *flow_get(struct fz_worker *w, uint64_t h,
				 uint32_t *slot_out)
{
	uint32_t slot = (uint32_t)(h & 0xFFFFFFFFu);
	uint32_t gen = (uint32_t)(h >> 32);

	if (slot == 0 || slot > FZ_W_MAX_FLOWS)
		return NULL;
	slot--;
	if (w->flows[slot] == NULL || w->flow_gen[slot] != gen)
		return NULL;
	if (slot_out != NULL)
		*slot_out = slot;
	return w->flows[slot];
}

/* Remember a new flow; when the table is full the oldest flow is destroyed. */
static void flow_put(struct fz_worker *w, struct rte_flow *f, uint64_t *handle)
{
	uint32_t slot = w->flow_next;
	uint32_t i;

	for (i = 0; i < FZ_W_MAX_FLOWS; i++) {
		if (w->flows[i] == NULL) {
			slot = i;
			break;
		}
	}
	w->flow_next = (slot + 1) % FZ_W_MAX_FLOWS;
	if (w->flows[slot] != NULL) {
		struct rte_flow_error err;

		memset(&err, 0, sizeof(err));
		(void)rte_flow_destroy(w->port_id, w->flows[slot], &err);
	}
	w->flows[slot] = f;
	w->flow_gen[slot]++;
	*handle = flow_handle(slot, w->flow_gen[slot]);
}

/* The PMD has dropped the rules itself (stop, reconfigure, flush). */
void fz_flows_forget(struct fz_worker *w)
{
	memset(w->flows, 0, sizeof(w->flows));
}

/* ---- rte_flow blobs -------------------------------------------------------- */

struct flow_parsed {
	struct rte_flow_attr attr;
	struct rte_flow_item items[FZ_W_MAX_FLOW_ITEMS + 1];
	struct rte_flow_action actions[FZ_W_MAX_FLOW_ACTIONS + 1];
	struct rte_flow_action_rss rss;
	uint8_t *store;     /* padded copies of every spec, mask and conf */
};

/* 1 and the size when the item's spec structure is known here. */
static int item_size(uint16_t type, size_t *size)
{
	switch (type) {
	case RTE_FLOW_ITEM_TYPE_END:
	case RTE_FLOW_ITEM_TYPE_VOID:
		*size = 0;
		return 1;
	case RTE_FLOW_ITEM_TYPE_ANY:
		*size = sizeof(struct rte_flow_item_any);
		return 1;
	case RTE_FLOW_ITEM_TYPE_PORT_ID:
		*size = sizeof(struct rte_flow_item_port_id);
		return 1;
	case RTE_FLOW_ITEM_TYPE_ETH:
		*size = sizeof(struct rte_flow_item_eth);
		return 1;
	case RTE_FLOW_ITEM_TYPE_VLAN:
		*size = sizeof(struct rte_flow_item_vlan);
		return 1;
	case RTE_FLOW_ITEM_TYPE_IPV4:
		*size = sizeof(struct rte_flow_item_ipv4);
		return 1;
	case RTE_FLOW_ITEM_TYPE_IPV6:
		*size = sizeof(struct rte_flow_item_ipv6);
		return 1;
	case RTE_FLOW_ITEM_TYPE_ICMP:
		*size = sizeof(struct rte_flow_item_icmp);
		return 1;
	case RTE_FLOW_ITEM_TYPE_UDP:
		*size = sizeof(struct rte_flow_item_udp);
		return 1;
	case RTE_FLOW_ITEM_TYPE_TCP:
		*size = sizeof(struct rte_flow_item_tcp);
		return 1;
	case RTE_FLOW_ITEM_TYPE_SCTP:
		*size = sizeof(struct rte_flow_item_sctp);
		return 1;
	case RTE_FLOW_ITEM_TYPE_VXLAN:
		*size = sizeof(struct rte_flow_item_vxlan);
		return 1;
	case RTE_FLOW_ITEM_TYPE_E_TAG:
		*size = sizeof(struct rte_flow_item_e_tag);
		return 1;
	case RTE_FLOW_ITEM_TYPE_NVGRE:
		*size = sizeof(struct rte_flow_item_nvgre);
		return 1;
	case RTE_FLOW_ITEM_TYPE_MPLS:
		*size = sizeof(struct rte_flow_item_mpls);
		return 1;
	case RTE_FLOW_ITEM_TYPE_GRE:
		*size = sizeof(struct rte_flow_item_gre);
		return 1;
	case RTE_FLOW_ITEM_TYPE_GTP:
		*size = sizeof(struct rte_flow_item_gtp);
		return 1;
	case RTE_FLOW_ITEM_TYPE_ESP:
		*size = sizeof(struct rte_flow_item_esp);
		return 1;
	case RTE_FLOW_ITEM_TYPE_GENEVE:
		*size = sizeof(struct rte_flow_item_geneve);
		return 1;
	case RTE_FLOW_ITEM_TYPE_VXLAN_GPE:
		*size = sizeof(struct rte_flow_item_vxlan_gpe);
		return 1;
	case RTE_FLOW_ITEM_TYPE_IPV6_EXT:
		*size = sizeof(struct rte_flow_item_ipv6_ext);
		return 1;
	default:
		*size = 0;
		return 0;
	}
}

enum { CONF_NONE = 0, CONF_PLAIN = 1, CONF_RSS = 2, CONF_POINTER = 3 };

/* 1 when the action's conf is known; *kind says how it travels on the wire. */
static int action_conf(uint16_t type, size_t *size, int *kind)
{
	*kind = CONF_PLAIN;
	switch (type) {
	case RTE_FLOW_ACTION_TYPE_END:
	case RTE_FLOW_ACTION_TYPE_VOID:
	case RTE_FLOW_ACTION_TYPE_FLAG:
	case RTE_FLOW_ACTION_TYPE_DROP:
		*size = 0;
		*kind = CONF_NONE;
		return 1;
	case RTE_FLOW_ACTION_TYPE_QUEUE:
		*size = sizeof(struct rte_flow_action_queue);
		return 1;
	case RTE_FLOW_ACTION_TYPE_MARK:
		*size = sizeof(struct rte_flow_action_mark);
		return 1;
	case RTE_FLOW_ACTION_TYPE_JUMP:
		*size = sizeof(struct rte_flow_action_jump);
		return 1;
	case RTE_FLOW_ACTION_TYPE_VF:
		*size = sizeof(struct rte_flow_action_vf);
		return 1;
	case RTE_FLOW_ACTION_TYPE_PORT_ID:
		*size = sizeof(struct rte_flow_action_port_id);
		return 1;
	case RTE_FLOW_ACTION_TYPE_RSS:
		*size = sizeof(struct rte_flow_action_rss);
		*kind = CONF_RSS;
		return 1;
	case RTE_FLOW_ACTION_TYPE_METER:
	case RTE_FLOW_ACTION_TYPE_SECURITY:
	case RTE_FLOW_ACTION_TYPE_VXLAN_ENCAP:
	case RTE_FLOW_ACTION_TYPE_NVGRE_ENCAP:
	case RTE_FLOW_ACTION_TYPE_RAW_ENCAP:
	case RTE_FLOW_ACTION_TYPE_RAW_DECAP:
		/* the conf is a pointer to a structure that itself points
		 * somewhere: it cannot be carried as raw bytes */
		*size = 0;
		*kind = CONF_POINTER;
		return 1;
	default:
		*size = 0;
		return 0;
	}
}

/* Copy len bytes into a zero-padded slot of at least FZ_W_SPEC_PAD bytes;
 * NULL when there is nothing to copy. */
static void *store_copy(uint8_t **cursor, const uint8_t *src, uint32_t len)
{
	uint8_t *q = *cursor;
	size_t slot = (len > FZ_W_SPEC_PAD ? len : FZ_W_SPEC_PAD) + 7u;

	slot &= ~(size_t)7u;
	if (len > 0)
		memcpy(q, src, len);
	*cursor = q + slot;
	return len > 0 ? q : NULL;
}

/*
 * Turn a flow blob into rte_flow structures. Returns 0, or a negative errno
 * with the reason in `why`; *real_size is set when the console's idea of a
 * structure size is wrong, so that the caller can report the right one.
 */
static int flow_parse(const uint8_t *a, uint32_t len, struct flow_parsed *fp,
		      char *why, size_t cap, uint32_t *real_size)
{
	struct fz_buf b;
	const struct fz_flow_hdr *h;
	uint8_t *cursor;
	size_t room;
	uint32_t i;

	memset(fp, 0, sizeof(*fp));
	*real_size = 0;
	fz_buf_init(&b, a, len);
	h = fz_buf_struct(&b, fz_flow_hdr);
	if (h == NULL) {
		snprintf(why, cap, "the blob is shorter than its header");
		return -EINVAL;
	}
	if (h->n_items > FZ_W_MAX_FLOW_ITEMS || h->n_actions > FZ_W_MAX_FLOW_ACTIONS) {
		snprintf(why, cap, "%u items and %u actions are too many",
			 h->n_items, h->n_actions);
		return -EINVAL;
	}
	fp->attr.group = h->group;
	fp->attr.priority = h->priority;
	fp->attr.ingress = h->ingress ? 1 : 0;
	fp->attr.egress = h->egress ? 1 : 0;
	fp->attr.transfer = h->transfer ? 1 : 0;

	room = (size_t)len +
	       ((size_t)h->n_items * 2 + h->n_actions) * FZ_W_SPEC_PAD;
	fp->store = calloc(1, room);
	if (fp->store == NULL) {
		snprintf(why, cap, "no memory for the flow structures");
		return -ENOMEM;
	}
	cursor = fp->store;

	for (i = 0; i < h->n_items; i++) {
		const struct fz_flow_item *it = fz_buf_struct(&b, fz_flow_item);
		const uint8_t *spec;
		const uint8_t *mask;
		size_t sz = 0;

		if (it == NULL)
			goto short_blob;
		spec = fz_buf_take(&b, it->spec_len);
		mask = fz_buf_take(&b, it->mask_len);
		if ((it->spec_len > 0 && spec == NULL) ||
		    (it->mask_len > 0 && mask == NULL))
			goto short_blob;
		if (item_size(it->type, &sz) && sz != 0) {
			if (it->spec_len != 0 && it->spec_len != sz) {
				snprintf(why, cap,
					 "item %u: the spec is %u bytes, this item type needs %zu",
					 i, it->spec_len, sz);
				*real_size = (uint32_t)sz;
				return -EINVAL;
			}
			if (it->mask_len != 0 && it->mask_len != sz) {
				snprintf(why, cap,
					 "item %u: the mask is %u bytes, this item type needs %zu",
					 i, it->mask_len, sz);
				*real_size = (uint32_t)sz;
				return -EINVAL;
			}
		} else if (it->spec_len > FZ_W_SPEC_PAD ||
			   it->mask_len > FZ_W_SPEC_PAD) {
			snprintf(why, cap,
				 "item %u: spec or mask longer than %u bytes", i,
				 FZ_W_SPEC_PAD);
			return -EINVAL;
		}
		fp->items[i].type = (enum rte_flow_item_type)it->type;
		fp->items[i].spec = store_copy(&cursor, spec, it->spec_len);
		fp->items[i].mask = store_copy(&cursor, mask, it->mask_len);
		fp->items[i].last = NULL;
	}
	fp->items[h->n_items].type = RTE_FLOW_ITEM_TYPE_END;

	for (i = 0; i < h->n_actions; i++) {
		const struct fz_flow_action *ac = fz_buf_struct(&b, fz_flow_action);
		const uint8_t *conf;
		size_t sz = 0;
		int kind = CONF_NONE;

		if (ac == NULL)
			goto short_blob;
		conf = fz_buf_take(&b, ac->conf_len);
		if (ac->conf_len > 0 && conf == NULL)
			goto short_blob;
		if (!action_conf(ac->type, &sz, &kind)) {
			if (ac->conf_len != 0) {
				snprintf(why, cap,
					 "action %u: a conf cannot be carried for this action type",
					 i);
				return -EINVAL;
			}
		} else if (kind == CONF_POINTER) {
			if (ac->conf_len != 0) {
				snprintf(why, cap,
					 "action %u: its conf holds pointers and cannot be carried as bytes",
					 i);
				return -EINVAL;
			}
		} else if (kind == CONF_RSS) {
			if (ac->conf_len != sz) {
				snprintf(why, cap,
					 "action %u: the conf is %u bytes, rss needs %zu",
					 i, ac->conf_len, sz);
				*real_size = (uint32_t)sz;
				return -EINVAL;
			}
			memcpy(&fp->rss, conf, sz);
			if (fp->rss.key != NULL || fp->rss.queue != NULL ||
			    fp->rss.key_len != 0 || fp->rss.queue_num != 0) {
				snprintf(why, cap,
					 "action %u: rss key and queue pointers must be NULL with zero lengths",
					 i);
				return -EINVAL;
			}
			fp->actions[i].conf = &fp->rss;
		} else if (kind == CONF_PLAIN) {
			if (ac->conf_len != 0 && ac->conf_len != sz) {
				snprintf(why, cap,
					 "action %u: the conf is %u bytes, this action needs %zu",
					 i, ac->conf_len, sz);
				*real_size = (uint32_t)sz;
				return -EINVAL;
			}
			fp->actions[i].conf = store_copy(&cursor, conf, ac->conf_len);
		}
		fp->actions[i].type = (enum rte_flow_action_type)ac->type;
	}
	fp->actions[h->n_actions].type = RTE_FLOW_ACTION_TYPE_END;
	if (fz_buf_left(&b) != 0) {
		snprintf(why, cap, "%zu bytes after the last action", fz_buf_left(&b));
		return -EINVAL;
	}
	return 0;

short_blob:
	snprintf(why, cap, "the blob ends inside item or action %u", i);
	return -EINVAL;
}

static void op_flow(struct fz_worker *w, struct fz_run *run,
		    const struct fz_op *op, int create)
{
	struct flow_parsed fp;
	struct rte_flow_error err;
	char why[200];
	uint32_t real = 0;
	uint64_t handle = 0;
	int rc;

	memset(&err, 0, sizeof(err));
	rc = flow_parse(op->args, op->arg_len, &fp, why, sizeof(why), &real);
	if (rc != 0) {
		fz_run_anomaly(run, FZ_ANOM_OP_ERROR, FZ_SEV_INFO, "%s: %s",
			       op_name(op->opcode), why);
		fz_result_op(run->res, op->opcode, (uint16_t)-rc,
			     real != 0 ? &real : NULL, real != 0 ? sizeof(real) : 0);
		free(fp.store);
		return;
	}
	if (create) {
		struct rte_flow *flow = rte_flow_create(w->port_id, &fp.attr,
							fp.items, fp.actions, &err);

		if (flow == NULL) {
			rc = rte_errno != 0 ? -rte_errno : -EINVAL;
		} else {
			flow_put(w, flow, &handle);
		}
	} else {
		rc = rte_flow_validate(w->port_id, &fp.attr, fp.items, fp.actions,
				       &err);
	}
	free(fp.store);

	if (rc != 0) {
		int e = rc < 0 ? -rc : rc;

		fz_run_anomaly(run, FZ_ANOM_OP_ERROR, FZ_SEV_INFO,
			       "%s failed: %s%s%s (errno %d)", op_name(op->opcode),
			       strerror(e),
			       err.message != NULL ? ": " : "",
			       err.message != NULL ? err.message : "", e);
		fz_result_op(run->res, op->opcode, (uint16_t)e, NULL, 0);
	} else if (create) {
		fz_result_op(run->res, op->opcode, 0, &handle, sizeof(handle));
	} else {
		fz_result_op(run->res, op->opcode, 0, NULL, 0);
	}
}

/* ---- one operation --------------------------------------------------------- */

static void op_one(struct fz_worker *w, struct fz_run *run, const struct fz_op *op)
{
	const uint8_t *a = op->args;
	uint32_t len = op->arg_len;
	int rc = 0;

	switch (op->opcode) {
	case FZ_OP_NOP:
		break;

	/* ---- port ---- */
	case FZ_OP_DEV_START:
		rc = rte_eth_dev_start(w->port_id);
		if (rc == 0)
			w->started = 1;
		break;
	case FZ_OP_DEV_STOP:
		if (w->started) {
			rte_eth_dev_stop(w->port_id);
			w->started = 0;
		}
		fz_flows_forget(w);
		break;
	case FZ_OP_DEV_RESET:
	case FZ_OP_HARDWARE_RESET:
		rc = rte_eth_dev_reset(w->port_id);
		if (rc == 0) {
			w->started = 0;
			w->cfg_valid = 0;
			fz_flows_forget(w);
		}
		break;
	case FZ_OP_MTU_SET: {
		uint32_t mtu;

		NEED(4);
		mtu = get_u32(a, 0);
		if (mtu > UINT16_MAX) {
			rc = -EINVAL;
			break;
		}
		rc = rte_eth_dev_set_mtu(w->port_id, (uint16_t)mtu);
		if (rc == 0)
			w->cur_cfg.mtu = mtu;
		break;
	}
	case FZ_OP_MAC_SET: {
		struct rte_ether_addr mac;

		NEED(6);
		memcpy(mac.addr_bytes, a, 6);
		rc = rte_eth_dev_default_mac_addr_set(w->port_id, &mac);
		break;
	}
	case FZ_OP_MAC_ADD: {
		struct rte_ether_addr mac;

		NEED(10);
		memcpy(mac.addr_bytes, a, 6);
		rc = rte_eth_dev_mac_addr_add(w->port_id, &mac, get_u32(a, 6));
		break;
	}
	case FZ_OP_MAC_REMOVE: {
		struct rte_ether_addr mac;

		NEED(6);
		memcpy(mac.addr_bytes, a, 6);
		rc = rte_eth_dev_mac_addr_remove(w->port_id, &mac);
		break;
	}
	case FZ_OP_VLAN_FILTER_SET:
		NEED(3);
		rc = rte_eth_dev_vlan_filter(w->port_id, get_u16(a, 0), a[2]);
		break;
	case FZ_OP_VLAN_OFFLOAD_SET:
		NEED(2);
		if (rte_eth_dev_set_vlan_offload == NULL) {
			rc = -ENOTSUP;
			break;
		}
		rc = rte_eth_dev_set_vlan_offload(w->port_id, (int)get_u16(a, 0));
		break;
	case FZ_OP_VLAN_TPID_SET:
		NEED(3);
		if (rte_eth_dev_set_vlan_tpid == NULL) {
			rc = -ENOTSUP;
			break;
		}
		rc = rte_eth_dev_set_vlan_tpid(w->port_id, get_u16(a, 0), a[2]);
		break;
	case FZ_OP_RSS_RETA_UPDATE: {
		struct rte_eth_rss_reta_entry64 *conf;
		uint16_t reta_size;
		uint16_t groups;
		uint16_t g;

		NEED(2);
		reta_size = get_u16(a, 0);
		if (reta_size == 0 || reta_size % RTE_ETH_RETA_GROUP_SIZE != 0 ||
		    reta_size > 4096 || len < 2u + 2u * (uint32_t)reta_size) {
			rc = -EINVAL;
			break;
		}
		groups = reta_size / RTE_ETH_RETA_GROUP_SIZE;
		conf = calloc(groups, sizeof(*conf));
		if (conf == NULL) {
			rc = -ENOMEM;
			break;
		}
		for (g = 0; g < groups; g++) {
			uint16_t e;

			conf[g].mask = UINT64_MAX;
			for (e = 0; e < RTE_ETH_RETA_GROUP_SIZE; e++) {
				uint32_t idx = (uint32_t)g * RTE_ETH_RETA_GROUP_SIZE + e;

				conf[g].reta[e] = get_u16(a, 2 + 2 * idx);
			}
		}
		rc = rte_eth_dev_rss_reta_update(w->port_id, conf, reta_size);
		free(conf);
		break;
	}
	case FZ_OP_RSS_HASH_UPDATE: {
		struct rte_eth_rss_conf conf;

		NEED(8);
		memset(&conf, 0, sizeof(conf));
		conf.rss_hf = get_u64(a, 0);
		conf.algorithm = RTE_ETH_HASH_FUNCTION_DEFAULT;
		rc = rte_eth_dev_rss_hash_update(w->port_id, &conf);
		break;
	}
	case FZ_OP_UDP_TUNNEL_PORT_ADD:
	case FZ_OP_UDP_TUNNEL_PORT_DEL: {
		struct rte_eth_udp_tunnel t;

		NEED(3);
		t.udp_port = get_u16(a, 0);
		t.prot_type = a[2];
		if (op->opcode == FZ_OP_UDP_TUNNEL_PORT_ADD) {
			rc = rte_eth_dev_udp_tunnel_port_add(w->port_id, &t);
		} else if (rte_eth_dev_udp_tunnel_port_delete == NULL) {
			rc = -ENOTSUP;
		} else {
			rc = rte_eth_dev_udp_tunnel_port_delete(w->port_id, &t);
		}
		break;
	}
	case FZ_OP_PRIORITY_FLOW_CTRL_SET: {
		struct rte_eth_pfc_conf pfc;

		/* the trailing mac[6] has nowhere to go: rte_eth_fc_conf has
		 * no address field in 24.11 */
		NEED(10);
		memset(&pfc, 0, sizeof(pfc));
		pfc.priority = a[0];
		pfc.fc.mode = a[1] ? RTE_ETH_FC_TX_PAUSE : RTE_ETH_FC_RX_PAUSE;
		pfc.fc.pause_time = get_u16(a, 2);
		rc = rte_eth_dev_priority_flow_ctrl_set(w->port_id, &pfc);
		break;
	}
	case FZ_OP_EEPROM_READ: {
		struct rte_dev_eeprom_info info;
		uint32_t n;
		uint8_t *buf;

		NEED(8);
		n = get_u32(a, 4);
		if (n > FZ_W_MAX_EEPROM) {
			rc = -EINVAL;
			break;
		}
		buf = calloc(1, n ? n : 1);
		if (buf == NULL) {
			rc = -ENOMEM;
			break;
		}
		memset(&info, 0, sizeof(info));
		info.data = buf;
		info.offset = get_u32(a, 0);
		info.length = n;
		rc = rte_eth_dev_get_eeprom(w->port_id, &info);
		op_result(run, op->opcode, rc, buf, rc == 0 ? info.length : 0);
		free(buf);
		return;
	}
	case FZ_OP_EEPROM_WRITE: {
		struct rte_dev_eeprom_info info;

		NEED(4);
		if (len - 4 > FZ_W_MAX_EEPROM) {
			rc = -EINVAL;
			break;
		}
		memset(&info, 0, sizeof(info));
		info.data = (void *)(uintptr_t)(a + 4);
		info.offset = get_u32(a, 0);
		info.length = len - 4;
		rc = rte_eth_dev_set_eeprom(w->port_id, &info);
		break;
	}
	case FZ_OP_READ_CLOCK: {
		uint64_t clock = 0;

		rc = rte_eth_read_clock(w->port_id, &clock);
		op_result(run, op->opcode, rc, &clock, sizeof(clock));
		return;
	}
	case FZ_OP_RX_BURST_MODE_GET:
	case FZ_OP_TX_BURST_MODE_GET: {
		struct rte_eth_burst_mode mode;

		NEED(2);
		memset(&mode, 0, sizeof(mode));
		if (op->opcode == FZ_OP_RX_BURST_MODE_GET)
			rc = rte_eth_rx_burst_mode_get(w->port_id, get_u16(a, 0), &mode);
		else
			rc = rte_eth_tx_burst_mode_get(w->port_id, get_u16(a, 0), &mode);
		op_result(run, op->opcode, rc, mode.info,
			  (uint32_t)strnlen(mode.info, sizeof(mode.info)));
		return;
	}
	case FZ_OP_STATS_GET: {
		struct rte_eth_stats st;
		char text[256];
		int n;

		memset(&st, 0, sizeof(st));
		rc = rte_eth_stats_get(w->port_id, &st);
		n = snprintf(text, sizeof(text),
			     "ipackets=%llu opackets=%llu ibytes=%llu obytes=%llu "
			     "imissed=%llu ierrors=%llu oerrors=%llu rx_nombuf=%llu",
			     (unsigned long long)st.ipackets,
			     (unsigned long long)st.opackets,
			     (unsigned long long)st.ibytes,
			     (unsigned long long)st.obytes,
			     (unsigned long long)st.imissed,
			     (unsigned long long)st.ierrors,
			     (unsigned long long)st.oerrors,
			     (unsigned long long)st.rx_nombuf);
		op_result(run, op->opcode, rc, text, n > 0 ? (uint32_t)n : 0);
		return;
	}
	case FZ_OP_LINK_GET: {
		struct rte_eth_link link;
		uint8_t out[6];

		memset(&link, 0, sizeof(link));
		rc = rte_eth_link_get(w->port_id, &link);
		out[0] = (uint8_t)link.link_status;
		memcpy(out + 1, &link.link_speed, 4);
		out[5] = (uint8_t)link.link_duplex;
		op_result(run, op->opcode, rc, out, sizeof(out));
		return;
	}
	case FZ_OP_QUEUE_STATE: {
		uint8_t off = 0;

		NEED(3);
		if (a[0] == 0) {
			if (rte_eth_dev_is_rx_queue_off == NULL) {
				rc = -ENOTSUP;
			} else {
				rc = rte_eth_dev_is_rx_queue_off(w->port_id,
								get_u16(a, 1));
			}
		} else {
			if (rte_eth_dev_is_tx_queue_off == NULL) {
				rc = -ENOTSUP;
			} else {
				rc = rte_eth_dev_is_tx_queue_off(w->port_id,
								get_u16(a, 1));
			}
		}
		if (rc == 1) {
			off = 1;
			rc = 0;
		}
		op_result(run, op->opcode, rc, &off, sizeof(off));
		return;
	}

	/* ---- rte_flow ---- */
	case FZ_OP_FLOW_VALIDATE:
		op_flow(w, run, op, 0);
		return;
	case FZ_OP_FLOW_CREATE:
		op_flow(w, run, op, 1);
		return;
	case FZ_OP_FLOW_DESTROY: {
		struct rte_flow_error err;
		struct rte_flow *flow;
		uint32_t slot = 0;

		NEED(8);
		flow = flow_get(w, get_u64(a, 0), &slot);
		if (flow == NULL) {
			rc = -ENOENT;
			break;
		}
		memset(&err, 0, sizeof(err));
		rc = rte_flow_destroy(w->port_id, flow, &err);
		w->flows[slot] = NULL;
		break;
	}
	case FZ_OP_FLOW_FLUSH: {
		struct rte_flow_error err;

		memset(&err, 0, sizeof(err));
		rc = rte_flow_flush(w->port_id, &err);
		fz_flows_forget(w);
		break;
	}
	case FZ_OP_FLOW_QUERY: {
		struct rte_flow_error err;
		struct rte_flow_action act;
		struct rte_flow *flow;
		uint64_t data[2] = { 0, 0 };

		NEED(12);
		flow = flow_get(w, get_u64(a, 0), NULL);
		if (flow == NULL) {
			rc = -ENOENT;
			break;
		}
		memset(&err, 0, sizeof(err));
		memset(&act, 0, sizeof(act));
		act.type = (enum rte_flow_action_type)get_u32(a, 8);
		rc = rte_flow_query(w->port_id, flow, &act, data, &err);
		op_result(run, op->opcode, rc, data, sizeof(data));
		return;
	}

	/* ---- mbuf library ---- */
	case FZ_OP_MBUF_ALLOC: {
		uint64_t first = 0;
		uint32_t n;
		uint32_t i;

		NEED(4);
		n = get_u32(a, 0);
		if (n == 0 || n > FZ_W_MAX_SCRATCH) {
			rc = -EINVAL;
			break;
		}
		for (i = 0; i < n; i++) {
			struct rte_mbuf *m = rte_pktmbuf_alloc(w->pool);
			uint64_t h = 0;

			if (m == NULL) {
				rc = -ENOMEM;
				break;
			}
			if (scratch_put(w, m, &h) < 0) {
				rte_pktmbuf_free(m);
				rc = -ENOSPC;
				break;
			}
			if (i == 0)
				first = h;
		}
		op_result(run, op->opcode, rc, &first, sizeof(first));
		return;
	}
	case FZ_OP_MBUF_CLONE: {
		struct rte_mbuf *m;
		uint64_t first = 0;
		uint32_t n;
		uint32_t i;

		NEED(12);
		m = scratch_get(w, get_u64(a, 0), NULL);
		n = get_u32(a, 8);
		if (m == NULL) {
			rc = -ENOENT;
		} else if (n == 0 || n > FZ_W_MAX_SCRATCH) {
			rc = -EINVAL;
		} else {
			for (i = 0; i < n; i++) {
				struct rte_mbuf *c = rte_pktmbuf_clone(m, w->pool);
				uint64_t h = 0;

				if (c == NULL) {
					rc = -ENOMEM;
					break;
				}
				if (scratch_put(w, c, &h) < 0) {
					rte_pktmbuf_free(c);
					rc = -ENOSPC;
					break;
				}
				if (i == 0)
					first = h;
			}
		}
		op_result(run, op->opcode, rc, &first, sizeof(first));
		return;
	}
	case FZ_OP_MBUF_ATTACH: {
		struct rte_mbuf *mi;
		struct rte_mbuf *m;

		NEED(16);
		mi = scratch_get(w, get_u64(a, 0), NULL);
		m = scratch_get(w, get_u64(a, 8), NULL);
		if (mi == NULL || m == NULL) {
			rc = -ENOENT;
		} else if (!RTE_MBUF_DIRECT(mi) || rte_mbuf_refcnt_read(mi) != 1 ||
			   rte_mbuf_refcnt_read(m) == 0) {
			rc = -EINVAL;
		} else {
			rte_pktmbuf_attach(mi, m);
		}
		break;
	}
	case FZ_OP_MBUF_ATTACH_EXTBUF: {
		struct rte_mbuf *m;
		struct fz_extbuf *ext;
		uint32_t size;

		NEED(12);
		m = scratch_get(w, get_u64(a, 0), NULL);
		size = get_u32(a, 8);
		if (m == NULL) {
			rc = -ENOENT;
		} else if (!RTE_MBUF_DIRECT(m) || rte_mbuf_refcnt_read(m) != 1 ||
			   size < 64 || size > UINT16_MAX) {
			rc = -EINVAL;
		} else {
			ext = fz_extbuf_alloc(w, size);
			if (ext == NULL) {
				rc = -ENOMEM;
			} else {
				rte_pktmbuf_attach_extbuf(m, ext->addr,
							  rte_malloc_virt2iova(ext->addr),
							  (uint16_t)ext->size,
							  ext->shinfo);
			}
		}
		break;
	}
	case FZ_OP_MBUF_FREE: {
		struct rte_mbuf *m;
		uint32_t slot = 0;

		NEED(8);
		m = scratch_get(w, get_u64(a, 0), &slot);
		if (m == NULL) {
			rc = -ENOENT;
			break;
		}
		rte_pktmbuf_free(m);
		w->scratch[slot] = NULL;
		break;
	}
	case FZ_OP_MBUF_FREE_SEG: {
		struct rte_mbuf *rest[FZ_W_MAX_SCRATCH];
		struct rte_mbuf *m;
		struct rte_mbuf *seg;
		uint32_t slot = 0;
		unsigned nrest = 0;
		unsigned k;

		NEED(8);
		m = scratch_get(w, get_u64(a, 0), &slot);
		if (m == NULL) {
			rc = -ENOENT;
			break;
		}
		/* keep the rest of the chain reachable so it is freed too */
		for (seg = m->next; seg != NULL && nrest < FZ_W_MAX_SCRATCH;
		     seg = seg->next)
			rest[nrest++] = seg;
		rte_pktmbuf_free_seg(m);
		w->scratch[slot] = NULL;
		for (k = 0; k < nrest; k++) {
			uint64_t h = 0;

			if (scratch_put(w, rest[k], &h) < 0)
				rte_pktmbuf_free(rest[k]);
		}
		break;
	}
	case FZ_OP_MBUF_READ: {
		uint8_t buf[FZ_W_MAX_OP_DATA];
		struct rte_mbuf *m;
		const void *p;
		uint32_t n;

		NEED(16);
		m = scratch_get(w, get_u64(a, 0), NULL);
		n = get_u32(a, 12);
		if (m == NULL) {
			rc = -ENOENT;
		} else if (n > FZ_W_MAX_OP_DATA) {
			rc = -EINVAL;
		} else {
			p = rte_pktmbuf_read(m, get_u32(a, 8), n, buf);
			if (p == NULL)
				rc = -EINVAL;
			else
				op_result(run, op->opcode, 0, p, n);
			return;
		}
		break;
	}
	case FZ_OP_MBUF_COPY: {
		struct rte_mbuf *m;
		struct rte_mbuf *c;
		uint64_t h = 0;

		NEED(8);
		m = scratch_get(w, get_u64(a, 0), NULL);
		if (m == NULL) {
			rc = -ENOENT;
			break;
		}
		c = rte_pktmbuf_copy(m, w->pool, 0, UINT32_MAX);
		if (c == NULL) {
			rc = -ENOMEM;
		} else if (scratch_put(w, c, &h) < 0) {
			rte_pktmbuf_free(c);
			rc = -ENOSPC;
		} else {
			op_result(run, op->opcode, 0, &h, sizeof(h));
			return;
		}
		break;
	}
	case FZ_OP_MBUF_LINEARIZE: {
		struct rte_mbuf *m;

		NEED(8);
		m = scratch_get(w, get_u64(a, 0), NULL);
		if (m == NULL) {
			rc = -ENOENT;
			break;
		}
		rc = rte_pktmbuf_linearize(m);
		break;
	}
	case FZ_OP_MBUF_CONTIGUOUS: {
		struct rte_mbuf *m;
		uint8_t v;

		NEED(8);
		m = scratch_get(w, get_u64(a, 0), NULL);
		if (m == NULL) {
			rc = -ENOENT;
			break;
		}
		v = rte_pktmbuf_is_contiguous(m) ? 1 : 0;
		op_result(run, op->opcode, 0, &v, sizeof(v));
		return;
	}
	case FZ_OP_MBUF_PREPEND:
	case FZ_OP_MBUF_APPEND:
	case FZ_OP_MBUF_ADJ:
	case FZ_OP_MBUF_TRIM: {
		struct rte_mbuf *m;
		uint16_t n;
		uint8_t ok;

		NEED(10);
		m = scratch_get(w, get_u64(a, 0), NULL);
		if (m == NULL) {
			rc = -ENOENT;
			break;
		}
		n = get_u16(a, 8);
		if (op->opcode == FZ_OP_MBUF_PREPEND)
			ok = rte_pktmbuf_prepend(m, n) != NULL;
		else if (op->opcode == FZ_OP_MBUF_APPEND)
			ok = rte_pktmbuf_append(m, n) != NULL;
		else if (op->opcode == FZ_OP_MBUF_ADJ)
			ok = rte_pktmbuf_adj(m, n) != NULL;
		else
			ok = rte_pktmbuf_trim(m, n) != 0;
		op_result(run, op->opcode, 0, &ok, sizeof(ok));
		return;
	}
	case FZ_OP_MBUF_SANITY: {
		struct rte_mbuf *m;
		char why[200];

		NEED(8);
		m = scratch_get(w, get_u64(a, 0), NULL);
		if (m == NULL) {
			rc = -ENOENT;
			break;
		}
		if (fz_mbuf_check(m, 1, why, sizeof(why)) != 0) {
			/* the reason travels as the result data */
			fz_result_op(run->res, op->opcode, (uint16_t)EINVAL, why,
				     (uint32_t)strlen(why));
			return;
		}
#ifdef RTE_LIBRTE_MBUF_DEBUG
		rte_mbuf_sanity_check(m, 1);
#endif
		break;
	}
	case FZ_OP_MBUF_DUMP: {
		struct rte_mbuf *m;
		char *text = NULL;
		size_t n = 0;
		FILE *f;

		NEED(8);
		m = scratch_get(w, get_u64(a, 0), NULL);
		if (m == NULL) {
			rc = -ENOENT;
			break;
		}
		f = open_memstream(&text, &n);
		if (f == NULL) {
			rc = -ENOMEM;
			break;
		}
		rte_pktmbuf_dump(f, m, 64);
		fclose(f);
		if (n > 1024)
			n = 1024;
		op_result(run, op->opcode, 0, text, (uint32_t)n);
		free(text);
		return;
	}
	case FZ_OP_MBUF_REALLOC:
		/* rte_pktmbuf_realloc() no longer exists in DPDK 24.11 */
		rc = -ENOTSUP;
		break;
	case FZ_OP_MBUF_CHAIN: {
		struct rte_mbuf *head;
		struct rte_mbuf *tail;
		struct rte_mbuf *seg;
		struct rte_mbuf *last;
		uint32_t tail_slot = 0;
		int in_chain = 0;

		NEED(16);
		head = scratch_get(w, get_u64(a, 0), NULL);
		tail = scratch_get(w, get_u64(a, 8), &tail_slot);
		if (head == NULL || tail == NULL) {
			rc = -ENOENT;
			break;
		}
		if (head == tail || (uint32_t)head->nb_segs + tail->nb_segs > UINT16_MAX) {
			rc = -EINVAL;
			break;
		}
		for (seg = head; seg != NULL; seg = seg->next) {
			if (seg == tail)
				in_chain = 1;
		}
		if (in_chain) {
			rc = -EINVAL; /* would make a loop */
			break;
		}
		for (last = head; last->next != NULL; last = last->next)
			;
		last->next = tail;
		head->nb_segs = (uint16_t)(head->nb_segs + tail->nb_segs);
		head->pkt_len += tail->pkt_len;
		w->scratch[tail_slot] = NULL; /* the head owns it now */
		break;
	}
	case FZ_OP_MBUF_DYNFIELD_REGISTER: {
		struct rte_mbuf_dynfield params;
		int off;

		NEED(5);
		memset(&params, 0, sizeof(params));
		snprintf(params.name, sizeof(params.name), "%.*s",
			 (int)(len - 4), (const char *)(a + 4));
		params.size = get_u32(a, 0);
		params.align = 1;
		off = rte_mbuf_dynfield_register(&params);
		if (off < 0) {
			rc = off;
			break;
		}
		{
			uint16_t o16 = (uint16_t)off;

			op_result(run, op->opcode, 0, &o16, sizeof(o16));
		}
		return;
	}
	case FZ_OP_MBUF_DYNFIELD_GET: {
		struct rte_mbuf *m;
		uint64_t v = 0;
		uint16_t off;
		uint8_t size;

		/* u64 handle; u16 off; u8 size */
		NEED(11);
		m = scratch_get(w, get_u64(a, 0), NULL);
		off = get_u16(a, 8);
		size = a[10];
		if (m == NULL) {
			rc = -ENOENT;
		} else if ((size != 1 && size != 2 && size != 4 && size != 8) ||
			   (size_t)off + size > sizeof(struct rte_mbuf)) {
			rc = -EINVAL;
		} else {
			memcpy(&v, (const uint8_t *)m + off, size);
			op_result(run, op->opcode, 0, &v, sizeof(v));
			return;
		}
		break;
	}
	case FZ_OP_MBUF_DYNFIELD_SET: {
		struct rte_mbuf *m;
		uint64_t v;
		uint16_t off;
		uint8_t size;

		/* u64 handle; u16 off; u8 size; u64 value */
		NEED(19);
		m = scratch_get(w, get_u64(a, 0), NULL);
		off = get_u16(a, 8);
		size = a[10];
		v = get_u64(a, 11);
		if (m == NULL) {
			rc = -ENOENT;
		} else if ((size != 1 && size != 2 && size != 4 && size != 8) ||
			   (size_t)off + size > sizeof(struct rte_mbuf)) {
			rc = -EINVAL;
		} else {
			memcpy((uint8_t *)m + off, &v, size);
		}
		break;
	}
	default:
		rc = -ENOTSUP;
		break;
	}

done:
	op_result(run, op->opcode, rc, NULL, 0);
}

void fz_ops_run(struct fz_worker *w, struct fz_run *run)
{
	const struct fz_case *c = run->c;
	uint16_t i;

	for (i = 0; i < c->n_ops; i++) {
		fz_heartbeat(w);
		op_one(w, run, &c->ops[i]);
	}
}

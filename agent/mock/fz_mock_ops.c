/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * The operations of a case: the control plane through the driver's dev_ops
 * and rte_flow ops (with the vendor mock standing in for the hardware), and
 * the mbuf library operations on the scratch table.
 *
 * Only the operations whose whole call tree is covered by the vendor mock's
 * __wrap_* functions are run. The others (dev_start, dev_stop, the statistics
 * that read the firmware, ...) would reach unmocked hardware code and take
 * the process down for no reason; they answer ENOTSUP. docs/MOCK_DESIGN.md
 * lists which and why.
 */
#include "fz_mock.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

static uint16_t fz_m_u16(const uint8_t *p)
{
	uint16_t v;

	memcpy(&v, p, sizeof(v));
	return v;
}

static uint32_t fz_m_u32(const uint8_t *p)
{
	uint32_t v;

	memcpy(&v, p, sizeof(v));
	return v;
}

static uint64_t fz_m_u64(const uint8_t *p)
{
	uint64_t v;

	memcpy(&v, p, sizeof(v));
	return v;
}

struct fz_m_ops {
	struct fz_mock *m;
	struct fz_result *res;
	unsigned n_err;
};

static void fz_m_op_done(struct fz_m_ops *o, const struct fz_op *op, int rc,
			 const void *data, uint32_t len)
{
	uint16_t status = 0;

	if (rc != 0)
		status = (uint16_t)(rc < 0 ? -rc : rc);
	fz_result_op(o->res, op->opcode, status, data, len);
	if (status != 0 && o->n_err++ < FZ_M_CAP_OP)
		fz_result_anomaly(o->res, FZ_ANOM_OP_ERROR, FZ_SEV_WARN,
				  "opcode %u failed: %s", op->opcode, strerror(status));
}

static void fz_m_op_unsupported(struct fz_m_ops *o, const struct fz_op *op, const char *why)
{
	fz_m_op_done(o, op, ENOTSUP, why, (uint32_t)strlen(why));
}

/* ---- rte_flow --------------------------------------------------------------- */

static size_t fz_m_item_size(uint16_t type)
{
	switch (type) {
	case RTE_FLOW_ITEM_TYPE_ETH:
		return sizeof(struct rte_flow_item_eth);
	case RTE_FLOW_ITEM_TYPE_IPV4:
		return sizeof(struct rte_flow_item_ipv4);
	case RTE_FLOW_ITEM_TYPE_IPV6:
		return sizeof(struct rte_flow_item_ipv6);
	case RTE_FLOW_ITEM_TYPE_UDP:
		return sizeof(struct rte_flow_item_udp);
	case RTE_FLOW_ITEM_TYPE_TCP:
		return sizeof(struct rte_flow_item_tcp);
	case RTE_FLOW_ITEM_TYPE_VLAN:
		return sizeof(struct rte_flow_item_vlan);
	case RTE_FLOW_ITEM_TYPE_VXLAN:
		return sizeof(struct rte_flow_item_vxlan);
	case RTE_FLOW_ITEM_TYPE_VXLAN_GPE:
		return sizeof(struct rte_flow_item_vxlan_gpe);
	case RTE_FLOW_ITEM_TYPE_GENEVE:
		return sizeof(struct rte_flow_item_geneve);
	case RTE_FLOW_ITEM_TYPE_GRE:
		return sizeof(struct rte_flow_item_gre);
	case RTE_FLOW_ITEM_TYPE_ICMP:
		return sizeof(struct rte_flow_item_icmp);
	default:
		return 0;
	}
}

static size_t fz_m_action_size(uint16_t type)
{
	switch (type) {
	case RTE_FLOW_ACTION_TYPE_QUEUE:
		return sizeof(struct rte_flow_action_queue);
	case RTE_FLOW_ACTION_TYPE_RSS:
		return sizeof(struct rte_flow_action_rss);
	case RTE_FLOW_ACTION_TYPE_MARK:
		return sizeof(struct rte_flow_action_mark);
	case RTE_FLOW_ACTION_TYPE_COUNT:
		return sizeof(struct rte_flow_action_count);
	default:
		return 0;
	}
}

struct fz_m_flow {
	struct rte_flow_attr attr;
	struct rte_flow_item items[FZ_M_MAX_FLOW_ITEMS + 1];
	struct rte_flow_action actions[FZ_M_MAX_FLOW_ACTIONS + 1];
	void *raw[2 * FZ_M_MAX_FLOW_ITEMS + FZ_M_MAX_FLOW_ACTIONS];
	uint32_t n_raw;
};

/*
 * Copy one spec / mask / conf blob into a buffer of at least the size the
 * driver will read for that type, so that a short blob cannot make the
 * driver read past what the harness allocated. A blob that is too short is
 * zero padded and reported.
 */
static void *fz_m_flow_raw(struct fz_m_ops *o, const uint8_t *data, uint32_t len,
			   size_t need, const char *what, uint32_t idx)
{
	size_t size = need ? need : FZ_M_SPEC_PAD;
	void *p;

	if (size < 8)
		size = 8;
	p = calloc(1, size);
	if (p == NULL)
		return NULL;
	if (len > 0)
		memcpy(p, data, len < size ? len : size);
	if (need != 0 && len < need && o->n_err++ < FZ_M_CAP_OP)
		fz_result_anomaly(o->res, FZ_ANOM_INTERNAL, FZ_SEV_INFO,
				  "flow %s %u: %u bytes given, the driver reads %zu; zero padded",
				  what, idx, len, need);
	return p;
}

static void fz_m_flow_free(struct fz_m_flow *f)
{
	uint32_t i;

	for (i = 0; i < f->n_raw; i++)
		free(f->raw[i]);
	f->n_raw = 0;
}

static int fz_m_flow_decode(struct fz_m_ops *o, const struct fz_op *op, struct fz_m_flow *f)
{
	struct fz_buf b;
	const struct fz_flow_hdr *h;
	uint32_t i;

	memset(f, 0, sizeof(*f));
	fz_buf_init(&b, op->args, op->arg_len);
	h = fz_buf_struct(&b, fz_flow_hdr);
	if (h == NULL)
		return -EINVAL;
	if (h->n_items > FZ_M_MAX_FLOW_ITEMS || h->n_actions > FZ_M_MAX_FLOW_ACTIONS)
		return -EINVAL;

	f->attr.group = h->group;
	f->attr.priority = h->priority;
	f->attr.ingress = h->ingress;
	f->attr.egress = h->egress;
	f->attr.transfer = h->transfer;

	for (i = 0; i < h->n_items; i++) {
		const struct fz_flow_item *wi = fz_buf_struct(&b, fz_flow_item);
		const uint8_t *spec, *mask;
		size_t need;

		if (wi == NULL)
			goto bad;
		spec = fz_buf_take(&b, wi->spec_len);
		if (wi->spec_len > 0 && spec == NULL)
			goto bad;
		mask = fz_buf_take(&b, wi->mask_len);
		if (wi->mask_len > 0 && mask == NULL)
			goto bad;
		need = fz_m_item_size(wi->type);
		f->items[i].type = wi->type;
		f->items[i].last = NULL;
		if (wi->spec_len > 0 || need != 0) {
			void *p = fz_m_flow_raw(o, spec, wi->spec_len, need,
						"item spec", i);

			f->items[i].spec = p;
			f->raw[f->n_raw++] = p;
			if (p == NULL)
				goto bad;
		}
		if (wi->mask_len > 0 || need != 0) {
			void *p = fz_m_flow_raw(o, mask, wi->mask_len, need,
						"item mask", i);

			f->items[i].mask = p;
			f->raw[f->n_raw++] = p;
			if (p == NULL)
				goto bad;
		}
	}
	for (i = 0; i < h->n_actions; i++) {
		const struct fz_flow_action *wa = fz_buf_struct(&b, fz_flow_action);
		const uint8_t *conf;
		size_t need;

		if (wa == NULL)
			goto bad;
		conf = fz_buf_take(&b, wa->conf_len);
		if (wa->conf_len > 0 && conf == NULL)
			goto bad;
		need = fz_m_action_size(wa->type);
		f->actions[i].type = wa->type;
		if (wa->conf_len > 0 || need != 0) {
			void *p = fz_m_flow_raw(o, conf, wa->conf_len, need,
						"action conf", i);

			f->actions[i].conf = p;
			f->raw[f->n_raw++] = p;
			if (p == NULL)
				goto bad;
			/* the mock has no buffers for the RSS action to point
			 * at: pointers that came out of a blob are dropped */
			if (wa->type == RTE_FLOW_ACTION_TYPE_RSS && need != 0 &&
			    wa->conf_len >= need) {
				struct rte_flow_action_rss *rss = p;

				rss->key = NULL;
				rss->queue = NULL;
			}
		}
	}

	/* the driver scans until it meets END; a blob without one would make
	 * it read past the arrays */
	if (h->n_items == 0 || f->items[h->n_items - 1].type != RTE_FLOW_ITEM_TYPE_END) {
		f->items[h->n_items].type = RTE_FLOW_ITEM_TYPE_END;
		f->items[h->n_items].spec = NULL;
		f->items[h->n_items].last = NULL;
		f->items[h->n_items].mask = NULL;
		if (o->n_err++ < FZ_M_CAP_OP)
			fz_result_anomaly(o->res, FZ_ANOM_INTERNAL, FZ_SEV_INFO,
					  "the pattern has no END item; one was appended");
	}
	if (h->n_actions == 0 || f->actions[h->n_actions - 1].type != RTE_FLOW_ACTION_TYPE_END) {
		f->actions[h->n_actions].type = RTE_FLOW_ACTION_TYPE_END;
		f->actions[h->n_actions].conf = NULL;
		if (o->n_err++ < FZ_M_CAP_OP)
			fz_result_anomaly(o->res, FZ_ANOM_INTERNAL, FZ_SEV_INFO,
					  "the action list has no END action; one was appended");
	}
	return 0;

bad:
	fz_m_flow_free(f);
	return -EINVAL;
}

static int fz_m_flow_err(const struct rte_flow_error *err, char *text, size_t cap)
{
	if (err->message != NULL)
		snprintf(text, cap, "%s", err->message);
	else
		snprintf(text, cap, "type %d", (int)err->type);
	return EINVAL;
}

static void fz_m_op_flow(struct fz_m_ops *o, const struct fz_op *op)
{
	struct fz_mock *m = o->m;
	struct rte_eth_dev *dev = fz_m_dev(m);
	struct rte_flow_error err;
	struct fz_m_flow f;
	char text[256];
	uint64_t handle = 0;
	uint32_t i;
	int rc = 0;

	memset(&err, 0, sizeof(err));
	text[0] = '\0';

	switch (op->opcode) {
	case FZ_OP_FLOW_VALIDATE:
	case FZ_OP_FLOW_CREATE:
		rc = fz_m_flow_decode(o, op, &f);
		if (rc != 0) {
			fz_m_op_done(o, op, rc, "malformed flow blob", 19);
			return;
		}
		if (op->opcode == FZ_OP_FLOW_VALIDATE) {
			rc = hinic3_flow_ops.validate(dev, &f.attr, f.items, f.actions, &err);
			if (rc != 0)
				fz_m_flow_err(&err, text, sizeof(text));
			fz_m_op_done(o, op, rc, text, (uint32_t)strlen(text));
		} else {
			struct rte_flow *flow = hinic3_flow_ops.create(dev, &f.attr,
								       f.items, f.actions, &err);

			if (flow == NULL) {
				fz_m_flow_err(&err, text, sizeof(text));
				fz_m_op_done(o, op, EINVAL, text, (uint32_t)strlen(text));
			} else {
				for (i = 0; i < FZ_M_MAX_FLOWS; i++) {
					if (m->flows[i] == NULL) {
						m->flows[i] = flow;
						handle = i;
						break;
					}
				}
				if (i == FZ_M_MAX_FLOWS) {
					(void)hinic3_flow_ops.destroy(dev, flow, &err);
					fz_m_op_done(o, op, ENOSPC, "too many flows", 14);
				} else {
					fz_m_op_done(o, op, 0, &handle, sizeof(handle));
				}
			}
		}
		fz_m_flow_free(&f);
		return;

	case FZ_OP_FLOW_DESTROY:
	case FZ_OP_FLOW_QUERY:
		if (op->arg_len < sizeof(uint64_t) + (op->opcode == FZ_OP_FLOW_QUERY ?
						      sizeof(uint32_t) : 0)) {
			fz_m_op_done(o, op, EINVAL, NULL, 0);
			return;
		}
		handle = fz_m_u64(op->args);
		if (handle >= FZ_M_MAX_FLOWS || m->flows[handle] == NULL) {
			fz_m_op_done(o, op, EINVAL, "no such flow", 12);
			return;
		}
		if (op->opcode == FZ_OP_FLOW_DESTROY) {
			rc = hinic3_flow_ops.destroy(dev, m->flows[handle], &err);
			if (rc == 0)
				m->flows[handle] = NULL;
		} else {
			struct rte_flow_action act;
			uint8_t data[64];

			memset(&act, 0, sizeof(act));
			memset(data, 0, sizeof(data));
			act.type = fz_m_u32(op->args + sizeof(uint64_t));
			rc = hinic3_flow_ops.query(dev, m->flows[handle], &act, data, &err);
			if (rc == 0) {
				fz_m_op_done(o, op, 0, data, sizeof(data));
				return;
			}
		}
		if (rc != 0)
			fz_m_flow_err(&err, text, sizeof(text));
		fz_m_op_done(o, op, rc, text, (uint32_t)strlen(text));
		return;

	case FZ_OP_FLOW_FLUSH:
		rc = hinic3_flow_ops.flush(dev, &err);
		if (rc == 0) {
			for (i = 0; i < FZ_M_MAX_FLOWS; i++)
				m->flows[i] = NULL;
		} else {
			fz_m_flow_err(&err, text, sizeof(text));
		}
		fz_m_op_done(o, op, rc, text, (uint32_t)strlen(text));
		return;

	default:
		fz_m_op_unsupported(o, op, "not a flow opcode");
		return;
	}
}

void fz_m_flows_release(struct fz_mock *m)
{
	struct rte_eth_dev *dev = fz_m_dev(m);
	struct rte_flow_error err;
	uint32_t i;

	for (i = 0; i < FZ_M_MAX_FLOWS; i++) {
		if (m->flows[i] == NULL)
			continue;
		memset(&err, 0, sizeof(err));
		(void)hinic3_flow_ops.destroy(dev, m->flows[i], &err);
		m->flows[i] = NULL;
	}
}

/* ---- mbuf library ----------------------------------------------------------- */

static void fz_m_scratch_forget(struct fz_mock *m, const struct rte_mbuf *chain)
{
	const struct rte_mbuf *seg = chain;
	uint32_t i, n = 0;

	while (seg != NULL && n < 65536u) {
		for (i = 0; i < FZ_M_MAX_SCRATCH; i++) {
			if (m->scratch[i] == seg)
				m->scratch[i] = NULL;
		}
		seg = seg->next;
		n++;
	}
}

static struct rte_mbuf *fz_m_scratch_need(struct fz_m_ops *o, const struct fz_op *op,
					  uint64_t handle)
{
	struct rte_mbuf *mb = handle < FZ_M_MAX_SCRATCH ? o->m->scratch[handle] : NULL;

	if (mb == NULL)
		fz_m_op_done(o, op, EINVAL, "no such mbuf handle", 19);
	return mb;
}

static void fz_m_op_mbuf(struct fz_m_ops *o, const struct fz_op *op)
{
	struct fz_mock *m = o->m;
	struct rte_mbuf *mb, *other;
	uint64_t handle, first = 0, value = 0;
	uint32_t n, i;
	uint16_t len16, off16;
	uint8_t size8, ok = 0;
	int rc = 0;

	switch (op->opcode) {
	case FZ_OP_MBUF_ALLOC:
		if (op->arg_len < sizeof(uint32_t)) {
			rc = EINVAL;
			break;
		}
		{
			uint32_t want = fz_m_u32(op->args);
			uint32_t made = 0;

			if (want == 0 || want > FZ_M_MAX_SCRATCH) {
				rc = EINVAL;
				break;
			}
			for (i = 0; i < FZ_M_MAX_SCRATCH && made < want; i++) {
				if (m->scratch[i] != NULL)
					continue;
				mb = rte_pktmbuf_alloc(m->mp);
				if (mb == NULL) {
					rc = ENOMEM;
					break;
				}
				m->scratch[i] = mb;
				m->scratch_last = (int)i;
				if (made == 0)
					first = i;
				made++;
			}
			if (rc == 0 && made != want)
				rc = ENOSPC;
		}
		if (rc == 0)
			fz_m_op_done(o, op, 0, &first, sizeof(first));
		else
			fz_m_op_done(o, op, rc, NULL, 0);
		return;

	case FZ_OP_MBUF_CLONE:
		if (op->arg_len < sizeof(uint64_t) + sizeof(uint32_t)) {
			rc = EINVAL;
			break;
		}
		mb = fz_m_scratch_need(o, op, fz_m_u64(op->args));
		if (mb == NULL)
			return;
		n = fz_m_u32(op->args + sizeof(uint64_t));
		if (n == 0 || n > FZ_M_MAX_SCRATCH) {
			rc = EINVAL;
			break;
		}
		{
			uint32_t made = 0;

			for (i = 0; i < FZ_M_MAX_SCRATCH && made < n; i++) {
				struct rte_mbuf *cl;

				if (m->scratch[i] != NULL)
					continue;
				cl = rte_pktmbuf_clone(mb, m->mp);
				if (cl == NULL) {
					rc = ENOMEM;
					break;
				}
				m->scratch[i] = cl;
				m->scratch_last = (int)i;
				if (made == 0)
					first = i;
				made++;
			}
			if (rc == 0 && made != n)
				rc = ENOSPC;
		}
		if (rc == 0)
			fz_m_op_done(o, op, 0, &first, sizeof(first));
		else
			fz_m_op_done(o, op, rc, NULL, 0);
		return;

	case FZ_OP_MBUF_ATTACH:
		if (op->arg_len < 2 * sizeof(uint64_t)) {
			rc = EINVAL;
			break;
		}
		mb = fz_m_scratch_need(o, op, fz_m_u64(op->args));
		if (mb == NULL)
			return;
		other = fz_m_scratch_need(o, op, fz_m_u64(op->args + sizeof(uint64_t)));
		if (other == NULL)
			return;
		rte_pktmbuf_attach(mb, other);
		break;

	case FZ_OP_MBUF_ATTACH_EXTBUF:
		if (op->arg_len < sizeof(uint64_t) + sizeof(uint32_t)) {
			rc = EINVAL;
			break;
		}
		mb = fz_m_scratch_need(o, op, fz_m_u64(op->args));
		if (mb == NULL)
			return;
		{
			struct fz_m_extbuf *ext = fz_m_extbuf_alloc(m,
					fz_m_u32(op->args + sizeof(uint64_t)));

			if (ext == NULL) {
				rc = ENOMEM;
				break;
			}
			rte_pktmbuf_attach_extbuf(mb, ext->addr,
						  rte_mem_virt2iova(ext->addr),
						  (uint16_t)ext->size, ext->shinfo);
		}
		break;

	case FZ_OP_MBUF_FREE:
	case FZ_OP_MBUF_FREE_SEG:
		if (op->arg_len < sizeof(uint64_t)) {
			rc = EINVAL;
			break;
		}
		handle = fz_m_u64(op->args);
		mb = fz_m_scratch_need(o, op, handle);
		if (mb == NULL)
			return;
		fz_m_scratch_forget(m, mb);
		if (op->opcode == FZ_OP_MBUF_FREE)
			rte_pktmbuf_free(mb);
		else
			rte_pktmbuf_free_seg(mb);
		break;

	case FZ_OP_MBUF_READ:
		if (op->arg_len < sizeof(uint64_t) + 2 * sizeof(uint32_t)) {
			rc = EINVAL;
			break;
		}
		mb = fz_m_scratch_need(o, op, fz_m_u64(op->args));
		if (mb == NULL)
			return;
		{
			uint32_t off = fz_m_u32(op->args + sizeof(uint64_t));
			uint32_t len = fz_m_u32(op->args + sizeof(uint64_t) + sizeof(uint32_t));
			uint8_t buf[FZ_M_MAX_OP_DATA];
			const uint8_t *p;

			if (len > sizeof(buf)) {
				rc = EINVAL;
				break;
			}
			p = rte_pktmbuf_read(mb, off, len, buf);
			if (p == NULL) {
				fz_m_op_done(o, op, EFAULT, NULL, 0);
				return;
			}
			fz_m_op_done(o, op, 0, p, len);
			return;
		}

	case FZ_OP_MBUF_COPY:
		if (op->arg_len < sizeof(uint64_t)) {
			rc = EINVAL;
			break;
		}
		mb = fz_m_scratch_need(o, op, fz_m_u64(op->args));
		if (mb == NULL)
			return;
		other = rte_pktmbuf_copy(mb, m->mp, 0, UINT32_MAX);
		if (other == NULL) {
			rc = ENOMEM;
			break;
		}
		handle = fz_m_scratch_put(m, other);
		if (handle == UINT64_MAX) {
			rte_pktmbuf_free(other);
			rc = ENOSPC;
			break;
		}
		fz_m_op_done(o, op, 0, &handle, sizeof(handle));
		return;

	case FZ_OP_MBUF_LINEARIZE:
		if (op->arg_len < sizeof(uint64_t)) {
			rc = EINVAL;
			break;
		}
		mb = fz_m_scratch_need(o, op, fz_m_u64(op->args));
		if (mb == NULL)
			return;
		rc = rte_pktmbuf_linearize(mb);
		break;

	case FZ_OP_MBUF_CONTIGUOUS:
		if (op->arg_len < sizeof(uint64_t)) {
			rc = EINVAL;
			break;
		}
		mb = fz_m_scratch_need(o, op, fz_m_u64(op->args));
		if (mb == NULL)
			return;
		ok = rte_pktmbuf_is_contiguous(mb) ? 1 : 0;
		fz_m_op_done(o, op, 0, &ok, sizeof(ok));
		return;

	case FZ_OP_MBUF_PREPEND:
	case FZ_OP_MBUF_APPEND:
	case FZ_OP_MBUF_ADJ:
	case FZ_OP_MBUF_TRIM:
		if (op->arg_len < sizeof(uint64_t) + sizeof(uint16_t)) {
			rc = EINVAL;
			break;
		}
		mb = fz_m_scratch_need(o, op, fz_m_u64(op->args));
		if (mb == NULL)
			return;
		len16 = fz_m_u16(op->args + sizeof(uint64_t));
		switch (op->opcode) {
		case FZ_OP_MBUF_PREPEND:
			ok = rte_pktmbuf_prepend(mb, len16) != NULL;
			break;
		case FZ_OP_MBUF_APPEND:
			/* the opcode carries no bytes: rte_pktmbuf_append()
			 * extends the segment by len bytes of whatever the
			 * buffer holds */
			ok = rte_pktmbuf_append(mb, len16) != NULL;
			break;
		case FZ_OP_MBUF_ADJ:
			ok = rte_pktmbuf_adj(mb, len16) != NULL;
			break;
		default:
			ok = rte_pktmbuf_trim(mb, len16) != 0;
			break;
		}
		fz_m_op_done(o, op, 0, &ok, sizeof(ok));
		return;

	case FZ_OP_MBUF_SANITY:
		if (op->arg_len < sizeof(uint64_t)) {
			rc = EINVAL;
			break;
		}
		mb = fz_m_scratch_need(o, op, fz_m_u64(op->args));
		if (mb == NULL)
			return;
		{
			char why[200];

			if (fz_m_mbuf_check(mb, 1, why, sizeof(why)) != 0)
				fz_m_op_done(o, op, 0, why, (uint32_t)strlen(why));
			else
				fz_m_op_done(o, op, 0, NULL, 0);
			return;
		}

	case FZ_OP_MBUF_DUMP:
		if (op->arg_len < sizeof(uint64_t)) {
			rc = EINVAL;
			break;
		}
		mb = fz_m_scratch_need(o, op, fz_m_u64(op->args));
		if (mb == NULL)
			return;
		{
			char *buf = NULL;
			size_t len = 0;
			FILE *fp = open_memstream(&buf, &len);

			if (fp == NULL) {
				rc = ENOMEM;
				break;
			}
			rte_pktmbuf_dump(fp, mb, UINT_MAX);
			fclose(fp);
			if (len > FZ_M_MAX_OP_DATA)
				len = FZ_M_MAX_OP_DATA;
			fz_m_op_done(o, op, 0, buf, (uint32_t)len);
			free(buf);
			return;
		}

	case FZ_OP_MBUF_CHAIN:
		if (op->arg_len < 2 * sizeof(uint64_t)) {
			rc = EINVAL;
			break;
		}
		mb = fz_m_scratch_need(o, op, fz_m_u64(op->args));
		if (mb == NULL)
			return;
		other = fz_m_scratch_need(o, op, fz_m_u64(op->args + sizeof(uint64_t)));
		if (other == NULL)
			return;
		if (other == mb) {
			rc = EINVAL;
			break;
		}
		rte_pktmbuf_chain(mb, other);
		fz_m_scratch_forget(m, other);
		break;

	case FZ_OP_MBUF_DYNFIELD_REGISTER:
		if (op->arg_len < sizeof(uint32_t) + 1) {
			rc = EINVAL;
			break;
		}
		{
			struct rte_mbuf_dynfield d;
			uint32_t size = fz_m_u32(op->args);
			uint32_t nlen = op->arg_len - sizeof(uint32_t);
			int off;

			memset(&d, 0, sizeof(d));
			if (nlen >= sizeof(d.name))
				nlen = sizeof(d.name) - 1;
			memcpy(d.name, op->args + sizeof(uint32_t), nlen);
			d.name[nlen] = '\0';
			d.size = size;
			d.align = size >= 8 ? 8 : (size >= 4 ? 4 : (size >= 2 ? 2 : 1));
			off = rte_mbuf_dynfield_register(&d);
			if (off < 0) {
				rc = EINVAL;
				break;
			}
			off16 = (uint16_t)off;
			fz_m_op_done(o, op, 0, &off16, sizeof(off16));
			return;
		}

	case FZ_OP_MBUF_DYNFIELD_GET:
	case FZ_OP_MBUF_DYNFIELD_SET:
		if (op->arg_len < sizeof(uint16_t) + sizeof(uint8_t) +
		    (op->opcode == FZ_OP_MBUF_DYNFIELD_SET ? sizeof(uint64_t) : 0)) {
			rc = EINVAL;
			break;
		}
		if (m->scratch_last < 0 || m->scratch[m->scratch_last] == NULL) {
			fz_m_op_done(o, op, EINVAL, "no scratch mbuf", 15);
			return;
		}
		mb = m->scratch[m->scratch_last];
		off16 = fz_m_u16(op->args);
		size8 = op->args[sizeof(uint16_t)];
		if ((size8 != 1 && size8 != 2 && size8 != 4 && size8 != 8) ||
		    (size_t)off16 + size8 > sizeof(struct rte_mbuf)) {
			rc = EINVAL;
			break;
		}
		if (op->opcode == FZ_OP_MBUF_DYNFIELD_GET) {
			memcpy(&value, (uint8_t *)mb + off16, size8);
			fz_m_op_done(o, op, 0, &value, sizeof(value));
			return;
		}
		value = fz_m_u64(op->args + sizeof(uint16_t) + sizeof(uint8_t));
		memcpy((uint8_t *)mb + off16, &value, size8);
		break;

	default:
		fz_m_op_unsupported(o, op, "not an mbuf opcode");
		return;
	}
	fz_m_op_done(o, op, rc, NULL, 0);
}

/* ---- the control plane ------------------------------------------------------ */

static void fz_m_op_dev(struct fz_m_ops *o, const struct fz_op *op)
{
	struct fz_mock *m = o->m;
	struct rte_eth_dev *dev = fz_m_dev(m);
	char text[256];
	int rc = 0;

	switch (op->opcode) {
	case FZ_OP_NOP:
		break;

	case FZ_OP_DEV_RESET:
		rc = hinic3_pmd_ops.dev_reset(dev);
		break;

	case FZ_OP_MTU_SET:
		if (op->arg_len < sizeof(uint32_t)) {
			rc = EINVAL;
			break;
		}
		{
			uint32_t mtu = fz_m_u32(op->args);

			rc = hinic3_pmd_ops.mtu_set(dev, (uint16_t)mtu);
			if (rc == 0) {
				m->data.mtu = (uint16_t)mtu;
				m->nic.mtu_size = (uint16_t)mtu;
			}
		}
		break;

	case FZ_OP_MAC_SET:
	case FZ_OP_MAC_ADD:
	case FZ_OP_MAC_REMOVE:
		if (op->arg_len < RTE_ETHER_ADDR_LEN +
		    (op->opcode == FZ_OP_MAC_ADD ? sizeof(uint32_t) : 0)) {
			rc = EINVAL;
			break;
		}
		{
			struct rte_ether_addr addr;
			uint32_t i;

			memcpy(addr.addr_bytes, op->args, RTE_ETHER_ADDR_LEN);
			if (op->opcode == FZ_OP_MAC_SET) {
				rc = hinic3_pmd_ops.mac_addr_set(dev, &addr);
				if (rc == 0) {
					m->data.mac_addrs[0] = addr;
					m->nic.default_addr = addr;
				}
			} else if (op->opcode == FZ_OP_MAC_ADD) {
				uint32_t pool = fz_m_u32(op->args + RTE_ETHER_ADDR_LEN);
				uint32_t index = pool == UINT32_MAX ?
						 HINIC3_MAX_UC_MAC_ADDRS - 1 : pool;

				if (index >= HINIC3_MAX_UC_MAC_ADDRS) {
					rc = EINVAL;
					break;
				}
				rc = hinic3_pmd_ops.mac_addr_add(dev, &addr, index, 0);
				if (rc == 0)
					m->data.mac_addrs[index] = addr;
			} else {
				int found = -1;

				for (i = 0; i < HINIC3_MAX_UC_MAC_ADDRS; i++) {
					if (rte_is_same_ether_addr(&addr, &m->data.mac_addrs[i])) {
						found = (int)i;
						break;
					}
				}
				/* the default address stays, like rte_eth_dev_mac_addr_remove() */
				if (found <= 0) {
					rc = EINVAL;
					break;
				}
				hinic3_pmd_ops.mac_addr_remove(dev, (uint32_t)found);
				memset(&m->data.mac_addrs[found], 0, RTE_ETHER_ADDR_LEN);
			}
		}
		break;

	case FZ_OP_VLAN_FILTER_SET:
		if (op->arg_len < sizeof(uint16_t) + sizeof(uint8_t)) {
			rc = EINVAL;
			break;
		}
		rc = hinic3_pmd_ops.vlan_filter_set(dev, fz_m_u16(op->args),
						    op->args[sizeof(uint16_t)]);
		break;

	case FZ_OP_VLAN_OFFLOAD_SET:
		if (op->arg_len < sizeof(uint16_t)) {
			rc = EINVAL;
			break;
		}
		rc = hinic3_pmd_ops.vlan_offload_set(dev, (int)fz_m_u16(op->args));
		break;

	case FZ_OP_RSS_RETA_UPDATE:
		if (op->arg_len < sizeof(uint16_t)) {
			rc = EINVAL;
			break;
		}
		{
			struct rte_eth_rss_reta_entry64 reta[HINIC3_RSS_INDIR_SIZE /
							      RTE_ETH_RETA_GROUP_SIZE];
			uint16_t size = fz_m_u16(op->args);
			uint16_t i;

			if (size == 0 || size > HINIC3_RSS_INDIR_SIZE ||
			    op->arg_len < (uint32_t)size * sizeof(uint16_t) + sizeof(uint16_t)) {
				rc = EINVAL;
				break;
			}
			memset(reta, 0, sizeof(reta));
			for (i = 0; i < size; i++) {
				uint16_t idx = i / RTE_ETH_RETA_GROUP_SIZE;
				uint16_t shift = i % RTE_ETH_RETA_GROUP_SIZE;

				reta[idx].mask |= 1ULL << shift;
				reta[idx].reta[shift] =
					fz_m_u16(op->args + sizeof(uint16_t) +
						 (size_t)i * sizeof(uint16_t));
			}
			rc = hinic3_pmd_ops.reta_update(dev, reta, size);
		}
		break;

	case FZ_OP_RSS_HASH_UPDATE:
		if (op->arg_len < sizeof(uint64_t)) {
			rc = EINVAL;
			break;
		}
		{
			struct rte_eth_rss_conf conf;

			memset(&conf, 0, sizeof(conf));
			conf.rss_hf = fz_m_u64(op->args);
			rc = hinic3_pmd_ops.rss_hash_update(dev, &conf);
		}
		break;

	case FZ_OP_READ_CLOCK:
		{
			uint64_t now = fz_mono_ns();

			fz_m_op_done(o, op, 0, &now, sizeof(now));
			return;
		}

	case FZ_OP_RX_BURST_MODE_GET:
	case FZ_OP_TX_BURST_MODE_GET:
		{
			const char *name;

			if (op->opcode == FZ_OP_RX_BURST_MODE_GET) {
				name = m->form == FZ_M_FORM_COMPACT ?
					       "hinic3_recv_pkts_compact_cqe" :
				       (m->form == FZ_M_FORM_SEP_COMPACT ?
					       "hinic3_recv_pkts_sep_compact_cqe" :
					       "hinic3_recv_pkts");
			} else {
				name = m->compact_task ? "hinic3_xmit_pkts_compact_task" :
							 "hinic3_xmit_pkts";
			}
			fz_m_op_done(o, op, 0, name, (uint32_t)strlen(name));
			return;
		}

	case FZ_OP_STATS_GET:
		snprintf(text, sizeof(text),
			 "form=%s txq0: packets=%llu bytes=%llu offload_errors=%llu sge_len0=%llu mbuf_null=%llu; rxq0: packets=%llu csum_errors=%llu other_errors=%llu",
			 fz_m_form_name(m),
			 (unsigned long long)m->txq.q.txq_stats.packets,
			 (unsigned long long)m->txq.q.txq_stats.bytes,
			 (unsigned long long)m->txq.q.txq_stats.off_errs,
			 (unsigned long long)m->txq.q.txq_stats.sge_len0,
			 (unsigned long long)m->txq.q.txq_stats.mbuf_null,
			 (unsigned long long)m->rxq.q.rxq_stats.packets,
			 (unsigned long long)m->rxq.q.rxq_stats.csum_errors,
			 (unsigned long long)m->rxq.q.rxq_stats.other_errors);
		fz_m_op_done(o, op, 0, text, (uint32_t)strlen(text));
		return;

	case FZ_OP_LINK_GET:
		{
			uint8_t link[9];
			uint32_t speed = 25000;

			memset(link, 0, sizeof(link));
			link[0] = 1;               /* up */
			memcpy(link + 1, &speed, sizeof(speed));
			link[5] = 1;               /* full duplex */
			fz_m_op_done(o, op, 0, link, sizeof(link));
			return;
		}

	case FZ_OP_QUEUE_STATE:
		if (op->arg_len < sizeof(uint8_t) + sizeof(uint16_t)) {
			rc = EINVAL;
			break;
		}
		{
			uint8_t dir = op->args[0];
			uint16_t queue = fz_m_u16(op->args + 1);
			uint8_t off = (queue != 0 || dir > 1) ? 1 : 0;

			fz_m_op_done(o, op, 0, &off, sizeof(off));
			return;
		}

	case FZ_OP_DEV_START:
		fz_m_op_unsupported(o, op, "dev_start reaches unmocked hardware");
		return;
	case FZ_OP_DEV_STOP:
		fz_m_op_unsupported(o, op, "dev_stop reaches unmocked hardware");
		return;
	case FZ_OP_VLAN_TPID_SET:
		fz_m_op_unsupported(o, op, "no vlan_tpid_set in the driver");
		return;
	case FZ_OP_UDP_TUNNEL_PORT_ADD:
	case FZ_OP_UDP_TUNNEL_PORT_DEL:
		fz_m_op_unsupported(o, op, "no UDP tunnel port ops in the driver");
		return;
	case FZ_OP_PRIORITY_FLOW_CTRL_SET:
		fz_m_op_unsupported(o, op, "priority flow control reads the firmware");
		return;
	case FZ_OP_EEPROM_READ:
	case FZ_OP_EEPROM_WRITE:
		fz_m_op_unsupported(o, op, "no EEPROM ops in the driver");
		return;
	case FZ_OP_HARDWARE_RESET:
		fz_m_op_unsupported(o, op, "the driver has no reset hook");
		return;
	case FZ_OP_MBUF_REALLOC:
		fz_m_op_unsupported(o, op, "DPDK 24.11 has no rte_pktmbuf_realloc()");
		return;

	default:
		fz_m_op_unsupported(o, op, "unknown opcode");
		return;
	}
	fz_m_op_done(o, op, rc, NULL, 0);
}

void fz_m_ops_run(struct fz_mock *m, const struct fz_case *c, struct fz_result *res)
{
	struct fz_m_ops o = { .m = m, .res = res, .n_err = 0 };
	uint16_t i;

	for (i = 0; i < c->n_ops; i++) {
		const struct fz_op *op = &c->ops[i];

		if (op->opcode >= FZ_OP_MBUF_ALLOC)
			fz_m_op_mbuf(&o, op);
		else if (op->opcode >= FZ_OP_FLOW_VALIDATE && op->opcode <= FZ_OP_FLOW_QUERY)
			fz_m_op_flow(&o, op);
		else
			fz_m_op_dev(&o, op);
		fz_m_heartbeat(m);
	}
}

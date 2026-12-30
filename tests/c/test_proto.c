/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Cross-check of the C case codec against the Python one.
 *
 *   test_proto dump <batch.bin>   parse a batch written by the console and
 *                                 print a canonical dump
 *   test_proto result             build a case result and print it as hex
 *   test_proto hello              build a HELLO_ACK body and print it as hex
 *   test_proto tag                tag write / find round trip
 *   test_proto fuzz <batch.bin>   feed truncated and corrupted batches to the
 *                                 parser; it must reject them without crashing
 *
 * scripts/devcheck.py drives this and compares the output with Python.
 * No DPDK, no POSIX: builds and runs on the development host.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fz_case.h"

static void print_hex(const void *data, size_t len)
{
	const uint8_t *p = data;
	size_t i;

	for (i = 0; i < len; i++)
		printf("%02x", p[i]);
}

static uint8_t *read_file(const char *path, size_t *len)
{
	FILE *f = fopen(path, "rb");
	uint8_t *buf;
	long size;

	if (f == NULL)
		return NULL;
	if (fseek(f, 0, SEEK_END) != 0 || (size = ftell(f)) < 0) {
		fclose(f);
		return NULL;
	}
	rewind(f);
	buf = malloc((size_t)size ? (size_t)size : 1);
	if (buf == NULL || fread(buf, 1, (size_t)size, f) != (size_t)size) {
		free(buf);
		fclose(f);
		return NULL;
	}
	fclose(f);
	*len = (size_t)size;
	return buf;
}

static void dump_case(const struct fz_case *c)
{
	const struct fz_port_cfg *g = &c->cfg;
	uint16_t i;
	uint8_t j;

	printf("case %llu role=%u flags=%x timeout=%u expect=%u tag=%llu,%llu "
	       "txflags=%x tx=%u,%u,%u,%u nops=%u npkts=%u nhw=%u hwflags=%x\n",
	       (unsigned long long)c->case_id, c->role, c->flags, c->timeout_us,
	       c->expect_pkts, (unsigned long long)c->tag_lo,
	       (unsigned long long)c->tag_hi, c->tx_flags, c->tx.queue,
	       c->tx.cycles, c->tx.gap_us, c->tx.drain_us, c->n_ops, c->n_pkts,
	       c->n_hw, c->hw_flags);
	printf(" cfg %u %u %llx %llx %u %u %u %u %u %u %u %u %u %u %u %u %x %u\n",
	       g->flags, g->mtu, (unsigned long long)g->rx_offloads,
	       (unsigned long long)g->tx_offloads, g->nb_rx_q, g->nb_tx_q,
	       g->nb_rx_desc, g->nb_tx_desc, g->rx_free_thresh, g->tx_free_thresh,
	       g->tx_rs_thresh, g->lpbk_mode, g->adv_flags, g->pvid,
	       g->inner_vlan_tpid, g->rx_drop_en, g->rss_hf, g->max_lro_pkt_size);
	for (i = 0; i < c->n_ops; i++) {
		const struct fz_op *op = &c->ops[i];

		printf(" op %u %u %u %u %08x\n", i, op->opcode, op->flags,
		       op->arg_len, fz_fnv1a32(op->args, op->arg_len, FZ_FNV1A32_INIT));
	}
	for (i = 0; i < c->n_pkts; i++) {
		const struct fz_pkt *p = &c->pkts[i];
		const struct fz_mbuf_meta *m = &p->meta;

		printf(" pkt %u topo=%u flags=%x repeat=%u tag=%u clones=%u mask=%llx "
		       "ol=%llx l2=%u l3=%u l4=%u tso=%u ol2=%u ol3=%u vlan=%u "
		       "vlano=%u ptype=%x rss=%x fdir=%x,%x ts=%llx ud=%llx,%llx "
		       "pktlen=%u datalen=%u nbsegs=%u refcnt=%u port=%u priv=%u "
		       "dataoff=%u buflen=%u ndyn=%u\n",
		       i, p->topology, p->flags, p->repeat, p->tag_off,
		       p->clone_count, (unsigned long long)m->set_mask,
		       (unsigned long long)m->ol_flags, m->l2_len, m->l3_len,
		       m->l4_len, m->tso_segsz, m->outer_l2_len, m->outer_l3_len,
		       m->vlan_tci, m->vlan_tci_outer, m->packet_type, m->rss,
		       m->fdir_lo, m->fdir_hi, (unsigned long long)m->timestamp,
		       (unsigned long long)m->userdata,
		       (unsigned long long)m->userdata2, m->pkt_len, m->data_len,
		       m->nb_segs, m->refcnt, m->port, m->priv_size, m->data_off,
		       m->buf_len, p->n_dyn);
		for (j = 0; j < p->n_dyn; j++)
			printf(" dyn %u %u %u %llx\n", j, p->dyn[j].off,
			       p->dyn[j].size,
			       (unsigned long long)p->dyn[j].value);
		for (j = 0; j < p->n_segs; j++) {
			const struct fz_seg *s = &p->segs[j];

			printf(" seg %u kind=%u flags=%u off=%u buf=%u dlen=%u len=%u "
			       "fnv=%08x\n", j, s->kind, s->flags, s->data_off,
			       s->buf_len, s->data_len, s->len,
			       fz_fnv1a32(s->data, s->len, FZ_FNV1A32_INIT));
		}
	}
	for (i = 0; i < c->n_hw; i++) {
		const struct fz_hw *h = &c->hw[i];

		printf(" hw %u kind=%u flags=%u len=%u fnv=%08x\n", i, h->kind,
		       h->flags, h->len, fz_fnv1a32(h->data, h->len, FZ_FNV1A32_INIT));
	}
}

static int cmd_dump(const char *path)
{
	struct fz_batch batch;
	uint8_t *data;
	size_t len;
	uint32_t i;

	data = read_file(path, &len);
	if (data == NULL) {
		fprintf(stderr, "cannot read %s\n", path);
		return 1;
	}
	if (fz_batch_parse(data, len, &batch) < 0) {
		fprintf(stderr, "batch rejected by the parser\n");
		free(data);
		return 1;
	}
	printf("batch %u\n", batch.n_cases);
	for (i = 0; i < batch.n_cases; i++)
		dump_case(&batch.cases[i]);
	fz_batch_free(&batch);
	free(data);
	return 0;
}

static int cmd_result(void)
{
	struct fz_result r;
	struct fz_wbuf out;
	struct fz_rx_snap snap;
	struct fz_rx_seg segs[2];
	static const uint8_t payload[] = { 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02 };
	static const uint32_t ids[] = { 10, 20, 30 };
	uint64_t handle = 0xdeadbeefcafebabeull;
	int rc;

	fz_result_init(&r, 0x1122334455667788ull);
	r.hdr.status = FZ_ST_ANOMALY;
	r.hdr.flags = FZ_RES_F_RECONFIGURED;
	r.hdr.elapsed_us = 1234;
	r.hdr.tx_sent = 3;
	r.hdr.tx_not_sent = 1;
	r.hdr.tx_freed = 3;
	r.hdr.rx_count = 2;
	fz_result_op(&r, FZ_OP_FLOW_CREATE, 0, &handle, sizeof(handle));
	fz_result_op(&r, FZ_OP_MTU_SET, 22, NULL, 0);
	fz_result_anomaly(&r, FZ_ANOM_CANARY, FZ_SEV_ERROR,
			  "tailroom canary at %u: expected %02x found %02x",
			  2040u, 0xa5, 0x00);
	fz_result_xstat(&r, 7, -3);
	fz_result_cov(&r, ids, 3);

	memset(&snap, 0, sizeof(snap));
	snap.meta.set_mask = FZ_M_ALL;
	snap.meta.ol_flags = 0x8000000000000000ull;
	snap.meta.l2_len = 14;
	snap.meta.l3_len = 20;
	snap.meta.l4_len = 8;
	snap.meta.pkt_len = 60;
	snap.meta.data_len = 60;
	snap.meta.nb_segs = 1;
	snap.meta.refcnt = 1;
	snap.meta.port = 0;
	snap.meta.buf_len = 2048;
	snap.tag_case = 0x1122334455667788ull;
	snap.rx_ns = 1700000000123456789ull;
	snap.tag_seq = 2;
	snap.payload_len = sizeof(payload);
	snap.payload_hash = fz_fnv1a32(payload, sizeof(payload), FZ_FNV1A32_INIT);
	snap.n_segs = 1;
	snap.tag_off = 42;
	snap.flags = FZ_RX_F_TAG_OK;
	snap.queue = 1;
	segs[0].data_off = 128;
	segs[0].data_len = 60;
	segs[0].buf_len = 2048;
	segs[0].reserved = 0;
	(void)segs[1];
	fz_result_rx(&r, &snap, segs, payload);

	fz_wbuf_init(&out);
	rc = fz_result_encode(&r, &out);
	if (rc != 0) {
		fprintf(stderr, "encode failed\n");
		return 1;
	}
	print_hex(out.data, out.len);
	printf("\n");
	fz_wbuf_free(&out);
	fz_result_free(&r);
	return 0;
}

static int cmd_hello(void)
{
	struct fz_worker_info info;
	struct fz_kv_u64 flags[2];
	struct fz_xstat_name xstats[2];
	struct fz_wbuf out;
	int rc;

	memset(&info, 0, sizeof(info));
	info.dpdk_version = 0x18110700u;
	info.build_flags = FZ_BUILD_ASAN | FZ_BUILD_COV;
	info.flags = FZ_WF_HAS_COV | FZ_WF_HAS_CANARY | FZ_WF_HAS_FLOW;
	info.cov_map_size = FZ_COV_MAP_SIZE;
	info.max_rx_queues = 8;
	info.max_tx_queues = 8;
	info.min_rx_desc = 128;
	info.max_rx_desc = 16384;
	info.min_tx_desc = 128;
	info.max_tx_desc = 16384;
	info.min_mtu = 256;
	info.max_mtu = 9600;
	info.max_lro_pkt_size = 65536;
	info.reta_size = 256;
	info.n_ptypes = 2;
	info.port_id = 0;
	info.mempool_mbufs = 8192;
	info.mempool_cache = 256;
	info.data_room_size = 2048;
	info.priv_size = 0;
	info.headroom = 128;
	info.rx_offload_capa = 0x00000000000c25f7ull;
	info.tx_offload_capa = 0x00000000001e31ffull;
	info.rss_offload_capa = 0x0000000000017ffcull;
	info.tag_key = 0x0123456789abcdefull;
	snprintf(info.dpdk_version_str, sizeof(info.dpdk_version_str), "DPDK 24.11.7-rc1");
	snprintf(info.pmd_name, sizeof(info.pmd_name), "net_hinic3");
	snprintf(info.bdf, sizeof(info.bdf), "0000:3b:00.0");
	snprintf(info.git_hash, sizeof(info.git_hash), "0a8ab69cd6d2ad2afa454b81bc5942ca57597e1f");
	info.mac[0] = 0x00;
	info.mac[1] = 0x19;
	info.mac[2] = 0xe5;
	info.mac[3] = 0x01;
	info.mac[4] = 0x02;
	info.mac[5] = 0x03;
	info.ptypes[0] = 0x00000011u;
	info.ptypes[1] = 0x00000021u;

	memset(flags, 0, sizeof(flags));
	snprintf(flags[0].name, sizeof(flags[0].name), "RTE_MBUF_F_TX_IPV4");
	flags[0].value = 1ull << 55;
	snprintf(flags[1].name, sizeof(flags[1].name), "RTE_ETH_TX_OFFLOAD_TCP_TSO");
	flags[1].value = 1ull << 5;

	memset(xstats, 0, sizeof(xstats));
	snprintf(xstats[0].name, sizeof(xstats[0].name), "rx_q0_errors");
	xstats[0].id = 0;
	snprintf(xstats[1].name, sizeof(xstats[1].name), "tx_q0_offload_errors");
	xstats[1].id = 1;

	fz_wbuf_init(&out);
	rc = fz_encode_worker_info(&out, &info, flags, 2, xstats, 2);
	if (rc != 0) {
		fprintf(stderr, "encode failed\n");
		return 1;
	}
	print_hex(out.data, out.len);
	printf("\n");
	fz_wbuf_free(&out);
	return 0;
}

static int cmd_tag(void)
{
	uint8_t buf[64];
	uint64_t case_id = 0;
	uint32_t seq = 0;
	int off;

	memset(buf, 0x11, sizeof(buf));
	fz_tag_write(buf + 20, 0x0123456789abcdefull, 4242, 7);
	off = fz_tag_find(buf, sizeof(buf), 64, 0x0123456789abcdefull, &case_id, &seq);
	if (off != 20 || case_id != 4242 || seq != 7) {
		fprintf(stderr, "tag not found where it was written\n");
		return 1;
	}
	if (fz_tag_find(buf, sizeof(buf), 64, 0x1111111111111111ull, &case_id, &seq) != -1) {
		fprintf(stderr, "tag found with the wrong key\n");
		return 1;
	}
	if (fz_tag_find(buf, 20, 64, 0x0123456789abcdefull, &case_id, &seq) != -1) {
		fprintf(stderr, "tag found past the end of the scan window\n");
		return 1;
	}
	printf("tag ok offset=%d case=%llu seq=%u\n", off,
	       (unsigned long long)case_id, seq);
	return 0;
}

static uint32_t prng_next(uint32_t *state)
{
	*state = *state * 1664525u + 1013904223u;
	return *state >> 8;
}

static int cmd_fuzz(const char *path)
{
	struct fz_batch batch;
	uint8_t *data;
	uint8_t *copy;
	size_t len;
	uint32_t state = 1;
	size_t i, round;
	int accepted = 0, rejected = 0;

	data = read_file(path, &len);
	if (data == NULL) {
		fprintf(stderr, "cannot read %s\n", path);
		return 1;
	}
	copy = malloc(len ? len : 1);
	if (copy == NULL) {
		free(data);
		return 1;
	}
	/* every proper prefix must be rejected without touching memory it
	 * does not own */
	for (i = 0; i < len; i++) {
		if (fz_batch_parse(data, i, &batch) == 0) {
			fz_batch_free(&batch);
			accepted++;
		} else {
			rejected++;
		}
	}
	/* random single-byte corruptions */
	for (round = 0; round < 2000; round++) {
		size_t pos = prng_next(&state) % len;

		memcpy(copy, data, len);
		copy[pos] = (uint8_t)prng_next(&state);
		if (fz_batch_parse(copy, len, &batch) == 0) {
			fz_batch_free(&batch);
			accepted++;
		} else {
			rejected++;
		}
	}
	/* random multi-byte corruptions, biased towards the headers */
	for (round = 0; round < 2000; round++) {
		unsigned n = 1 + prng_next(&state) % 8;

		memcpy(copy, data, len);
		while (n-- > 0) {
			size_t pos = prng_next(&state) % (len < 512 ? len : 512);

			copy[pos] = (uint8_t)prng_next(&state);
		}
		if (fz_batch_parse(copy, len, &batch) == 0) {
			fz_batch_free(&batch);
			accepted++;
		} else {
			rejected++;
		}
	}
	printf("fuzz ok rejected=%d accepted=%d\n", rejected, accepted);
	free(copy);
	free(data);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "usage: test_proto dump <file> | result | hello | tag | fuzz <file>\n");
		return 2;
	}
	if (strcmp(argv[1], "dump") == 0 && argc >= 3)
		return cmd_dump(argv[2]);
	if (strcmp(argv[1], "result") == 0)
		return cmd_result();
	if (strcmp(argv[1], "hello") == 0)
		return cmd_hello();
	if (strcmp(argv[1], "tag") == 0)
		return cmd_tag();
	if (strcmp(argv[1], "fuzz") == 0 && argc >= 3)
		return cmd_fuzz(argv[2]);
	fprintf(stderr, "unknown command %s\n", argv[1]);
	return 2;
}

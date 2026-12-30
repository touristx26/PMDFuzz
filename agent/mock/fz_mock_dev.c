/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * The fake device: pools, the hinic3_nic_dev / rte_eth_dev the driver's
 * callbacks run against, and the fake transmit and receive queues.
 *
 * The queues are built by hand exactly like the vendor unit tests do
 * (test/test_hinic3_tx.c:87-168, test/test_hinic3_rx.c:110-190): the driver
 * functions are called directly, the rings are ordinary memory, and the
 * "hardware" is whatever this file writes into the consumer index words.
 */
#include "fz_mock.h"

#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(sizeof(struct hinic3_rq_cqe) == FZ_M_CQE_SLOT,
	       "a completion entry occupies one 64-byte slot");
_Static_assert(FZ_M_CQE_SLOT == 2 * FZ_M_CQE_FIELDS, "eight u32 per entry");

#if defined(__SANITIZE_ADDRESS__)
#define FZ_M_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define FZ_M_ASAN 1
#endif
#if __has_feature(undefined_behavior_sanitizer)
#define FZ_M_UBSAN 1
#endif
#endif

/* ---- name -> value tables --------------------------------------------------- */

#define FZ_M_FLAG(n) { .value = (n), .name = #n }

static const struct fz_kv_u64 fz_m_flags[] = {
	/* mbuf transmit flags */
	FZ_M_FLAG(RTE_MBUF_F_TX_OUTER_UDP_CKSUM),
	FZ_M_FLAG(RTE_MBUF_F_TX_UDP_SEG),
	FZ_M_FLAG(RTE_MBUF_F_TX_SEC_OFFLOAD),
	FZ_M_FLAG(RTE_MBUF_F_TX_MACSEC),
	FZ_M_FLAG(RTE_MBUF_F_TX_TUNNEL_VXLAN),
	FZ_M_FLAG(RTE_MBUF_F_TX_TUNNEL_GRE),
	FZ_M_FLAG(RTE_MBUF_F_TX_TUNNEL_IPIP),
	FZ_M_FLAG(RTE_MBUF_F_TX_TUNNEL_GENEVE),
	FZ_M_FLAG(RTE_MBUF_F_TX_TUNNEL_MPLSINUDP),
	FZ_M_FLAG(RTE_MBUF_F_TX_TUNNEL_VXLAN_GPE),
	FZ_M_FLAG(RTE_MBUF_F_TX_TUNNEL_GTP),
	FZ_M_FLAG(RTE_MBUF_F_TX_TUNNEL_ESP),
	FZ_M_FLAG(RTE_MBUF_F_TX_TUNNEL_IP),
	FZ_M_FLAG(RTE_MBUF_F_TX_TUNNEL_UDP),
	FZ_M_FLAG(RTE_MBUF_F_TX_QINQ),
	FZ_M_FLAG(RTE_MBUF_F_TX_TCP_SEG),
	FZ_M_FLAG(RTE_MBUF_F_TX_IEEE1588_TMST),
	FZ_M_FLAG(RTE_MBUF_F_TX_L4_NO_CKSUM),
	FZ_M_FLAG(RTE_MBUF_F_TX_TCP_CKSUM),
	FZ_M_FLAG(RTE_MBUF_F_TX_SCTP_CKSUM),
	FZ_M_FLAG(RTE_MBUF_F_TX_UDP_CKSUM),
	FZ_M_FLAG(RTE_MBUF_F_TX_IP_CKSUM),
	FZ_M_FLAG(RTE_MBUF_F_TX_IPV4),
	FZ_M_FLAG(RTE_MBUF_F_TX_IPV6),
	FZ_M_FLAG(RTE_MBUF_F_TX_VLAN),
	FZ_M_FLAG(RTE_MBUF_F_TX_OUTER_IP_CKSUM),
	FZ_M_FLAG(RTE_MBUF_F_TX_OUTER_IPV4),
	FZ_M_FLAG(RTE_MBUF_F_TX_OUTER_IPV6),
	FZ_M_FLAG(RTE_MBUF_F_TX_L4_MASK),
	FZ_M_FLAG(RTE_MBUF_F_TX_TUNNEL_MASK),
	/* mbuf receive flags */
	FZ_M_FLAG(RTE_MBUF_F_RX_VLAN),
	FZ_M_FLAG(RTE_MBUF_F_RX_RSS_HASH),
	FZ_M_FLAG(RTE_MBUF_F_RX_FDIR),
	FZ_M_FLAG(RTE_MBUF_F_RX_L4_CKSUM_BAD),
	FZ_M_FLAG(RTE_MBUF_F_RX_IP_CKSUM_BAD),
	FZ_M_FLAG(RTE_MBUF_F_RX_OUTER_IP_CKSUM_BAD),
	FZ_M_FLAG(RTE_MBUF_F_RX_VLAN_STRIPPED),
	FZ_M_FLAG(RTE_MBUF_F_RX_IP_CKSUM_GOOD),
	FZ_M_FLAG(RTE_MBUF_F_RX_L4_CKSUM_GOOD),
	FZ_M_FLAG(RTE_MBUF_F_RX_IEEE1588_PTP),
	FZ_M_FLAG(RTE_MBUF_F_RX_IEEE1588_TMST),
	FZ_M_FLAG(RTE_MBUF_F_RX_FDIR_ID),
	FZ_M_FLAG(RTE_MBUF_F_RX_FDIR_FLX),
	FZ_M_FLAG(RTE_MBUF_F_RX_QINQ_STRIPPED),
	FZ_M_FLAG(RTE_MBUF_F_RX_LRO),
	FZ_M_FLAG(RTE_MBUF_F_RX_SEC_OFFLOAD),
	FZ_M_FLAG(RTE_MBUF_F_RX_SEC_OFFLOAD_FAILED),
	FZ_M_FLAG(RTE_MBUF_F_RX_QINQ),
	FZ_M_FLAG(RTE_MBUF_F_RX_OUTER_L4_CKSUM_BAD),
	FZ_M_FLAG(RTE_MBUF_F_RX_OUTER_L4_CKSUM_GOOD),
	FZ_M_FLAG(RTE_MBUF_F_RX_IP_CKSUM_MASK),
	FZ_M_FLAG(RTE_MBUF_F_RX_L4_CKSUM_MASK),
	/* ethdev transmit offloads */
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_VLAN_INSERT),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_IPV4_CKSUM),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_UDP_CKSUM),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_TCP_CKSUM),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_SCTP_CKSUM),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_TCP_TSO),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_UDP_TSO),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_OUTER_IPV4_CKSUM),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_QINQ_INSERT),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_VXLAN_TNL_TSO),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_GRE_TNL_TSO),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_IPIP_TNL_TSO),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_GENEVE_TNL_TSO),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_MACSEC_INSERT),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_MT_LOCKFREE),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_MULTI_SEGS),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_SECURITY),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_UDP_TNL_TSO),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_IP_TNL_TSO),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM),
	FZ_M_FLAG(RTE_ETH_TX_OFFLOAD_SEND_ON_TIMESTAMP),
	/* ethdev receive offloads */
	FZ_M_FLAG(RTE_ETH_RX_OFFLOAD_VLAN_STRIP),
	FZ_M_FLAG(RTE_ETH_RX_OFFLOAD_IPV4_CKSUM),
	FZ_M_FLAG(RTE_ETH_RX_OFFLOAD_UDP_CKSUM),
	FZ_M_FLAG(RTE_ETH_RX_OFFLOAD_TCP_CKSUM),
	FZ_M_FLAG(RTE_ETH_RX_OFFLOAD_TCP_LRO),
	FZ_M_FLAG(RTE_ETH_RX_OFFLOAD_QINQ_STRIP),
	FZ_M_FLAG(RTE_ETH_RX_OFFLOAD_OUTER_IPV4_CKSUM),
	FZ_M_FLAG(RTE_ETH_RX_OFFLOAD_MACSEC_STRIP),
	FZ_M_FLAG(RTE_ETH_RX_OFFLOAD_VLAN_FILTER),
	FZ_M_FLAG(RTE_ETH_RX_OFFLOAD_VLAN_EXTEND),
	FZ_M_FLAG(RTE_ETH_RX_OFFLOAD_SCATTER),
	FZ_M_FLAG(RTE_ETH_RX_OFFLOAD_TIMESTAMP),
	FZ_M_FLAG(RTE_ETH_RX_OFFLOAD_SECURITY),
	FZ_M_FLAG(RTE_ETH_RX_OFFLOAD_KEEP_CRC),
	FZ_M_FLAG(RTE_ETH_RX_OFFLOAD_SCTP_CKSUM),
	FZ_M_FLAG(RTE_ETH_RX_OFFLOAD_OUTER_UDP_CKSUM),
	FZ_M_FLAG(RTE_ETH_RX_OFFLOAD_RSS_HASH),
	FZ_M_FLAG(RTE_ETH_RX_OFFLOAD_BUFFER_SPLIT),
	/* RSS hash types */
	FZ_M_FLAG(RTE_ETH_RSS_IPV4),
	FZ_M_FLAG(RTE_ETH_RSS_FRAG_IPV4),
	FZ_M_FLAG(RTE_ETH_RSS_NONFRAG_IPV4_TCP),
	FZ_M_FLAG(RTE_ETH_RSS_NONFRAG_IPV4_UDP),
	FZ_M_FLAG(RTE_ETH_RSS_NONFRAG_IPV4_SCTP),
	FZ_M_FLAG(RTE_ETH_RSS_NONFRAG_IPV4_OTHER),
	FZ_M_FLAG(RTE_ETH_RSS_IPV6),
	FZ_M_FLAG(RTE_ETH_RSS_FRAG_IPV6),
	FZ_M_FLAG(RTE_ETH_RSS_NONFRAG_IPV6_TCP),
	FZ_M_FLAG(RTE_ETH_RSS_NONFRAG_IPV6_UDP),
	FZ_M_FLAG(RTE_ETH_RSS_NONFRAG_IPV6_SCTP),
	FZ_M_FLAG(RTE_ETH_RSS_NONFRAG_IPV6_OTHER),
	FZ_M_FLAG(RTE_ETH_RSS_L2_PAYLOAD),
	FZ_M_FLAG(RTE_ETH_RSS_IPV6_EX),
	FZ_M_FLAG(RTE_ETH_RSS_IPV6_TCP_EX),
	FZ_M_FLAG(RTE_ETH_RSS_IPV6_UDP_EX),
	FZ_M_FLAG(RTE_ETH_RSS_PORT),
	FZ_M_FLAG(RTE_ETH_RSS_VXLAN),
	FZ_M_FLAG(RTE_ETH_RSS_GENEVE),
	FZ_M_FLAG(RTE_ETH_RSS_NVGRE),
	FZ_M_FLAG(RTE_ETH_RSS_GTPU),
	FZ_M_FLAG(RTE_ETH_RSS_ETH),
	FZ_M_FLAG(RTE_ETH_RSS_S_VLAN),
	FZ_M_FLAG(RTE_ETH_RSS_C_VLAN),
	FZ_M_FLAG(RTE_ETH_RSS_ESP),
	FZ_M_FLAG(RTE_ETH_RSS_AH),
	FZ_M_FLAG(RTE_ETH_RSS_L2TPV3),
	FZ_M_FLAG(RTE_ETH_RSS_PFCP),
	FZ_M_FLAG(RTE_ETH_RSS_PPPOE),
	FZ_M_FLAG(RTE_ETH_RSS_ECPRI),
	FZ_M_FLAG(RTE_ETH_RSS_MPLS),
	FZ_M_FLAG(RTE_ETH_RSS_IPV4_CHKSUM),
	FZ_M_FLAG(RTE_ETH_RSS_L4_CHKSUM),
	FZ_M_FLAG(RTE_ETH_RSS_L2TPV2),
	FZ_M_FLAG(RTE_ETH_RSS_IPV6_FLOW_LABEL),
	FZ_M_FLAG(RTE_ETH_RSS_LEVEL_PMD_DEFAULT),
	FZ_M_FLAG(RTE_ETH_RSS_LEVEL_OUTERMOST),
	FZ_M_FLAG(RTE_ETH_RSS_LEVEL_INNERMOST),
	FZ_M_FLAG(RTE_ETH_RSS_L3_SRC_ONLY),
	FZ_M_FLAG(RTE_ETH_RSS_L3_DST_ONLY),
	FZ_M_FLAG(RTE_ETH_RSS_L4_SRC_ONLY),
	FZ_M_FLAG(RTE_ETH_RSS_L4_DST_ONLY),
	FZ_M_FLAG(RTE_ETH_RSS_L2_SRC_ONLY),
	FZ_M_FLAG(RTE_ETH_RSS_L2_DST_ONLY),
};

const struct fz_kv_u64 *fz_m_flag_table(uint32_t *n)
{
	*n = (uint32_t)(sizeof(fz_m_flags) / sizeof(fz_m_flags[0]));
	return fz_m_flags;
}

#define FZ_M_XS(i, nm) { .id = (i), .name = (nm) }

static const struct fz_xstat_name fz_m_xs_names[] = {
	FZ_M_XS(FZ_XS_TXQ_PACKETS, "txq0_packets"),
	FZ_M_XS(FZ_XS_TXQ_BYTES, "txq0_bytes"),
	FZ_M_XS(FZ_XS_TXQ_BUSY, "txq0_tx_busy"),
	FZ_M_XS(FZ_XS_TXQ_OFFLOAD_ERRORS, "txq0_offload_errors"),
	FZ_M_XS(FZ_XS_TXQ_SGE_LEN0, "txq0_sge_len0"),
	FZ_M_XS(FZ_XS_TXQ_MBUF_NULL, "txq0_mbuf_null"),
	FZ_M_XS(FZ_XS_TXQ_CPY_PKTS, "txq0_cpy_pkts"),
	FZ_M_XS(FZ_XS_TXQ_SGE_TOO_LARGE, "txq0_sge_len_too_large"),
	FZ_M_XS(FZ_XS_TXQ_BURST_PKTS, "txq0_burst_pkts"),
	FZ_M_XS(FZ_XS_RXQ_PACKETS, "rxq0_packets"),
	FZ_M_XS(FZ_XS_RXQ_BYTES, "rxq0_bytes"),
	FZ_M_XS(FZ_XS_RXQ_CSUM_ERRORS, "rxq0_csum_errors"),
	FZ_M_XS(FZ_XS_RXQ_OTHER_ERRORS, "rxq0_other_errors"),
	FZ_M_XS(FZ_XS_RXQ_NOMBUF, "rxq0_rx_nombuf"),
	FZ_M_XS(FZ_XS_RXQ_BURST_PKTS, "rxq0_burst_pkts"),
	FZ_M_XS(FZ_XS_RXQ_EMPTY, "rxq0_empty"),
	FZ_M_XS(FZ_XS_CASES, "mock_cases"),
	FZ_M_XS(FZ_XS_ANOMALIES, "mock_anomalies"),
	FZ_M_XS(FZ_XS_EXTBUF_ALLOC, "mock_extbuf_alloc"),
	FZ_M_XS(FZ_XS_EXTBUF_FREED, "mock_extbuf_freed"),
};

const struct fz_xstat_name *fz_m_xstat_names(uint32_t *n)
{
	*n = (uint32_t)(sizeof(fz_m_xs_names) / sizeof(fz_m_xs_names[0]));
	return fz_m_xs_names;
}

void fz_m_xstats_read(struct fz_mock *m, uint64_t *out)
{
	const struct hinic3_txq_stats *t = &m->txq.q.txq_stats;
	const struct hinic3_rxq_stats *r = &m->rxq.q.rxq_stats;
	unsigned i, freed = 0;

	out[FZ_XS_TXQ_PACKETS] = t->packets;
	out[FZ_XS_TXQ_BYTES] = t->bytes;
	out[FZ_XS_TXQ_BUSY] = t->tx_busy;
	out[FZ_XS_TXQ_OFFLOAD_ERRORS] = t->off_errs;
	out[FZ_XS_TXQ_SGE_LEN0] = t->sge_len0;
	out[FZ_XS_TXQ_MBUF_NULL] = t->mbuf_null;
	out[FZ_XS_TXQ_CPY_PKTS] = t->cpy_pkts;
	out[FZ_XS_TXQ_SGE_TOO_LARGE] = t->sge_len_too_large;
	out[FZ_XS_TXQ_BURST_PKTS] = t->burst_pkts;
	out[FZ_XS_RXQ_PACKETS] = r->packets;
	out[FZ_XS_RXQ_BYTES] = r->bytes;
	out[FZ_XS_RXQ_CSUM_ERRORS] = r->csum_errors;
	out[FZ_XS_RXQ_OTHER_ERRORS] = r->other_errors;
	out[FZ_XS_RXQ_NOMBUF] = r->rx_nombuf;
	out[FZ_XS_RXQ_BURST_PKTS] = r->burst_pkts;
	out[FZ_XS_RXQ_EMPTY] = r->empty;
	out[FZ_XS_CASES] = m->cases_done;
	out[FZ_XS_ANOMALIES] = m->anomalies_total;
	for (i = 0; i < m->n_extbufs; i++)
		if (m->extbufs[i]->freed)
			freed++;
	out[FZ_XS_EXTBUF_ALLOC] = m->n_extbufs;
	out[FZ_XS_EXTBUF_FREED] = freed;
}

/* ---- small helpers ---------------------------------------------------------- */

struct rte_eth_dev *fz_m_dev(const struct fz_mock *m)
{
	(void)m;
	return &rte_eth_devices[0];
}

const char *fz_m_form_name(const struct fz_mock *m)
{
	switch (m->form) {
	case FZ_M_FORM_COMPACT:
		return "compact";
	case FZ_M_FORM_SEP_COMPACT:
		return "sep_compact";
	default:
		return "separate";
	}
}

u16 (*fz_m_rx_fn(const struct fz_mock *m))(void *, struct rte_mbuf **, u16)
{
	switch (m->form) {
	case FZ_M_FORM_COMPACT:
		return hinic3_recv_pkts_compact_cqe;
	case FZ_M_FORM_SEP_COMPACT:
		return hinic3_recv_pkts_sep_compact_cqe;
	default:
		return hinic3_recv_pkts;
	}
}

u16 (*fz_m_tx_fn(const struct fz_mock *m))(void *, struct rte_mbuf **, u16)
{
	return m->compact_task ? hinic3_xmit_pkts_compact_task : hinic3_xmit_pkts;
}

/*
 * The queue depth rules of hinic3_rx_queue_setup / hinic3_tx_queue_setup
 * (hinic3_pmd_ethdev.c:1434-1449, :1763-1779): round up to a power of two,
 * then require 128..16384. Returns 0 when the request is invalid.
 */
static uint32_t fz_m_depth(uint16_t nb_desc)
{
	uint32_t d = nb_desc;

	if (nb_desc == 0)
		return 0;
	if (nb_desc & (nb_desc - 1))
		d = 1u << (ilog2(nb_desc) + 1);
	if (d < FZ_M_DEPTH_MIN || d > FZ_M_DEPTH_MAX)
		return 0;
	return d;
}

/*
 * The feature bits the driver would have read from the chip. The per-model
 * values are an assumption (see docs/MOCK_DESIGN.md); feature_mask= overrides
 * them.
 */
static uint64_t fz_m_features(enum hinic3_nic_type type)
{
	uint64_t f = NIC_F_CSUM | NIC_F_SCTP_CRC | NIC_F_TSO | NIC_F_LRO |
		     NIC_F_RSS | NIC_F_RX_VLAN_FILTER | NIC_F_RX_VLAN_STRIP |
		     NIC_F_TX_VLAN_INSERT | NIC_F_VXLAN_OFFLOAD | NIC_F_FDIR |
		     NIC_F_PROMISC | NIC_F_ALLMULTI | NIC_F_GENEVE_OFFLOAD;

	if (type == HINIC3_NIC_TYPE_SP230 || type == HINIC3_NIC_TYPE_SP560)
		f |= NIC_F_TX_WQE_COMPACT_TASK | NIC_F_RX_HW_COMPACT_CQE;
	return f;
}

/* ---- device setup ----------------------------------------------------------- */

int fz_m_dev_init(struct fz_mock *m)
{
	struct rte_eth_dev *dev = fz_m_dev(m);
	struct fz_m_txq *t = &m->txq;
	struct fz_m_rxq *r = &m->rxq;
	enum hinic3_nic_type type = HINIC3_NIC_TYPE_SP620;
	uint16_t dev_id = HINIC3_DEV_ID_SP620;
	uint64_t feat;
	uint32_t i;

	if (strcmp(m->model, "sp230") == 0) {
		type = HINIC3_NIC_TYPE_SP230;
		dev_id = HINIC3_DEV_ID_SP230;
	} else if (strcmp(m->model, "sp560") == 0) {
		type = HINIC3_NIC_TYPE_SP560;
		dev_id = HINIC3_DEV_ID_SP560;
	}

	if (m->mbuf_count == 0)
		m->mbuf_count = 32768;
	if (m->mbuf_cache == 0)
		m->mbuf_cache = 256;
	if (m->data_room == 0)
		m->data_room = RTE_MBUF_DEFAULT_BUF_SIZE;

	m->mp = rte_pktmbuf_pool_create("fz_mock_mp", m->mbuf_count, m->mbuf_cache,
					(uint16_t)m->priv_size,
					(uint16_t)m->data_room, SOCKET_ID_ANY);
	m->cpy_mp = rte_pktmbuf_pool_create("fz_mock_cpy_mp",
					    HINIC3_COPY_MEMPOOL_DEPTH,
					    HINIC3_COPY_MEMPOOL_CACHE, 0,
					    HINIC3_COPY_MBUF_SIZE + RTE_PKTMBUF_HEADROOM,
					    SOCKET_ID_ANY);
	if (m->mp == NULL || m->cpy_mp == NULL) {
		fprintf(stderr, "pmdfuzz-mock: cannot create the mbuf pools\n");
		return -ENOMEM;
	}

	/* the PCI device, the hardware abstraction and the NIC state */
	memset(&m->pci, 0, sizeof(m->pci));
	m->pci.id.device_id = dev_id;
	memset(&m->hwif, 0, sizeof(m->hwif));
	m->hwif.attr.func_global_idx = 0x123;
	memset(&m->cfg_mgmt, 0, sizeof(m->cfg_mgmt));
	m->cfg_mgmt.svc_cap.er_id = 1;
	memset(&m->hwdev, 0, sizeof(m->hwdev));
	m->hwdev.hwif = &m->hwif;
	m->hwdev.cfg_mgmt = &m->cfg_mgmt;
	m->hwdev.dev_handle = &m->nic;
	m->hwdev.pci_dev = &m->pci;
	m->hwdev.port_id = 0;
	m->hwdev.qinfo_type = HINIC3_QINFO_TYPE_NORMAL;

	memset(&m->nic, 0, sizeof(m->nic));
	memset(&m->dcb, 0, sizeof(m->dcb));
	m->mc_list = rte_zmalloc("fz_mock_mc",
				 HINIC3_MAX_MC_MAC_ADDRS * sizeof(struct rte_ether_addr), 0);
	if (m->mc_list == NULL)
		return -ENOMEM;
	feat = fz_m_features(type);
	if (m->have_feature_mask)
		feat = m->feature_mask;
	m->nic.hwdev = &m->hwdev;
	m->nic.dcb = &m->dcb;
	m->nic.mc_list = m->mc_list;
	m->nic.cpy_mpool = m->cpy_mp;
	m->nic.feature_cap = feat;
	m->nic.nic_type = type;
	m->nic.num_rqs = 1;
	m->nic.num_sqs = 1;
	m->nic.max_rqs = FZ_M_MAX_QUEUES;
	m->nic.max_sqs = FZ_M_MAX_QUEUES;
	m->nic.rx_csum_en = HINIC3_DEFAULT_RX_CSUM_OFFLOAD;
	m->nic.rss_state = HINIC3_RSS_ENABLE;
	m->nic.rss_type.val = 1;          /* the compact forms take RSS from here */
	m->nic.indir_table_size = HINIC3_RSS_INDIR_SIZE;
	m->nic.mtu_size = 1500;
	m->nic.rx_buff_len = (uint16_t)(m->data_room - RTE_PKTMBUF_HEADROOM);
	m->nic.fd = -1;
	m->nic.id_table = NULL;
	m->nic.default_addr.addr_bytes[0] = 0x00;
	m->nic.default_addr.addr_bytes[1] = 0x19;
	m->nic.default_addr.addr_bytes[2] = 0xe5;
	m->nic.default_addr.addr_bytes[3] = 0x01;
	m->nic.default_addr.addr_bytes[4] = 0x02;
	m->nic.default_addr.addr_bytes[5] = 0x03;
	snprintf(m->nic.dev_name, sizeof(m->nic.dev_name), "fz_mock0");
	pthread_mutex_init(&m->nic.rx_mode_mutex, NULL);
	pthread_mutex_init(&m->nic.pause_mutuex, NULL);
	TAILQ_INIT(&m->nic.tcam.tcam_list);
	TAILQ_INIT(&m->nic.tcam.tcam_dynamic_info.tcam_dynamic_list);
	TAILQ_INIT(&m->nic.filter_ethertype_list);
	TAILQ_INIT(&m->nic.filter_fdir_rule_list);
	TAILQ_INIT(&m->nic.rss_template_list);
	TAILQ_INIT(&m->nic.stale_flow_list);
	/* the driver's defaults for its private devargs (hinic3_pmd_ethdev.c:5457-5468) */
	m->nic.config.rx_empty_threshold = 3;
	m->nic.config.tx_free_loop = 1000;
	m->nic.config.rx_cqe_compact_en = m->rx_cqe_compact_en ? 1u : 0u;

	m->compact_task = (feat & NIC_F_TX_WQE_COMPACT_TASK) ? 1 : 0;
	if (m->rx_cqe_compact_en)
		m->form = FZ_M_FORM_COMPACT;
	else if (type == HINIC3_NIC_TYPE_SP230 || type == HINIC3_NIC_TYPE_SP560)
		m->form = FZ_M_FORM_SEP_COMPACT;
	else
		m->form = FZ_M_FORM_SEPARATE;

	/* the ethdev side */
	memset(&m->data, 0, sizeof(m->data));
	memset(&m->intr, 0, sizeof(m->intr));
	memset(m->macs, 0, sizeof(m->macs));
	m->macs[0] = m->nic.default_addr;
	m->intr.fd = -1;
	snprintf(m->data.name, sizeof(m->data.name), "fz_mock0");
	m->data.dev_private = &m->nic;
	m->data.port_id = 0;
	m->data.mac_addrs = m->macs;
	m->data.rx_queues = m->rxq_ptr;
	m->data.tx_queues = m->txq_ptr;
	m->data.nb_rx_queues = 1;
	m->data.nb_tx_queues = 1;
	m->data.mtu = 1500;
	dev->data = &m->data;
	dev->device = &m->pci.device;
	dev->intr_handle = &m->intr;
	dev->dev_ops = &hinic3_pmd_ops;
	dev->rx_pkt_burst = fz_m_rx_fn(m);
	dev->tx_pkt_burst = fz_m_tx_fn(m);
	g_qinfo_type = HINIC3_QINFO_TYPE_NORMAL;

	if (hinic3_init_rx_ptype_table(dev) != 0)
		return -ENOMEM;
	if (hinic3_pmd_ops.dev_infos_get(dev, &m->info) != 0)
		return -EIO;

	/* ring memory, sized for the largest queue the driver accepts */
	t->tx_info = rte_zmalloc("fz_mock_txinfo",
				 FZ_M_DEPTH_MAX * sizeof(*t->tx_info), RTE_CACHE_LINE_SIZE);
	t->wqe_len = (size_t)FZ_M_DEPTH_MAX << HINIC3_SQ_WQEBB_SHIFT;
	t->wqe = rte_zmalloc("fz_mock_sq", t->wqe_len, RTE_CACHE_LINE_SIZE);
	t->ci = rte_zmalloc("fz_mock_sqci", RTE_CACHE_LINE_SIZE, RTE_CACHE_LINE_SIZE);
	t->db = rte_zmalloc("fz_mock_sqdb", 4096, RTE_CACHE_LINE_SIZE);
	r->rx_info = rte_zmalloc("fz_mock_rxinfo",
				 (FZ_M_DEPTH_MAX + FZ_M_RX_PAD) * sizeof(*r->rx_info),
				 RTE_CACHE_LINE_SIZE);
	r->cqe = rte_zmalloc("fz_mock_cqe",
			     (size_t)FZ_M_DEPTH_MAX * sizeof(struct hinic3_rq_cqe),
			     RTE_CACHE_LINE_SIZE);
	r->cqe_addrs = rte_zmalloc("fz_mock_cqea", FZ_M_DEPTH_MAX * sizeof(void *),
				   RTE_CACHE_LINE_SIZE);
	r->ci_wb = rte_zmalloc("fz_mock_rqci", sizeof(*r->ci_wb), RTE_CACHE_LINE_SIZE);
	r->wqe = rte_zmalloc("fz_mock_rq", (size_t)FZ_M_DEPTH_MAX * 64, RTE_CACHE_LINE_SIZE);
	r->db = rte_zmalloc("fz_mock_rqdb", 4096, RTE_CACHE_LINE_SIZE);
	r->done = rte_zmalloc("fz_mock_rxdone", FZ_M_DEPTH_MAX, 0);
	if (t->tx_info == NULL || t->wqe == NULL || t->ci == NULL || t->db == NULL ||
	    r->rx_info == NULL || r->cqe == NULL || r->cqe_addrs == NULL ||
	    r->ci_wb == NULL || r->wqe == NULL || r->db == NULL || r->done == NULL) {
		fprintf(stderr, "pmdfuzz-mock: cannot allocate the fake rings\n");
		return -ENOMEM;
	}
	t->depth = FZ_M_DEPTH_DEFAULT;
	r->depth = FZ_M_DEPTH_DEFAULT;
	r->integrated = (m->form == FZ_M_FORM_COMPACT);
	/* every queue slot points at the one fake queue, the way the flow
	 * unit test does (test/test_hinic3_flow.c:118-123): the driver's
	 * QUEUE action looks the queue up and must not find NULL */
	for (i = 0; i < FZ_M_MAX_QUEUES; i++) {
		m->rxq_ptr[i] = &m->rxq.q;
		m->txq_ptr[i] = &m->txq.q;
	}
	fz_m_txq_reset(m);
	return 0;
}

void fz_m_dev_cleanup(struct fz_mock *m)
{
	fz_m_txq_release(m);
	fz_m_rxq_release(m);
	if (m->nic.ptype_tbl != NULL)
		rte_free(m->nic.ptype_tbl);
	rte_free(m->mc_list);
	rte_free(m->txq.tx_info);
	rte_free(m->txq.wqe);
	rte_free(m->txq.ci);
	rte_free(m->txq.db);
	rte_free(m->rxq.rx_info);
	rte_free(m->rxq.cqe);
	rte_free(m->rxq.cqe_addrs);
	rte_free(m->rxq.ci_wb);
	rte_free(m->rxq.wqe);
	rte_free(m->rxq.db);
	rte_free(m->rxq.done);
	if (m->mp != NULL)
		rte_mempool_free(m->mp);
	if (m->cpy_mp != NULL)
		rte_mempool_free(m->cpy_mp);
	pthread_mutex_destroy(&m->nic.rx_mode_mutex);
	pthread_mutex_destroy(&m->nic.pause_mutuex);
}

/* ---- HELLO ------------------------------------------------------------------ */

void fz_m_fill_info(struct fz_mock *m, struct fz_worker_info *info)
{
	const struct rte_eth_dev_info *di = &m->info;
	const uint32_t *ptypes;
	size_t n_ptypes = 0;
	uint32_t i;

	memset(info, 0, sizeof(*info));
	info->dpdk_version = RTE_VERSION;
#ifdef FZ_M_ASAN
	info->build_flags |= FZ_BUILD_ASAN;
#endif
#ifdef FZ_M_UBSAN
	info->build_flags |= FZ_BUILD_UBSAN;
#endif
#ifdef FZ_COVERAGE
	info->build_flags |= FZ_BUILD_COV;
#endif
	info->flags = FZ_WF_MOCK | FZ_WF_HAS_INJECT | FZ_WF_HAS_CANARY |
		      FZ_WF_HAS_CLONE | FZ_WF_HAS_INDIRECT | FZ_WF_HAS_EXTBUF |
		      FZ_WF_HAS_FLOW;
#ifdef FZ_COVERAGE
	info->flags |= FZ_WF_HAS_COV;
#endif
	info->flags |= FZ_WF_HAS_LOG_CAPTURE;
	info->cov_map_size = fz_m_cov_map_size();
	info->max_rx_queues = di->max_rx_queues;
	info->max_tx_queues = di->max_tx_queues;
	info->min_rx_desc = di->rx_desc_lim.nb_min;
	info->max_rx_desc = di->rx_desc_lim.nb_max;
	info->min_tx_desc = di->tx_desc_lim.nb_min;
	info->max_tx_desc = di->tx_desc_lim.nb_max;
	info->max_mtu = di->max_mtu;
	info->min_mtu = di->min_mtu;
	info->max_lro_pkt_size = di->max_lro_pkt_size;
	info->reta_size = di->reta_size;
	ptypes = hinic3_pmd_ops.dev_supported_ptypes_get(fz_m_dev(m), &n_ptypes);
	if (ptypes != NULL) {
		if (n_ptypes > RTE_DIM(info->ptypes))
			n_ptypes = RTE_DIM(info->ptypes);
		for (i = 0; i < n_ptypes; i++)
			info->ptypes[i] = ptypes[i];
	}
	info->n_ptypes = (uint32_t)n_ptypes;
	info->port_id = 0;
	info->mempool_mbufs = m->mbuf_count;
	info->mempool_cache = m->mbuf_cache;
	info->data_room_size = m->data_room;
	info->priv_size = m->priv_size;
	info->headroom = RTE_PKTMBUF_HEADROOM;
	info->rx_offload_capa = di->rx_offload_capa;
	info->tx_offload_capa = di->tx_offload_capa;
	info->rss_offload_capa = di->flow_type_rss_offloads;
	info->tag_key = m->tag_key;
	snprintf(info->dpdk_version_str, sizeof(info->dpdk_version_str), "%s",
		 rte_version());
	snprintf(info->pmd_name, sizeof(info->pmd_name), "net_hinic3");
	snprintf(info->bdf, sizeof(info->bdf), "%s", m->bdf);
#ifdef FZ_MOCK_GIT_HASH
	snprintf(info->git_hash, sizeof(info->git_hash), "%s", FZ_MOCK_GIT_HASH);
#endif
	info->mac[0] = 0x00;
	info->mac[1] = 0x19;
	info->mac[2] = 0xe5;
	info->mac[3] = 0x01;
	info->mac[4] = 0x02;
	info->mac[5] = 0x03;
}

/* ---- CONFIGURE -------------------------------------------------------------- */

static int fz_m_cfg_fail(struct fz_configure_ack *ack, int err, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));

static int fz_m_cfg_fail(struct fz_configure_ack *ack, int err, const char *fmt, ...)
{
	va_list ap;

	ack->status = 1;
	ack->err = err;
	va_start(ap, fmt);
	vsnprintf(ack->message, sizeof(ack->message), fmt, ap);
	va_end(ap);
	return -err;
}

int fz_m_apply_cfg(struct fz_mock *m, const struct fz_port_cfg *cfg, int force,
		   struct fz_configure_ack *ack)
{
	struct rte_eth_dev *dev = fz_m_dev(m);
	struct rte_eth_conf *conf = &m->data.dev_conf;
	uint32_t rx_depth, tx_depth, rx_thresh, tx_thresh;
	int err;

	memset(ack, 0, sizeof(*ack));
	if (!force && m->cfg_valid && memcmp(&m->cfg_req, cfg, sizeof(*cfg)) == 0) {
		ack->applied = m->cfg;
		ack->flags = FZ_CFGACK_F_XSTATS;
		ack->n_xstats = FZ_XS_COUNT;
		return 0;
	}

	/* what rte_eth_dev_configure() rejects before it reaches the driver */
	if ((cfg->rx_offloads & ~m->info.rx_offload_capa) != 0 ||
	    (cfg->tx_offloads & ~m->info.tx_offload_capa) != 0)
		return fz_m_cfg_fail(ack, EINVAL,
				     "offload outside the device capabilities");
	if (cfg->nb_rx_q > m->info.max_rx_queues || cfg->nb_tx_q > m->info.max_tx_queues)
		return fz_m_cfg_fail(ack, EINVAL, "too many queues (%u rx, %u tx)",
				     cfg->nb_rx_q, cfg->nb_tx_q);
	if (cfg->mtu < m->info.min_mtu || cfg->mtu > m->info.max_mtu)
		return fz_m_cfg_fail(ack, EINVAL, "mtu %u outside [%u, %u]", cfg->mtu,
				     m->info.min_mtu, m->info.max_mtu);
	if (cfg->max_lro_pkt_size != 0 &&
	    (cfg->max_lro_pkt_size < RTE_ETHER_MIN_LEN ||
	     cfg->max_lro_pkt_size > m->info.max_lro_pkt_size))
		return fz_m_cfg_fail(ack, EINVAL, "max_lro_pkt_size %u outside [%u, %u]",
				     cfg->max_lro_pkt_size, (unsigned)RTE_ETHER_MIN_LEN,
				     m->info.max_lro_pkt_size);

	/* the queue setup rules of the driver, which the mock mirrors because
	 * hinic3_{rx,tx}_queue_setup() itself touches the hardware */
	rx_depth = fz_m_depth(cfg->nb_rx_desc);
	tx_depth = fz_m_depth(cfg->nb_tx_desc);
	if (rx_depth == 0 || tx_depth == 0)
		return fz_m_cfg_fail(ack, EINVAL,
				     "queue depth out of range (rx %u, tx %u)",
				     cfg->nb_rx_desc, cfg->nb_tx_desc);
	rx_thresh = cfg->rx_free_thresh ? cfg->rx_free_thresh : FZ_M_RX_FREE_THRESH;
	tx_thresh = cfg->tx_free_thresh ? cfg->tx_free_thresh : FZ_M_TX_FREE_THRESH;
	if (rx_thresh >= rx_depth - 1 || tx_thresh >= tx_depth - 1)
		return fz_m_cfg_fail(ack, EINVAL,
				     "free threshold must be below depth - 1");

	/* the driver's own validation */
	memset(conf, 0, sizeof(*conf));
	conf->rxmode.mtu = cfg->mtu;
	conf->rxmode.offloads = cfg->rx_offloads;
	conf->rxmode.max_lro_pkt_size = cfg->max_lro_pkt_size;
	conf->rxmode.mq_mode = cfg->rss_hf ? RTE_ETH_MQ_RX_RSS : RTE_ETH_MQ_RX_NONE;
	conf->txmode.offloads = cfg->tx_offloads;
	conf->txmode.mq_mode = RTE_ETH_MQ_TX_NONE;
	conf->lpbk_mode = cfg->lpbk_mode;
	if (cfg->adv_flags & FZ_ADV_F_RX_RSS)
		conf->rx_adv_conf.rss_conf.rss_hf = cfg->rss_hf;
	m->data.nb_rx_queues = cfg->nb_rx_q;
	m->data.nb_tx_queues = cfg->nb_tx_q;
	m->data.mtu = (uint16_t)cfg->mtu;

	err = hinic3_pmd_ops.dev_configure(dev);
	if (err != 0) {
		m->cfg_valid = 0;
		return fz_m_cfg_fail(ack, -err, "hinic3_dev_configure: %s",
				     strerror(-err));
	}

	m->nic.mtu_size = (uint16_t)cfg->mtu;
	m->cfg_req = *cfg;
	m->cfg = *cfg;
	/* the driver may have forced offloads on (hinic3_pmd_ethdev.c:650-654) */
	m->cfg.rx_offloads = conf->rxmode.offloads;
	m->cfg.tx_offloads = conf->txmode.offloads;
	m->cfg_valid = 1;
	m->txq.depth = (uint16_t)tx_depth;
	m->rxq.depth = (uint16_t)rx_depth;
	fz_m_txq_reset(m);

	ack->reconfigured = 1;
	ack->applied = m->cfg;
	ack->flags = FZ_CFGACK_F_XSTATS;
	ack->n_xstats = FZ_XS_COUNT;
	return 0;
}

/* ---- the fake transmit queue ------------------------------------------------ */

void fz_m_txq_reset(struct fz_mock *m)
{
	struct fz_m_txq *t = &m->txq;
	struct hinic3_txq *q = &t->q;
	uint16_t depth = t->depth ? t->depth : FZ_M_DEPTH_DEFAULT;
	uint64_t offloads = m->data.dev_conf.txmode.offloads;
	size_t i;

	fz_m_txq_release(m);
	memset(q, 0, sizeof(*q));
	q->nic_dev = &m->nic;
	q->tx_info = t->tx_info;
	q->q_id = 0;
	q->local_qid = 0;
	q->q_depth = depth;
	q->q_mask = depth - 1;
	q->wqebb_shift = HINIC3_SQ_WQEBB_SHIFT;
	q->wqebb_size = (uint16_t)(1u << HINIC3_SQ_WQEBB_SHIFT);
	q->cons_idx = 0;
	q->prod_idx = 0;
	q->owner = 1;
	q->status = HINIC3_TXQ_STATUS_START;
	q->tx_free_thresh = m->cfg.tx_free_thresh ? m->cfg.tx_free_thresh :
						    FZ_M_TX_FREE_THRESH;
	/* hinic3_pmd_ethdev.c:1671-1680 */
	q->multi_segs = (offloads & (RTE_ETH_TX_OFFLOAD_MULTI_SEGS |
				     RTE_ETH_TX_OFFLOAD_TCP_TSO |
				     RTE_ETH_TX_OFFLOAD_UDP_TSO |
				     RTE_ETH_TX_OFFLOAD_VXLAN_TNL_TSO |
				     RTE_ETH_TX_OFFLOAD_GRE_TNL_TSO |
				     RTE_ETH_TX_OFFLOAD_IPIP_TNL_TSO |
				     RTE_ETH_TX_OFFLOAD_GENEVE_TNL_TSO |
				     RTE_ETH_TX_OFFLOAD_UDP_TNL_TSO |
				     RTE_ETH_TX_OFFLOAD_IP_TNL_TSO)) ? true : false;
	q->is_hairpin = false;
	q->db_addr = t->db;
	q->queue_buf_vaddr = t->wqe;
	q->sq_head_addr = (uint64_t)(uintptr_t)t->wqe;
	q->sq_bot_sge_addr = q->sq_head_addr + (uint64_t)depth * q->wqebb_size;
	q->ci_vaddr_base = (volatile uint16_t *)(void *)t->ci;
	q->cos = 0;
	q->tx_wqe_compact_task = (uint8_t)m->compact_task;
	q->nic_type = (uint8_t)m->nic.nic_type;
	q->non_tso_max_pkt_len = (m->nic.nic_type == HINIC3_NIC_TYPE_SP230) ?
					 HINIC3_MAX_JUMBO_FRAME_SIZE : MAX_SINGLE_SGE_SIZE;
	q->tx_free_loop = (uint16_t)m->nic.config.tx_free_loop;

	memset(t->tx_info, 0, (size_t)depth * sizeof(*t->tx_info));
	memset(t->wqe, FZ_M_RING_POISON, (size_t)depth * q->wqebb_size);
	memset(t->ci, 0, RTE_CACHE_LINE_SIZE);
	memset(t->db, 0, 4096);
	for (i = 0; i < (size_t)depth; i++)
		t->tx_info[i].wqebb_cnt = 0;
}

/*
 * The hardware has consumed everything that was written: store the producer
 * index where hinic3_get_sq_hw_ci() reads it. The driver's macros are used in
 * reverse so the value survives whichever byte order the build selected
 * (with -DHW_CONVERT_ENDIAN they are the identity).
 */
void fz_m_txq_complete(struct fz_mock *m)
{
	struct hinic3_txq *q = &m->txq.q;
	uint16_t v = (uint16_t)(q->prod_idx & q->q_mask);

	*(m->txq.ci) = (uint16_t)hinic3_hw_cpu16(v);
}

/* Free what the PMD still holds. This is teardown, not a driver path: a
 * bounded loop of our own instead of hinic3_free_txq_mbufs(), which would
 * spin forever on an entry whose wqebb_cnt is zero. */
void fz_m_txq_release(struct fz_mock *m)
{
	struct fz_m_txq *t = &m->txq;
	uint32_t i;

	if (t->tx_info == NULL)
		return;
	for (i = 0; i < FZ_M_DEPTH_MAX; i++) {
		if (t->tx_info[i].cpy_mbuf != NULL) {
			rte_pktmbuf_free(t->tx_info[i].cpy_mbuf);
			t->tx_info[i].cpy_mbuf = NULL;
		}
		if (t->tx_info[i].mbuf != NULL) {
			rte_pktmbuf_free(t->tx_info[i].mbuf);
			t->tx_info[i].mbuf = NULL;
		}
		t->tx_info[i].wqebb_cnt = 0;
	}
}

/* ---- the fake receive queue ------------------------------------------------- */

int fz_m_rxq_setup(struct fz_mock *m, uint32_t n_cqe)
{
	struct fz_m_rxq *r = &m->rxq;
	struct hinic3_rxq *q = &r->q;
	uint32_t want = m->rxq.depth ? m->rxq.depth : FZ_M_DEPTH_DEFAULT;
	uint32_t buf_size = 0;
	uint16_t depth, i;
	int err;

	if (n_cqe > FZ_M_DEPTH_MAX)
		return -EINVAL;
	while (want < n_cqe)
		want <<= 1;
	/* the integrated form goes by the consumer index, which cannot say
	 * "the ring is full": one slot has to stay unused */
	if (r->integrated)
		while (want <= n_cqe)
			want <<= 1;
	if (want > FZ_M_DEPTH_MAX)
		return -EINVAL;
	depth = (uint16_t)want;

	err = hinic3_convert_rx_buf_size(m->data_room - RTE_PKTMBUF_HEADROOM, &buf_size);
	if (err != 0)
		return err;

	fz_m_rxq_release(m);
	memset(q, 0, sizeof(*q));
	q->nic_dev = &m->nic;
	q->rx_info = r->rx_info;
	q->rx_cqe = r->cqe;
	q->mb_pool = m->mp;
	q->port_id = 0;
	q->q_id = 0;
	q->local_qid = 0;
	q->q_depth = depth;
	q->q_mask = depth - 1;
	q->cons_idx = 0;
	q->prod_idx = depth;             /* every slot is posted */
	q->delta = 1;                    /* no free wqebbs: rearm does nothing */
	q->next_to_update = 0;
	q->rx_free_thresh = m->cfg.rx_free_thresh ? m->cfg.rx_free_thresh :
						    FZ_M_RX_FREE_THRESH;
	q->rxinfo_align_end = (uint16_t)(depth - q->rx_free_thresh);
	q->wait_time_cycle = 0;          /* never skip a poll */
	q->rx_empty_loop = 0;            /* stop at the first empty entry */
	q->rx_dma_align = 0;
	q->is_sp560_nic = (m->nic.nic_type == HINIC3_NIC_TYPE_SP560) ? 1 : 0;
	q->hw_cons_idx = 0;
	q->prefetch_flag = false;
	q->warmup_done = 0;
	q->buf_len = (uint16_t)buf_size;
	q->rx_buff_shift = (uint32_t)ilog2(q->buf_len);
	/* hinic3_pmd_ethdev.c:1553-1564 */
	if (r->integrated)
		q->wqe_type = HINIC3_COMPACT_RQ_WQE;
	else if (buf_size >= 4096 && buf_size < 16384)
		q->wqe_type = HINIC3_EXTEND_RQ_WQE;
	else
		q->wqe_type = HINIC3_NORMAL_RQ_WQE;
	q->wqebb_shift = (uint16_t)(HINIC3_RQ_WQEBB_SHIFT + q->wqe_type);
	q->wqebb_size = (uint16_t)(1u << q->wqebb_shift);
	q->is_scattered_rx =
		(m->data.dev_conf.rxmode.offloads & RTE_ETH_RX_OFFLOAD_SCATTER) ? 1 : 0;
	q->queue_buf_vaddr = r->wqe;
	q->db_addr = r->db;
	q->rq_ci = r->ci_wb;
	q->cqe_start_vaddr = r->cqe;
	q->cqe_addrs = r->integrated ? r->cqe_addrs : NULL;
	m->nic.rx_buff_len = q->buf_len;

	memset(r->rx_info, 0, ((size_t)depth + FZ_M_RX_PAD) * sizeof(*r->rx_info));
	memset(r->done, 0, FZ_M_DEPTH_MAX);
	memset(r->cqe, 0, (size_t)depth * sizeof(*r->cqe));
	memset(r->ci_wb, 0, sizeof(*r->ci_wb));
	memset(r->wqe, FZ_M_RING_POISON, (size_t)depth * 64);
	memset(r->db, 0, 4096);

	for (i = 0; i < depth; i++) {
		struct rte_mbuf *mb = rte_pktmbuf_alloc(m->mp);

		if (mb == NULL) {
			fz_m_rxq_release(m);
			return -ENOMEM;
		}
		mb->data_off = RTE_PKTMBUF_HEADROOM;   /* what rearm would set */
		mb->port = 0;
		mb->ol_flags = 0;
		r->rx_info[i].mbuf = mb;
		if (r->integrated)
			r->cqe_addrs[i] = (uint8_t *)mb->buf_addr + mb->data_off;
	}
	r->depth = depth;
	return 0;
}

void fz_m_rxq_release(struct fz_mock *m)
{
	struct fz_m_rxq *r = &m->rxq;
	uint32_t i;

	if (r->rx_info == NULL)
		return;
	for (i = 0; i < FZ_M_DEPTH_MAX + FZ_M_RX_PAD; i++) {
		/* a slot the receive function handed out was freed by the
		 * caller (done != 0) */
		if (r->rx_info[i].mbuf != NULL &&
		    (r->done == NULL || i >= FZ_M_DEPTH_MAX || r->done[i] == 0)) {
			rte_pktmbuf_free(r->rx_info[i].mbuf);
			r->rx_info[i].mbuf = NULL;
		}
	}
}

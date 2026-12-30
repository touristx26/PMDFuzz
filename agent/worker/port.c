/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * pmdfuzz-worker: the port. Discovery, capabilities, the flag table the
 * console mirrors, configuration and statistics.
 */
#include "worker.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <rte_errno.h>

/* ---- flag table ------------------------------------------------------------ */

/*
 * One list per namespace; the entries follow the DPDK headers, so a renamed
 * or removed macro breaks the build instead of silently disappearing from
 * the table the console uses to build cases.
 */
#define FZ_MBUF_TX_FLAGS(X) \
	X(RTE_MBUF_F_TX_OUTER_UDP_CKSUM) \
	X(RTE_MBUF_F_TX_UDP_SEG) \
	X(RTE_MBUF_F_TX_SEC_OFFLOAD) \
	X(RTE_MBUF_F_TX_MACSEC) \
	X(RTE_MBUF_F_TX_TUNNEL_VXLAN) \
	X(RTE_MBUF_F_TX_TUNNEL_GRE) \
	X(RTE_MBUF_F_TX_TUNNEL_IPIP) \
	X(RTE_MBUF_F_TX_TUNNEL_GENEVE) \
	X(RTE_MBUF_F_TX_TUNNEL_MPLSINUDP) \
	X(RTE_MBUF_F_TX_TUNNEL_VXLAN_GPE) \
	X(RTE_MBUF_F_TX_TUNNEL_GTP) \
	X(RTE_MBUF_F_TX_TUNNEL_ESP) \
	X(RTE_MBUF_F_TX_TUNNEL_IP) \
	X(RTE_MBUF_F_TX_TUNNEL_UDP) \
	X(RTE_MBUF_F_TX_TUNNEL_MASK) \
	X(RTE_MBUF_F_TX_QINQ) \
	X(RTE_MBUF_F_TX_TCP_SEG) \
	X(RTE_MBUF_F_TX_IEEE1588_TMST) \
	X(RTE_MBUF_F_TX_L4_NO_CKSUM) \
	X(RTE_MBUF_F_TX_TCP_CKSUM) \
	X(RTE_MBUF_F_TX_SCTP_CKSUM) \
	X(RTE_MBUF_F_TX_UDP_CKSUM) \
	X(RTE_MBUF_F_TX_L4_MASK) \
	X(RTE_MBUF_F_TX_IP_CKSUM) \
	X(RTE_MBUF_F_TX_IPV4) \
	X(RTE_MBUF_F_TX_IPV6) \
	X(RTE_MBUF_F_TX_VLAN) \
	X(RTE_MBUF_F_TX_OUTER_IP_CKSUM) \
	X(RTE_MBUF_F_TX_OUTER_IPV4) \
	X(RTE_MBUF_F_TX_OUTER_IPV6)

#define FZ_MBUF_RX_FLAGS(X) \
	X(RTE_MBUF_F_RX_VLAN) \
	X(RTE_MBUF_F_RX_RSS_HASH) \
	X(RTE_MBUF_F_RX_FDIR) \
	X(RTE_MBUF_F_RX_L4_CKSUM_BAD) \
	X(RTE_MBUF_F_RX_IP_CKSUM_BAD) \
	X(RTE_MBUF_F_RX_OUTER_IP_CKSUM_BAD) \
	X(RTE_MBUF_F_RX_VLAN_STRIPPED) \
	X(RTE_MBUF_F_RX_IP_CKSUM_GOOD) \
	X(RTE_MBUF_F_RX_L4_CKSUM_GOOD) \
	X(RTE_MBUF_F_RX_IEEE1588_PTP) \
	X(RTE_MBUF_F_RX_IEEE1588_TMST) \
	X(RTE_MBUF_F_RX_FDIR_ID) \
	X(RTE_MBUF_F_RX_FDIR_FLX) \
	X(RTE_MBUF_F_RX_QINQ_STRIPPED) \
	X(RTE_MBUF_F_RX_LRO) \
	X(RTE_MBUF_F_RX_SEC_OFFLOAD) \
	X(RTE_MBUF_F_RX_SEC_OFFLOAD_FAILED) \
	X(RTE_MBUF_F_RX_QINQ) \
	X(RTE_MBUF_F_RX_OUTER_L4_CKSUM_BAD) \
	X(RTE_MBUF_F_RX_OUTER_L4_CKSUM_GOOD) \
	X(RTE_MBUF_F_RX_IP_CKSUM_MASK) \
	X(RTE_MBUF_F_RX_L4_CKSUM_MASK) \
	X(RTE_MBUF_F_RX_OUTER_L4_CKSUM_MASK)

#define FZ_ETH_TX_OFFLOAD_FLAGS(X) \
	X(RTE_ETH_TX_OFFLOAD_VLAN_INSERT) \
	X(RTE_ETH_TX_OFFLOAD_IPV4_CKSUM) \
	X(RTE_ETH_TX_OFFLOAD_UDP_CKSUM) \
	X(RTE_ETH_TX_OFFLOAD_TCP_CKSUM) \
	X(RTE_ETH_TX_OFFLOAD_SCTP_CKSUM) \
	X(RTE_ETH_TX_OFFLOAD_TCP_TSO) \
	X(RTE_ETH_TX_OFFLOAD_UDP_TSO) \
	X(RTE_ETH_TX_OFFLOAD_OUTER_IPV4_CKSUM) \
	X(RTE_ETH_TX_OFFLOAD_QINQ_INSERT) \
	X(RTE_ETH_TX_OFFLOAD_VXLAN_TNL_TSO) \
	X(RTE_ETH_TX_OFFLOAD_GRE_TNL_TSO) \
	X(RTE_ETH_TX_OFFLOAD_IPIP_TNL_TSO) \
	X(RTE_ETH_TX_OFFLOAD_GENEVE_TNL_TSO) \
	X(RTE_ETH_TX_OFFLOAD_MACSEC_INSERT) \
	X(RTE_ETH_TX_OFFLOAD_MT_LOCKFREE) \
	X(RTE_ETH_TX_OFFLOAD_MULTI_SEGS) \
	X(RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE) \
	X(RTE_ETH_TX_OFFLOAD_SECURITY) \
	X(RTE_ETH_TX_OFFLOAD_UDP_TNL_TSO) \
	X(RTE_ETH_TX_OFFLOAD_IP_TNL_TSO) \
	X(RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM) \
	X(RTE_ETH_TX_OFFLOAD_SEND_ON_TIMESTAMP)

#define FZ_ETH_RX_OFFLOAD_FLAGS(X) \
	X(RTE_ETH_RX_OFFLOAD_VLAN_STRIP) \
	X(RTE_ETH_RX_OFFLOAD_IPV4_CKSUM) \
	X(RTE_ETH_RX_OFFLOAD_UDP_CKSUM) \
	X(RTE_ETH_RX_OFFLOAD_TCP_CKSUM) \
	X(RTE_ETH_RX_OFFLOAD_TCP_LRO) \
	X(RTE_ETH_RX_OFFLOAD_QINQ_STRIP) \
	X(RTE_ETH_RX_OFFLOAD_OUTER_IPV4_CKSUM) \
	X(RTE_ETH_RX_OFFLOAD_MACSEC_STRIP) \
	X(RTE_ETH_RX_OFFLOAD_VLAN_FILTER) \
	X(RTE_ETH_RX_OFFLOAD_VLAN_EXTEND) \
	X(RTE_ETH_RX_OFFLOAD_SCATTER) \
	X(RTE_ETH_RX_OFFLOAD_TIMESTAMP) \
	X(RTE_ETH_RX_OFFLOAD_SECURITY) \
	X(RTE_ETH_RX_OFFLOAD_KEEP_CRC) \
	X(RTE_ETH_RX_OFFLOAD_SCTP_CKSUM) \
	X(RTE_ETH_RX_OFFLOAD_OUTER_UDP_CKSUM) \
	X(RTE_ETH_RX_OFFLOAD_RSS_HASH) \
	X(RTE_ETH_RX_OFFLOAD_BUFFER_SPLIT)

#define FZ_ETH_RSS_FLAGS(X) \
	X(RTE_ETH_RSS_IPV4) \
	X(RTE_ETH_RSS_FRAG_IPV4) \
	X(RTE_ETH_RSS_NONFRAG_IPV4_TCP) \
	X(RTE_ETH_RSS_NONFRAG_IPV4_UDP) \
	X(RTE_ETH_RSS_NONFRAG_IPV4_SCTP) \
	X(RTE_ETH_RSS_NONFRAG_IPV4_OTHER) \
	X(RTE_ETH_RSS_IPV6) \
	X(RTE_ETH_RSS_FRAG_IPV6) \
	X(RTE_ETH_RSS_NONFRAG_IPV6_TCP) \
	X(RTE_ETH_RSS_NONFRAG_IPV6_UDP) \
	X(RTE_ETH_RSS_NONFRAG_IPV6_SCTP) \
	X(RTE_ETH_RSS_NONFRAG_IPV6_OTHER) \
	X(RTE_ETH_RSS_L2_PAYLOAD) \
	X(RTE_ETH_RSS_IPV6_EX) \
	X(RTE_ETH_RSS_IPV6_TCP_EX) \
	X(RTE_ETH_RSS_IPV6_UDP_EX) \
	X(RTE_ETH_RSS_PORT) \
	X(RTE_ETH_RSS_VXLAN) \
	X(RTE_ETH_RSS_GENEVE) \
	X(RTE_ETH_RSS_NVGRE) \
	X(RTE_ETH_RSS_GTPU) \
	X(RTE_ETH_RSS_ETH) \
	X(RTE_ETH_RSS_S_VLAN) \
	X(RTE_ETH_RSS_C_VLAN) \
	X(RTE_ETH_RSS_ESP) \
	X(RTE_ETH_RSS_AH) \
	X(RTE_ETH_RSS_L2TPV3) \
	X(RTE_ETH_RSS_PFCP) \
	X(RTE_ETH_RSS_PPPOE) \
	X(RTE_ETH_RSS_ECPRI) \
	X(RTE_ETH_RSS_MPLS) \
	X(RTE_ETH_RSS_IPV4_CHKSUM) \
	X(RTE_ETH_RSS_L4_CHKSUM) \
	X(RTE_ETH_RSS_L2TPV2) \
	X(RTE_ETH_RSS_IPV6_FLOW_LABEL) \
	X(RTE_ETH_RSS_LEVEL_PMD_DEFAULT) \
	X(RTE_ETH_RSS_LEVEL_OUTERMOST) \
	X(RTE_ETH_RSS_LEVEL_INNERMOST) \
	X(RTE_ETH_RSS_L3_SRC_ONLY) \
	X(RTE_ETH_RSS_L3_DST_ONLY) \
	X(RTE_ETH_RSS_L4_SRC_ONLY) \
	X(RTE_ETH_RSS_L4_DST_ONLY) \
	X(RTE_ETH_RSS_L2_SRC_ONLY) \
	X(RTE_ETH_RSS_L2_DST_ONLY)

#define FZ_FLAG_ENTRY(name) { (uint64_t)(name), #name },

static const struct fz_kv_u64 fz_flags[] = {
	FZ_MBUF_TX_FLAGS(FZ_FLAG_ENTRY)
	FZ_MBUF_RX_FLAGS(FZ_FLAG_ENTRY)
	FZ_ETH_TX_OFFLOAD_FLAGS(FZ_FLAG_ENTRY)
	FZ_ETH_RX_OFFLOAD_FLAGS(FZ_FLAG_ENTRY)
	FZ_ETH_RSS_FLAGS(FZ_FLAG_ENTRY)
};

const struct fz_kv_u64 *fz_flag_table(uint32_t *n)
{
	*n = (uint32_t)(sizeof(fz_flags) / sizeof(fz_flags[0]));
	return fz_flags;
}

/* ---- discovery ------------------------------------------------------------ */

int fz_port_find(struct fz_worker *w)
{
	int rc;

	rc = rte_eth_dev_get_port_by_name(w->bdf, &w->port_id);
	if (rc != 0) {
		fprintf(stderr, "pmdfuzz-worker: no port named %s: %s\n",
			w->bdf, rte_strerror(-rc));
		return -1;
	}
	rc = rte_eth_dev_info_get(w->port_id, &w->dev_info);
	if (rc != 0) {
		fprintf(stderr, "pmdfuzz-worker: cannot read %s info: %s\n",
			w->bdf, rte_strerror(-rc));
		return -1;
	}
	w->socket_id = rte_eth_dev_socket_id(w->port_id);
	if (rte_eth_link_get(w->port_id, &w->last_link) == 0)
		w->link_known = 1;
	return 0;
}

int fz_pool_create(struct fz_worker *w)
{
	char name[RTE_MEMPOOL_NAMESIZE];
	unsigned n = w->mbuf_count ? w->mbuf_count : 8191;
	unsigned cache = w->mbuf_cache ? w->mbuf_cache : 256;
	uint16_t room = w->data_room ? (uint16_t)w->data_room
				     : (uint16_t)RTE_MBUF_DEFAULT_BUF_SIZE;
	uint16_t priv = (uint16_t)w->priv_size;
	int socket = w->socket_id >= 0 ? w->socket_id : (int)rte_socket_id();

	if (cache > RTE_MEMPOOL_CACHE_MAX_SIZE)
		cache = RTE_MEMPOOL_CACHE_MAX_SIZE;
	if (n < 64)
		n = 64;
	snprintf(name, sizeof(name), "fz_%d", (int)getpid());
	w->pool = rte_pktmbuf_pool_create(name, n, cache, priv, room, socket);
	if (w->pool == NULL) {
		fprintf(stderr, "pmdfuzz-worker: cannot create the mbuf pool: %s\n",
			rte_strerror(rte_errno));
		return -1;
	}
	return 0;
}

void fz_pool_destroy(struct fz_worker *w)
{
	if (w->pool != NULL) {
		rte_mempool_free(w->pool);
		w->pool = NULL;
	}
}

/* ---- capabilities --------------------------------------------------------- */

void fz_port_fill_info(struct fz_worker *w, struct fz_worker_info *info)
{
	const struct rte_eth_dev_info *di = &w->dev_info;
	struct rte_ether_addr mac;
	uint32_t ptypes[32];
	int n;

	memset(info, 0, sizeof(*info));
	info->dpdk_version = (uint32_t)RTE_VERSION;
	info->build_flags = 0;
#ifdef FZ_BUILD_HAS_ASAN
	info->build_flags |= FZ_BUILD_ASAN | FZ_BUILD_POISON;
#endif
#ifdef FZ_BUILD_HAS_UBSAN
	info->build_flags |= FZ_BUILD_UBSAN;
#endif
#ifdef FZ_COVERAGE
	info->build_flags |= FZ_BUILD_COV;
#endif
#ifdef RTE_LIBRTE_MBUF_DEBUG
	info->build_flags |= FZ_BUILD_MBUF_DEBUG;
#endif
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
	info->build_flags |= FZ_BUILD_MEMPOOL_DEBUG;
#endif
	info->flags = FZ_WF_HAS_INDIRECT | FZ_WF_HAS_EXTBUF | FZ_WF_HAS_CLONE |
		      FZ_WF_HAS_CANARY | FZ_WF_HAS_LOG_CAPTURE | FZ_WF_HAS_FLOW;
	if (fz_cov_map_size() > 0)
		info->flags |= FZ_WF_HAS_COV;
	info->cov_map_size = fz_cov_map_size();

	info->max_rx_queues = di->max_rx_queues;
	info->max_tx_queues = di->max_tx_queues;
	info->min_rx_desc = di->rx_desc_lim.nb_min;
	info->max_rx_desc = di->rx_desc_lim.nb_max;
	info->min_tx_desc = di->tx_desc_lim.nb_min;
	info->max_tx_desc = di->tx_desc_lim.nb_max;
	info->min_mtu = di->min_mtu;
	info->max_mtu = di->max_mtu;
	info->max_lro_pkt_size = di->max_lro_pkt_size;
	info->reta_size = di->reta_size;
	info->rx_offload_capa = di->rx_offload_capa;
	info->tx_offload_capa = di->tx_offload_capa;
	info->rss_offload_capa = di->flow_type_rss_offloads;
	info->port_id = w->port_id;
	info->mempool_mbufs = w->pool != NULL ? w->pool->size : 0;
	info->mempool_cache = w->pool != NULL ? w->pool->cache_size : 0;
	info->data_room_size = w->pool != NULL
		? rte_pktmbuf_data_room_size(w->pool) : 0;
	info->priv_size = w->pool != NULL
		? ((struct rte_pktmbuf_pool_private *)rte_mempool_get_priv(w->pool))->mbuf_priv_size
		: 0;
	info->headroom = RTE_PKTMBUF_HEADROOM;
	info->tag_key = w->tag_key;

	snprintf(info->dpdk_version_str, sizeof(info->dpdk_version_str), "%s",
		 rte_version());
	snprintf(info->pmd_name, sizeof(info->pmd_name), "%s",
		 di->driver_name != NULL ? di->driver_name : "");
	snprintf(info->bdf, sizeof(info->bdf), "%s", w->bdf);
#ifdef FZ_DPDK_GIT_HASH
	snprintf(info->git_hash, sizeof(info->git_hash), "%s", FZ_DPDK_GIT_HASH);
#endif
	if (rte_eth_macaddr_get(w->port_id, &mac) == 0)
		memcpy(info->mac, mac.addr_bytes, sizeof(info->mac));

	n = rte_eth_dev_get_supported_ptypes(w->port_id, RTE_PTYPE_ALL_MASK,
					     ptypes, (int)(sizeof(ptypes) /
							   sizeof(ptypes[0])));
	if (n > 0) {
		if ((uint32_t)n > sizeof(info->ptypes) / sizeof(info->ptypes[0]))
			n = (int)(sizeof(info->ptypes) / sizeof(info->ptypes[0]));
		memcpy(info->ptypes, ptypes, (size_t)n * sizeof(ptypes[0]));
		info->n_ptypes = (uint32_t)n;
	}
}

/* ---- statistics ----------------------------------------------------------- */

void fz_port_refresh_xstats(struct fz_worker *w)
{
	int n;
	int got;
	uint32_t i;

	n = rte_eth_xstats_get_names(w->port_id, NULL, 0);
	if (n < 0)
		n = 0;
	if ((uint32_t)n > w->xstats_cap) {
		uint32_t cap = (uint32_t)n;

		free(w->xstats);
		free(w->xs_names);
		free(w->xs_tmp);
		free(w->xs_vals);
		free(w->xs_before);
		w->xstats = calloc(cap, sizeof(*w->xstats));
		w->xs_names = calloc(cap, sizeof(*w->xs_names));
		w->xs_tmp = calloc(cap, sizeof(*w->xs_tmp));
		w->xs_vals = calloc(cap, sizeof(*w->xs_vals));
		w->xs_before = calloc(cap, sizeof(*w->xs_before));
		if (w->xstats == NULL || w->xs_names == NULL || w->xs_tmp == NULL ||
		    w->xs_vals == NULL || w->xs_before == NULL) {
			free(w->xstats);
			free(w->xs_names);
			free(w->xs_tmp);
			free(w->xs_vals);
			free(w->xs_before);
			w->xstats = NULL;
			w->xs_names = NULL;
			w->xs_tmp = NULL;
			w->xs_vals = NULL;
			w->xs_before = NULL;
			w->xstats_cap = 0;
			w->n_xstats = 0;
			return;
		}
		w->xstats_cap = cap;
	}
	if (n == 0) {
		w->n_xstats = 0;
		return;
	}
	got = rte_eth_xstats_get_names(w->port_id, w->xs_names, (unsigned int)n);
	if (got < 0)
		got = 0;
	if (got > n)
		got = n;
	for (i = 0; i < (uint32_t)got; i++) {
		w->xstats[i].id = i;
		snprintf(w->xstats[i].name, sizeof(w->xstats[i].name), "%s",
			 w->xs_names[i].name);
	}
	w->n_xstats = (uint32_t)got;
}

/* Copy the current values into `values` (w->n_xstats entries); returns how
 * many were read. */
uint32_t fz_port_xstats_snapshot(struct fz_worker *w, uint64_t *values)
{
	int n;
	uint32_t i;

	if (w->n_xstats == 0)
		return 0;
	n = rte_eth_xstats_get(w->port_id, w->xs_tmp, w->n_xstats);
	if (n < 0)
		return 0;
	if ((uint32_t)n > w->n_xstats)
		n = (int)w->n_xstats;
	for (i = 0; i < (uint32_t)n; i++)
		values[i] = w->xs_tmp[i].value;
	return (uint32_t)n;
}

/* ---- configuration -------------------------------------------------------- */

int fz_port_apply_cfg(struct fz_worker *w, const struct fz_port_cfg *cfg,
		      int force, struct fz_configure_ack *ack)
{
	struct rte_eth_conf conf;
	struct rte_eth_rxconf rxconf;
	struct rte_eth_txconf txconf;
	unsigned int socket;
	int new_pool = (cfg->flags & FZ_CFG_F_NEW_POOL) != 0;
	int rc;
	uint16_t q;

	memset(ack, 0, sizeof(*ack));
	/* a stopped port (an operation stopped it) is brought back up the
	 * same way a changed configuration is: every case starts with the
	 * port running */
	if (w->cfg_valid && w->started && !force && !new_pool &&
	    memcmp(&w->cur_cfg, cfg, sizeof(*cfg)) == 0) {
		ack->applied = *cfg;
		return 0;
	}

	if (w->started) {
		rte_eth_dev_stop(w->port_id);
		w->started = 0;
	}
	fz_flows_forget(w);
	if (new_pool && w->pool != NULL) {
		rte_mempool_free(w->pool);
		w->pool = NULL;
	}
	if (w->pool == NULL && fz_pool_create(w) < 0) {
		ack->status = 1;
		ack->err = rte_errno;
		snprintf(ack->message, sizeof(ack->message),
			 "cannot create the mbuf pool: %s", rte_strerror(rte_errno));
		w->cfg_valid = 0;
		return -1;
	}
	socket = w->socket_id >= 0 ? (unsigned int)w->socket_id : FZ_W_SOCKET_ANY;

	memset(&conf, 0, sizeof(conf));
	conf.link_speeds = RTE_ETH_LINK_SPEED_AUTONEG;
	conf.rxmode.mtu = cfg->mtu ? cfg->mtu : RTE_ETHER_MTU;
	conf.rxmode.offloads = cfg->rx_offloads;
	conf.rxmode.max_lro_pkt_size = cfg->max_lro_pkt_size;
	conf.txmode.offloads = cfg->tx_offloads;
	conf.txmode.pvid = cfg->pvid;
	conf.lpbk_mode = cfg->lpbk_mode;
	if (cfg->adv_flags & FZ_ADV_F_RX_RSS) {
		conf.rx_adv_conf.rss_conf.rss_hf = cfg->rss_hf;
		conf.rx_adv_conf.rss_conf.algorithm = RTE_ETH_HASH_FUNCTION_DEFAULT;
	}

	rc = rte_eth_dev_configure(w->port_id, cfg->nb_rx_q, cfg->nb_tx_q, &conf);
	if (rc != 0)
		goto fail;

	rxconf = w->dev_info.default_rxconf;
	if (cfg->rx_free_thresh != 0)
		rxconf.rx_free_thresh = cfg->rx_free_thresh;
	if (cfg->rx_drop_en != 0)
		rxconf.rx_drop_en = 1;
	txconf = w->dev_info.default_txconf;
	if (cfg->tx_free_thresh != 0)
		txconf.tx_free_thresh = cfg->tx_free_thresh;
	if (cfg->tx_rs_thresh != 0)
		txconf.tx_rs_thresh = cfg->tx_rs_thresh;

	for (q = 0; q < cfg->nb_rx_q; q++) {
		rc = rte_eth_rx_queue_setup(w->port_id, q, cfg->nb_rx_desc,
					    socket, &rxconf, w->pool);
		if (rc != 0)
			goto fail;
	}
	for (q = 0; q < cfg->nb_tx_q; q++) {
		rc = rte_eth_tx_queue_setup(w->port_id, q, cfg->nb_tx_desc,
					    socket, &txconf);
		if (rc != 0)
			goto fail;
	}
	rc = rte_eth_dev_start(w->port_id);
	if (rc != 0)
		goto fail;

	w->started = 1;
	w->nb_rx_q = cfg->nb_rx_q;
	w->nb_tx_q = cfg->nb_tx_q;
	w->cur_cfg = *cfg;
	w->cfg_valid = 1;
	/* queue limits and counters can change with the configuration */
	if (rte_eth_dev_info_get(w->port_id, &w->dev_info) != 0) {
		/* keep what we had; the port is up either way */
	}
	fz_port_refresh_xstats(w);
	if (rte_eth_link_get(w->port_id, &w->last_link) == 0)
		w->link_known = 1;
	ack->reconfigured = 1;
	ack->applied = *cfg;
	return 0;

fail:
	ack->status = 1;
	ack->err = rc < 0 ? -rc : rc;
	snprintf(ack->message, sizeof(ack->message), "configure failed: %s",
		 rte_strerror(rc < 0 ? -rc : rc));
	w->cfg_valid = 0;
	return -1;
}

/* ---- link and device state ------------------------------------------------ */

void fz_port_check_link(struct fz_worker *w, struct fz_run *run, int was_down)
{
	struct rte_eth_link link;
	int removed;

	removed = rte_eth_dev_is_removed(w->port_id);
	if (removed > 0) {
		if (!w->removed_reported) {
			w->removed_reported = 1;
			fz_send_event(w, FZ_EV_DEV_REMOVED, 0, "port %s was removed",
				      w->bdf);
		}
		if (run != NULL)
			fz_run_anomaly(run, FZ_ANOM_DEV_REMOVED, FZ_SEV_CRIT,
				       "the device was removed");
		return;
	}
	if (rte_eth_link_get(w->port_id, &link) != 0)
		return;
	if (!w->link_known || link.link_status != w->last_link.link_status) {
		w->link_known = 1;
		w->last_link = link;
		fz_send_event(w, FZ_EV_LINK, 0, "%s %uMb/s",
			      link.link_status ? "up" : "down", link.link_speed);
	}
	if (run != NULL && !link.link_status)
		fz_run_anomaly(run, FZ_ANOM_LINK_DOWN,
			       was_down ? FZ_SEV_INFO : FZ_SEV_WARN,
			       "link is down");
}

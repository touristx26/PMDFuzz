/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Shims for the DPDK API surface the worker uses.
 *
 * Written against DPDK 24.11. Two kinds of things live here:
 *   - build-flag detection reported in HELLO_ACK;
 *   - optional ethdev entry points, declared weak so that the worker links
 *     against trees that do not have them and simply reports ENOTSUP.
 */
#ifndef FZ_WORKER_COMPAT_H
#define FZ_WORKER_COMPAT_H

#include <stdint.h>

#include <rte_common.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_version.h>

/* ---- sanitizer detection -------------------------------------------------- */

#if defined(__has_feature)
#  if __has_feature(address_sanitizer)
#    define FZ_BUILD_HAS_ASAN 1
#  endif
#  if __has_feature(undefined_behavior_sanitizer)
#    define FZ_BUILD_HAS_UBSAN 1
#  endif
#endif
#if !defined(FZ_BUILD_HAS_ASAN) && defined(__SANITIZE_ADDRESS__)
#  define FZ_BUILD_HAS_ASAN 1
#endif

/* ---- optional entry points ------------------------------------------------ */

#if defined(__GNUC__) || defined(__clang__)
#  define FZ_WEAK __attribute__((weak))
#else
#  define FZ_WEAK
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Queue "off" state (the queue is full). Added in DPDK 21.05 as experimental. */
int rte_eth_dev_is_rx_queue_off(uint16_t port_id, uint16_t queue_id) FZ_WEAK;
int rte_eth_dev_is_tx_queue_off(uint16_t port_id, uint16_t queue_id) FZ_WEAK;

/* VLAN offload bits (RTE_ETH_VLAN_*_OFFLOAD). 24.11 has them; older trees
 * have rte_eth_vlan_offload_set() with different flag names instead. */
int rte_eth_dev_set_vlan_offload(uint16_t port_id, int offload_mask) FZ_WEAK;
int rte_eth_dev_set_vlan_tpid(uint16_t port_id, uint16_t tpid, int on) FZ_WEAK;

/* UDP tunnel port removal: rte_eth_dev_udp_tunnel_port_delete() in 24.11,
 * rte_eth_dev_udp_tunnel_port_del() before that. */
struct rte_eth_udp_tunnel;
int rte_eth_dev_udp_tunnel_port_delete(uint16_t port_id,
				       struct rte_eth_udp_tunnel *tunnel_udp) FZ_WEAK;

#ifdef __cplusplus
}
#endif

#endif /* FZ_WORKER_COMPAT_H */

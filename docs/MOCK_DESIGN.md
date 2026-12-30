# pmdfuzz-mock: the no-hardware backend

`pmdfuzz-mock` drives the hinic3 PMD against the vendor's unit-test mock, so
the transmit path, the receive path and the control plane can be fuzzed
without a NIC. It speaks the same wire protocol as `pmdfuzz-worker` on fd 3,
reports through the same shared page on fd 4, and answers `HELLO`,
`CONFIGURE`, `CASE_BATCH`, `COV_SYNC`, `COV_GET`, `PING` and `CLOSE`.

- `agent/mock/` the harness (C), `agent/mock/sources.mk` its build variables
- `scripts/build_mock.sh` the DPDK build it needs and the link
- `pmdfuzz/mock/` (Python) builds the completion entries the harness injects

Driver citations are `file:line` in the hinic3 repository, branch
`hinic3_master`, commit `0a8ab69` (see `docs/PMD_NOTES.md`).

## 1. How it reuses the vendor unit-test mock

The driver repository ships a unit-test framework that runs the PMD without
hardware (`test/`, 22.5k lines). The harness is built the same way:

| vendor step | where | what the mock does |
|---|---|---|
| `test/test_hinic3_mock.c` defines 50 `__wrap_*` functions and their control variables | `test/test_hinic3_mock.c`, `test/test_hinic3_mock.h` | compiled into `pmdfuzz-mock`; the header is included for the control variables and for `hinic3_pmd_ops` / `hinic3_pmd_vf_ops` |
| `-Wl,--wrap=<sym>` for those symbols | `test/meson.build:31`, `install_ut.sh:223` | `MOCK_WRAP_SYMS` in `agent/mock/sources.mk`, the same 50 names (the script checks the list against the file) |
| `objcopy --globalize-symbol` on `hinic3_pmd_ethdev.o` | `install_ut.sh:50-77` | `scripts/build_mock.sh` step 4, the same five symbols (`hinic3_pmd_ops`, `hinic3_pmd_vf_ops`, `hinic3_xstats_calc_num`, `hinic3_find_vlan_filter`, `hinic3_store_vlan_filter`) |
| `-fno-inline` for the driver | `install_ut.sh:43-44` | `scripts/build_mock.sh` step 2 |
| static libraries only | `test/meson.build:4-7` | `-Ddefault_library=static`; `--wrap` only redirects references in objects that are linked into the binary, so a shared `librte_net_hinic3.so` would call its own hardware functions and bypass the mock |
| the tests hand-build `hinic3_txq` / `hinic3_rxq` and call the burst functions | `test/test_hinic3_tx.c:87-230`, `test/test_hinic3_rx.c:110-190` | `fz_mock_dev.c`, same layout, sized for the largest queue the driver accepts |

What the mock layer covers: TCAM and FDIR rules, RSS configuration, VLAN and
MAC and MTU and RX-mode commands, the management and mailbox transports, the
traffic-manager and flow-query hardware calls. What it does not cover: the
queue setup and start/stop paths, the statistics that read the firmware, link
state, interrupts, hairpin, IPsec. The operations that would reach those are
answered `ENOTSUP` (section 6).

## 2. The fake device

`rte_eth_devices[0]` is set up by hand, as the vendor tests do: a zeroed
`rte_pci_device`, `hinic3_hwif`, `cfg_mgmt_info`, `hinic3_hwdev`,
`hinic3_nic_dev`, `hinic3_dcb` and `rte_eth_dev_data`, with
`dev->dev_ops = &hinic3_pmd_ops`. `hinic3_init_rx_ptype_table()` builds the
packet-type table, `dev_infos_get` fills `HELLO_ACK`.

Options come from the open request's `eal_extra`, as `key=value` tokens after
`--` (the mock takes the ones it knows out of the EAL arguments; everything
else is EAL's), or from `--mock-args "k=v ..."`:

| key | values | default | meaning |
|---|---|---|---|
| `model` | `sp620`, `sp560`, `sp230` (case-insensitive) | `sp620` | `nic_dev->nic_type`, the PCI device id, the assumed feature bits |
| `rx_cqe_compact_en` | `0` / `false` / `no` = off | on | the driver's devarg; selects the receive entry form |
| `feature_mask` | integer | derived | overrides `nic_dev->feature_cap` |

Assumed, not read from hardware: the feature bits are
`CSUM|SCTP_CRC|TSO|LRO|RSS|RX_VLAN_FILTER|RX_VLAN_STRIP|TX_VLAN_INSERT|VXLAN_OFFLOAD|FDIR|PROMISC|ALLMULTI|GENEVE_OFFLOAD`,
plus `TX_WQE_COMPACT_TASK|RX_HW_COMPACT_CQE` for `sp230` and `sp560`. The
second part is the same assumption `pmdfuzz.mock.cqe.form_from_eal_extra`
makes. `nic_dev->rss_type.val` is 1, so the compact forms set the RSS flag
(`pmd_view(rss_enabled=True)`), and `rx_csum_en` is
`HINIC3_DEFAULT_RX_CSUM_OFFLOAD`.

`HELLO_ACK` reports `FZ_WF_MOCK | FZ_WF_HAS_INJECT | FZ_WF_HAS_CANARY |
FZ_WF_HAS_CLONE | FZ_WF_HAS_INDIRECT | FZ_WF_HAS_EXTBUF | FZ_WF_HAS_FLOW |
FZ_WF_HAS_LOG_CAPTURE` (plus `FZ_WF_HAS_COV` under `-DFZ_COVERAGE`), pmd name
`net_hinic3`, the label as `bdf`, MAC `00:19:e5:01:02:03`, the offload and RSS
capability masks and limits from `hinic3_dev_info_get()` (there is no
`rte_eth_dev_info_get()` behind it), the packet types from
`dev_supported_ptypes_get()`, a name-to-value table of mbuf flags, ethdev
offloads and RSS types, and the xstats names of section 8.

### CONFIGURE

`fz_m_apply_cfg()` runs, in this order:

1. the checks `rte_eth_dev_configure()` makes before it calls the driver:
   offloads within the capability masks, queue counts within the maximum, MTU
   within `[min_mtu, max_mtu]`, `max_lro_pkt_size` within `[60, 65536]` when
   set;
2. the queue rules of `hinic3_rx_queue_setup()` / `hinic3_tx_queue_setup()`
   (`hinic3_pmd_ethdev.c:1434-1449, 1461-1476, 1763-1779, 1791-1799`): depth
   rounded up to a power of two in `[128, 16384]`, free thresholds below
   `depth - 1`. They are mirrored because the real setup functions allocate
   DMA zones and doorbell addresses from the BAR;
3. the driver's own `hinic3_dev_configure()` through `dev_ops`.

`CONFIGURE_ACK.applied` carries the offload masks read back from
`dev->data->dev_conf`, which is where the driver's first-configure forcing of
`SCATTER` and `MULTI_SEGS` (`hinic3_pmd_ethdev.c:650-654`) shows up. A
configuration is applied again only when the request differs from the previous
request (or `FZ_CFG_F_FORCE`); the case's `cfg` follows the same rule.

## 3. Entry points the harness drives

| path | function | when |
|---|---|---|
| transmit | `hinic3_xmit_pkts` (`hinic3_pmd_tx.c:1376`) | `NIC_F_TX_WQE_COMPACT_TASK` clear (the assumed case for `sp620`) |
| transmit | `hinic3_xmit_pkts_compact_task` (`hinic3_pmd_tx_compact.c:760`) | `sp230`, `sp560` |
| reclaim | `hinic3_tx_done_cleanup` (`hinic3_pmd_tx.c:335`) | after the fake ring completed |
| receive | `hinic3_recv_pkts_compact_cqe` (`hinic3_pmd_rx.c:1518`) | `rx_cqe_compact_en` on (default) |
| receive | `hinic3_recv_pkts_sep_compact_cqe` (`hinic3_pmd_rx.c:1928`) | off, `sp230` or `sp560` |
| receive | `hinic3_recv_pkts` (`hinic3_pmd_rx.c:1711`) | off, anything else |
| control plane | `hinic3_pmd_ops.*` | operations, section 6 |
| flow | `hinic3_flow_ops.validate/create/destroy/flush/query` | `FZ_OP_FLOW_*` |

The selection is the driver's own (`hinic3_pmd_ethdev.c:2712-2740, 5825-5836`)
with `vec_allowed = 0` (the driver never sets it, so the vector receive paths
are unreachable on this branch) and without SW RSS. `rte_eth_tx_done_cleanup()`
is not wired for this PMD (no `.tx_done_cleanup` in the ops table), so the
harness calls the PMD's function directly.

## 4. The receive entry forms

`pmdfuzz.mock.cqe` builds the bytes; the harness only places them.

| form | receive function | where the entry lives | bytes | dword order | owner / done |
|---|---|---|---|---|---|
| `separate` | `hinic3_recv_pkts` | ring slot, 64-byte stride, 32 bytes of fields (`struct hinic3_rq_cqe`) | 8 x u32 | host (little endian) | status bit 31 (`RXDONE`) |
| `sep_compact` | `hinic3_recv_pkts_sep_compact_cqe` | ring slot, same stride | 8 x u32, fields in words 0..2 | host | word 0 bit 31 |
| `compact` | `hinic3_recv_pkts_compact_cqe` | head of the receive buffer (`buf_addr + data_off`) | 16 or 8 | big endian | none is read; the hardware consumer index decides |

Byte order, verified in the driver: it is built with `-DHW_CONVERT_ENDIAN`
(`hinic3/meson.build:16`, `hinic3/Makefile:28`), which makes
`hinic3_hw_cpu32()` the identity (`hinic3/base/hinic3_compat.h:95-107`), so the
ring forms are host order; the integrated entry is converted with
`be32_to_cpu()` unconditionally (`hinic3_pmd_rx.c:1564-1566`). The vendor test
agrees (`test/test_hinic3_rx.c:229-235` writes host order into the ring,
`:1300-1302` writes `cpu_to_be32` into the buffer).

Selection, identical to `pmdfuzz.mock.cqe.form_from_eal_extra`:
`rx_cqe_compact_en` not 0 -> `compact`; otherwise `model` `sp230` or `sp560`
-> `sep_compact`; otherwise `separate`.

What the harness writes for one `FZ_HW_CQE`:

- ring forms: the first 64 bytes go into slot `(cons_idx + n) & q_mask`; a
  shorter entry is zero-extended to the slot, a longer one is cut at 64 (an
  `FZ_ANOM_INTERNAL` note says how many bytes were dropped). Without
  `FZ_HW_F_VERBATIM` word 0 gets bit 31 set and every word is stored through
  `hinic3_hw_be32()` (the identity in the shipped configuration, so the
  driver's `hinic3_hw_cpu32()` reads back the same value in either build).
  With `FZ_HW_F_VERBATIM` the bytes are copied as given and no bit is set: an
  entry without the owner bit is invisible to the receive function.
- `compact`: the first 16 bytes go to the head of the receive buffer of slot
  `(cons_idx + n) & q_mask`; a longer entry is cut at 16 (note), a shorter one
  leaves the rest of the entry area as the fill pattern. No bit is set. The
  harness then advances the consumer index writeback
  (`rxq->rq_ci->dw1.bs.hw_ci`, `hinic3_pmd_rx.c:1471-1496`) to
  `(cons_idx + n_entries) & q_mask`; that is not part of the descriptor, so
  `FZ_HW_F_VERBATIM` does not suppress it.

## 5. One case, from start to end

1. shared page: `BUSY`, the case id, phase `CONFIGURE`; PMD log capture on;
   coverage bitmap cleared.
2. release what the previous case left: mbufs kept by `NO_FREE`, the scratch
   table, the flows (`destroy`), what the PMD still held in the send queue,
   the receive ring, the parents of indirect segments, and the external
   buffers (a buffer whose free callback never ran is an `FZ_ANOM_MBUF_LEAK`).
3. configure if the case's `cfg` differs from the last request.
4. xstats and pool baselines.
5. `BUILD` (transmit role): the packets, built the way `agent/worker/builder.c`
   builds them: normal API first, then the forced fields, with the shadow
   checks that refuse a segment whose buffer cannot hold what the mbuf would
   claim (`FZ_ANOM_BUILD_REJECTED`). Each packet `repeat` times, the list
   `tx.cycles` times.
6. `OPS`: the case's operations.
7. `TX` or `RX` (section 5.1, 5.2), or nothing for `FZ_ROLE_NONE`. The roles
   `RX`, `TX_RX` and `ECHO` need a wire and are refused with `FZ_ST_ERROR`.
8. `CHECK`: free what the harness owns, pool leak and audit, xstats deltas.
9. PMD log lines, coverage ids, status, `CASE_RESULT`.

The shared page's `heartbeat_ns` is refreshed at every phase change and in
every loop over packets, operations and received packets.

### 5.1 Transmit

The fake queue (`fz_m_txq_reset`) is rebuilt for every case: indices and owner
bit at their initial values, `tx_info` cleared, the WQE ring filled with
`0x5A`, the consumer index word and the doorbell page zeroed; `q_depth`,
`tx_free_thresh`, `multi_segs` (from the configured offloads, as
`hinic3_pmd_ethdev.c:1671-1680` computes it), `tx_wqe_compact_task`,
`nic_type` and `non_tso_max_pkt_len` follow the configuration.

- clones: `FZ_TOPO_CLONE` sends `clone_count` clones (at least one),
  `FZ_TX_F_CLONE_SEND` one clone per chain; the originals stay with the
  harness;
- `FZ_TX_F_DUMMY_TAIL` appends a 60-byte dummy mbuf;
- one call of the xmit function with the whole list; `tx_sent` is its return
  value, the rest is `tx_not_sent` (the PMD stops at the first mbuf it
  refuses) and is freed unless `FZ_TX_F_NO_FREE`;
- checks before the reclaim: mbuf structs against their pre-TX snapshot
  (`FZ_ANOM_STRUCT_MODIFIED`; the only allowed change is the SP620 IPinIP path
  clearing `RTE_MBUF_F_TX_OUTER_IP_CKSUM`, `hinic3_pmd_tx.c:868-872`), the
  data of a chain that shares its buffers with a clone, and the WQE ring
  against the mbufs (section 8);
- drain: the consumer index is set to the producer index, then
  `hinic3_tx_done_cleanup(txq, 0)` runs the PMD's free path. A queue that
  still holds WQEBBs afterwards is `FZ_ANOM_TX_TIMEOUT`. `FZ_CASE_F_NO_DRAIN`
  skips this (the mbufs are freed by the next case's reset);
- `tx_freed` is the number of objects the PMD returned to the two pools;
- headroom and tailroom canaries of every chain.

### 5.2 Inject (receive)

The fake queue (`fz_m_rxq_setup`): depth is the configured depth (or 1024)
grown to the next power of two that holds the case's entries, at most 16384;
the integrated form needs one unused slot, so it takes at most 16383 entries.
`buf_len` is what `hinic3_convert_rx_buf_size()` makes of the pool's data
room. Every slot is posted with a fresh mbuf whose `data_off` is
`RTE_PKTMBUF_HEADROOM` (what rearm would set); `delta` is 1, so the driver's
own rearm does nothing and the ring stays under the harness's control;
`wait_time_cycle` and `rx_empty_loop` are 0, so a poll never skips and stops
at the first empty entry; `is_scattered_rx` follows `RTE_ETH_RX_OFFLOAD_SCATTER`.

Then, in order: the fill pattern over every buffer, the entries, the consumer
index writeback (integrated form), and the receive function in bursts of 32
until it returns 0. For every returned chain the harness checks that its
segments are the posted mbufs in ring order (an `FZ_ANOM_INTERNAL` otherwise),
snapshots it, and keeps it until the end of the case. Slots the receive
function moved over without returning their mbuf are `FZ_ANOM_MBUF_LEAK`.
Finally the returned mbufs are freed one segment at a time (so an mbuf the
PMD returned twice is not freed twice) and the ring is released.

Snapshots carry `set_mask = FZ_M_ALL`, the per-segment `data_off`,
`data_len` and `buf_len`, an FNV-1a hash and, with
`FZ_CASE_F_CAPTURE_FULL`, the bytes. Nothing is read past `buf_len`: a
`data_len` that points outside the buffer is reported
(`FZ_ANOM_SANITY_RX`, `FZ_RX_F_SANITY_BAD`) and the snapshot is clamped.
`payload_len` is the number of bytes hashed and captured, capped at 65536
(`FZ_RX_F_TRUNCATED` when something was left out).

## 6. `HwDesc` kinds

| kind | meaning |
|---|---|
| `FZ_HW_CQE` | one completion entry in the form of section 4, in that form's byte order and size |
| `FZ_HW_FILL` | the pattern the device would have DMA'd into the receive buffers: the first `FILL` descriptor of the case, repeated over `[data_off, buf_len)`. In the `compact` form the entry is written over the head afterwards, so the pattern is what lies behind the entry. Without a `FILL` descriptor, or with an empty one, the buffers are zeroed |
| `FZ_HW_RAW` | backend-specific; the mock ignores it |

## 7. Operations

Control plane, through `dev_ops` with the mocked hardware:

| opcode | call | notes |
|---|---|---|
| `DEV_RESET` | `dev_reset` | the driver's hook does nothing and returns 0 (`hinic3_pmd_ethdev.c:3192-3195`) |
| `MTU_SET` | `mtu_set` | |
| `MAC_SET`, `MAC_ADD`, `MAC_REMOVE` | `mac_addr_set/add/remove` | the harness keeps `dev->data->mac_addrs` the way the ethdev layer does; `MAC_ADD` pool `0xffffffff` is the last slot; the default address cannot be removed |
| `VLAN_FILTER_SET` | `vlan_filter_set` | |
| `VLAN_OFFLOAD_SET` | `vlan_offload_set` | called through `dev_ops`, so it works although `rte_eth_dev_set_vlan_offload()` is gone in 24.11 |
| `RSS_RETA_UPDATE` | `reta_update` | at most 256 entries (the driver rejects anything else) |
| `RSS_HASH_UPDATE` | `rss_hash_update` | no key is passed (setting one would reach unmocked hardware) |
| `FLOW_VALIDATE`, `FLOW_CREATE`, `FLOW_DESTROY`, `FLOW_FLUSH`, `FLOW_QUERY` | `hinic3_flow_ops` | handles are slot indices; an unknown or already destroyed handle is `EINVAL` |
| `READ_CLOCK`, `RX/TX_BURST_MODE_GET`, `STATS_GET`, `LINK_GET`, `QUEUE_STATE` | answered by the mock | clock is `CLOCK_MONOTONIC`; link is always up at 25000 Mbit/s; the burst mode is the name of the function in use |
| `DEV_START`, `DEV_STOP`, `VLAN_TPID_SET`, `UDP_TUNNEL_PORT_ADD/DEL`, `PRIORITY_FLOW_CTRL_SET`, `EEPROM_READ/WRITE`, `HARDWARE_RESET` | `ENOTSUP` | absent from the ops table, or their call tree leaves the mocked set |

Flow blobs: each item spec / mask and action conf is copied into a buffer of
at least the size the driver reads for that type (short blobs are zero padded
and reported); a pattern without `END` gets one appended (the driver scans
until it meets `END`); the pointer members of `rte_flow_action_rss` are
cleared, because the mock has nothing for them to point at.

Mbuf operations run on a 64-entry scratch table that is emptied at the start
of every case. A handle is the slot index: `ALLOC n` returns the index of the
first mbuf (0..n-1 when the table was empty), `CLONE n` and `COPY` the index
of the first new mbuf. `ATTACH_EXTBUF` uses an external buffer with the
harness's free callback; `DYNFIELD_GET/SET` work on the most recently
allocated scratch mbuf; `REALLOC` is `ENOTSUP` (no such function in 24.11).

## 8. Checks

| check | anomaly | what it looks for |
|---|---|---|
| headroom / tailroom canaries | `FZ_ANOM_CANARY` | a write outside `[data_off, data_off + data_len)` |
| mbuf invariants before TX | `FZ_ANOM_SANITY_TX` | `INFO` when the case forced the fields, `WARN` otherwise |
| mbuf invariants after RX | `FZ_ANOM_SANITY_RX` | lengths, segment count, data outside the buffer |
| mbuf structs after the burst | `FZ_ANOM_STRUCT_MODIFIED` | the PMD changing a field it should not; data shared with a clone |
| WQE ring against the mbufs | `FZ_ANOM_INTERNAL`, text starts with `wqe-check:` | header length and address, every buffer descriptor's length and address, the announced segment count, the described bytes against `pkt_len` (only for chains whose lengths were not forced) |
| pool | `FZ_ANOM_MBUF_LEAK`, `FZ_ANOM_POOL_AUDIT` | objects not returned to the main or the copy pool; `rte_mempool_obj_audit()` under `RTE_LIBRTE_MEMPOOL_DEBUG` |
| xstats | `FZ_ANOM_XSTAT` | a counter that went backwards; every non-zero delta is reported in the result |
| PMD log | `FZ_ANOM_PMD_LOG` | WARNING and ERROR lines the driver logged during the case |
| coverage | ids in the result | new basic blocks under `-DFZ_COVERAGE` |

xstats names: `txq0_packets`, `txq0_bytes`, `txq0_tx_busy`,
`txq0_offload_errors`, `txq0_sge_len0`, `txq0_mbuf_null`, `txq0_cpy_pkts`,
`txq0_sge_len_too_large`, `txq0_burst_pkts`, `rxq0_packets`, `rxq0_bytes`,
`rxq0_csum_errors`, `rxq0_other_errors`, `rxq0_rx_nombuf`, `rxq0_burst_pkts`,
`rxq0_empty`, `mock_cases`, `mock_anomalies`, `mock_extbuf_alloc`,
`mock_extbuf_freed`. The queue counters are the driver's own
`hinic3_txq_stats` / `hinic3_rxq_stats`; they start from zero in every case,
so a delta is what the case did.

`FZ_ANOM_INTERNAL` with a `wqe-check:` prefix is a finding about the driver,
not about the harness. The protocol has no code for it; the console should
classify it by the prefix until one is added.

## 9. Build

```
scripts/build_mock.sh <dpdk-src-dir> <hinic3-repo-dir> <build-dir> [--asan] [--cov]
```

1. `install.sh <dpdk> install -f` (the repository's script, unmodified; `-f`
   skips the git init / stash / commit its plain mode does in the DPDK tree).
2. `-fno-inline` is added to `drivers/net/hinic3/meson.build`.
3. `meson setup` with `-Ddefault_library=static`, the driver's own option set
   (`-Ddisable_drivers=true -Denable_drivers=mempool/ring,net/hns3,net/hinic3`),
   and, on request, `-Db_sanitize=address,undefined` and
   `-Dc_args=-fsanitize-coverage=trace-pc-guard`.
4. `ninja`, `objcopy --globalize-symbol` on `hinic3_pmd_ethdev.o` (only the
   symbols that are in the object), the archives removed and rebuilt.
5. `make mock` with `DPDK_PKGCONFIG_DIR`, `DPDK_SRC`, `HINIC3_REPO`, `OUT` and
   `DPDK_LIBS` set to the `pkg-config --static --libs libdpdk` output (the
   plain `--libs` output lacks the system libraries a static DPDK needs).

`agent/mock/sources.mk` holds `MOCK_SRCS` (the harness and
`test/test_hinic3_mock.c`), `MOCK_CFLAGS` (the driver's and the test
directory's include paths) and `MOCK_LDFLAGS` (the driver archive and the
`--wrap` flags). The macros the driver is compiled with (`DPDK_24_11` and
friends, `HW_CONVERT_ENDIAN`) are derived in `agent/mock/fz_mock.h` from
`RTE_VERSION`, because the harness includes the driver's private headers and
must see the same definitions.

Syntax check without a DPDK host (the driver headers are read, nothing is
linked):

```
PMDFUZZ_DEVCHECK_CACHE=/tmp/pmdfuzz-devcheck-mock python scripts/devcheck.py syntax \
    -I <hinic3-repo>/test agent/mock/*.c
```

## 10. What is not verified

Nothing in `agent/mock/` has been compiled, linked or run: this was written
on a machine without a DPDK build, a C toolchain for Linux or a NIC. The
sources pass the header-level syntax check of `scripts/devcheck.py` (API
names, types and signatures against DPDK 24.11 and the driver headers), which
says nothing about linking or behaviour. Open points:

- **The vendor mock on 24.11.** That `test/test_hinic3_mock.c` compiles with
  the harness's flags, and that the `--wrap` link of the static driver
  resolves every symbol, is untested. The same holds for the five globalized
  symbols (only `hinic3_pmd_ops` is needed by the harness).
- **The whitelisted control-plane operations.** They are the ones the vendor
  tests exercise (`test/test_hinic3_ethdev.c`, `test_hinic3_flow.c`), but
  with the tests' own device state. The harness has not traced each call tree
  to be sure it stays inside the mocked functions; `RSS_HASH_UPDATE` in
  particular goes through `hinic3_set_rss_type()`, which was not read to the
  bottom.
- **The WQE check.** The layout it parses (`struct hinic3_sq_wqe_desc`,
  `hinic3_sq_bufdesc`, the `SQ_CTRL_*` shifts) was read from `hinic3_pmd_tx.h`
  and `hinic3_pmd_tx.c`; it has not been run against a real burst, so expect
  to tune it on first use.
- **Sizes.** `sizeof(struct hinic3_rq_cqe) == 64` is asserted at compile
  time; the RX buffer length comes from the driver's own conversion function.
- **The devcheck include order.** `scripts/devcheck.py` lists the DPDK header
  directories alphabetically, so `lib/eal/arm/include/rte_cycles.h` is found
  before the x86 one and every source that includes `rte_ethdev.h` fails with
  "invalid instruction mnemonic 'mrs'". The check passes when
  `lib/eal/x86/include` comes first; the same failure shows on
  `agent/worker/*.c`.

## 11. Differences from the real worker

- The mbuf builder is a second copy of `agent/worker/builder.c`; the two
  should be merged into `agent/common/`.
- No wire: the roles `RX`, `TX_RX` and `ECHO` are refused. `INJECT` replaces
  them for the receive path.
- `tx.gap_us` is ignored; `tx.cycles` builds the list again for every cycle.
- The tag's sequence number is the packet index, as in the worker; copies of
  one packet carry the same tag.
- The receive ring is not refilled by the driver (`delta` stays 1), so
  `hinic3_rearm_rxq_mbuf()` and the doorbell writes are not exercised.
- The external-buffer free callback runs on the harness's thread, as it would
  on a real data-plane core in the worker.
- An anomaly found while releasing the previous case (a leaked external
  buffer) is reported with the current case.

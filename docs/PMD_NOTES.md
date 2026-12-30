# hinic3 PMD 源码笔记（PMDFuzz 设计依据）

- 来源：`https://atomgit.com/tourist/dpdk.git`，分支 `hinic3_master`，commit `0a8ab69cd6d2ad2afa454b81bc5942ca57597e1f`。
- 本文件所有路径相对该仓库根目录，格式 `文件:行号`。只记录在源码里核对过的事实；核对不了的标"未确认"。
- 没有编译或运行过仓库里的任何脚本或代码。

## 0. 结论速览

1. 这个仓库不是 DPDK 源码树，而是 openEuler 的 hinic3 PMD 独立包（`README.md:1`）。"DPDK 树" = 官方 DPDK 24.11 + 本仓库 `hinic3/` 目录，由 `install.sh` 拷到 `drivers/net/hinic3`。不改 DPDK 核心库。
2. PMD 有三种加载模式：normal（vfio 映射 BAR）、qpool（打开 `/dev/nic_cdev/<BDF>`，靠 ioctl 与内核驱动交互）、bifur（按 `/dev/bifur_gdev` 是否存在判断）。
3. TX 路径会在软件里往 mbuf 数据区写校验和，偏移由 `l2_len/l3_len/outer_l2_len/outer_l3_len` 算出，不做边界检查。
4. TX 路径多处按 `mbuf->nb_segs` 走 `->next`，不查 NULL；`nb_segs` 与实际链长不一致时会解引用 NULL。
5. `hinic3_dev_reset` 是空函数；`rte_eth_dev_close` 会把端口从 ethdev 移除。进程内无法"复位重开"。
6. 仓库自带一套单元测试 + mock（22.5k 行），直接在内存里伪造 txq/rxq/CQE 并调用 `hinic3_xmit_pkts` / `hinic3_recv_pkts`。可以据此做无硬件 fuzz。

## 1. 安装与构建集成

- `install.sh <dpdk路径> install`：
  - 清掉旧的 `drivers/net/hinic3`、`app/test/test_hinic3`，并从 `drivers/net/meson.build`、`drivers/net/Makefile`、`app/test/meson.build`、`app/test/Makefile` 里删掉所有含 `hinic3` 的行（`install.sh:249-272`）。
  - `cp -r hinic3 drivers/net`（`install.sh:325`），在 `drivers/net/meson.build` 的 `'hinic'` 行后插入 `'hinic3',`（`install.sh:275-282`）。
  - 删除驱动 `meson.build` 里的版本判断段，改成按 DPDK 主版本插入 cflags；DPDK 24 对应 `-DDPDK_20_11 -DDPDK_21_11 -DDPDK_22_11 -DDPDK_24_11`（`install.sh:8-25, 63-76`；驱动原始定义在 `hinic3/meson.build:20-51`）。
  - DPDK ≥ 22 时删除 `drivers/net/hinic3/version.map`（`install.sh:337-341`）。
  - 没有对 `lib/ethdev`、`lib/mbuf` 等核心库打补丁（`install.sh` 全文只涉及上述文件）。
- `install.sh <dpdk路径> build`：`meson setup build -Ddisable_drivers=true -Denable_drivers=mempool/ring,net/hns3,net/hinic3 -Dbuildtype=release` + `ninja -C build`；设了 `DISABLE_WNO_ERROR` 时加 `-Dwerror=true`（`install.sh:537-559`）。
- 驱动自身构建（`hinic3/meson.build`）：`deps += ['security']`（:59）；x86 额外编 `hinic3_pmd_rxtx_vec_avx2.c`，arm 额外编 `hinic3_pmd_rxtx_vec_neon.c`（:80-92）；头文件搜索路径加 `base/`、`mml/`（:94-95）。
- `install.sh <dpdk路径> install test`：用 hinic3 专用版本替换 `app/test-pmd/csumonly.c`，只适配 DPDK 20.11～23.11，24.11 不支持（`install.sh:408-465`，版本分支在 :432-442）。
- `replace.sh <new_name>`：把 `hinic3/` 复制一份并批量改符号名，生成另一个名字的驱动，与 DPDK 无关（`replace.sh:35-74`）。
- `ci_scripts/build.sh`：下载 DPDK 源码包 → `install.sh install` → `meson setup` 生成 `compile_commands.json` 给 clang-tidy；默认 DPDK 21.11.9（`ci_scripts/build.sh:48, 76-100`）。
- `test.sh`：对 DPDK 19.11～25.11 逐个安装、编译、跑 `dpdk-testpmd --forward-mode=txonly`（`test.sh:43-51, 78`）。
- README 声明支持的 DPDK 版本：19.11/20.11/21.11/22.11/23.11/24.11/25.11（`README.md:28`）。
- 最终布局：`drivers/net/hinic3/{hinic3_pmd_*.c, hinic3_pmd_*.h, base/, stn/, htn/, mml/, meson.build, Makefile}`。

## 2. 绑定与内核关系

### 2.1 三种加载模式

`hinic3_qinfo_type_detect()`（`hinic3/base/hinic3_pmd_nic_cfg.c:2876-2899`）：

| 模式 | 判定条件 | 行为 |
|---|---|---|
| qpool | `/sys/class/nic_cdev/nic_cdev!<BDF>/qinfo_mode` 存在；SP230 时也接受 `/sys/class/bifur_cdev/bifur_cdev!<BDF>` | 打开 `/dev/nic_cdev/<BDF>`（SP230 且 bifur 设备存在时用 `/dev/bifur_cdev/<BDF>`），要求 `--iova-mode=pa` |
| bifur | `/dev/bifur_gdev` 存在且不是 SP230 | `hinic3_bifur_pre_probe()` |
| normal | 其余 | `rte_pci_map_device()` + `RTE_PCI_DRV_NEED_MAPPING`，即标准 vfio/uio BAR 映射 |

引用：`hinic3/hinic3_pmd_ethdev.c:5860-5896`（probe 分支）、`:483-496`（send_mode 选择）、`:5361-5386`（`hinic3_get_nic_fd`）。

- `install.sh ... install bifur` 会加 `-DHINIC3_TRAFFIC_BIFUR`（`install.sh:296-317`），但驱动源码里没有任何地方引用这个宏（grep 0 处）。bifur 是运行时按 `/dev/bifur_gdev` 判断的。
- `test.sh` 的准备步骤：`modprobe vfio enable_unsafe_noiommu_mode=1`、`modprobe vfio-pci`、`dpdk-devbind.py -b vfio-pci <BDF>`；只接受 `19e5:0222`（`test.sh:28-40`）。

### 2.2 qpool 模式与内核驱动的交互

- `nic_dev->fd = open("/dev/nic_cdev/<BDF>", O_RDWR)`，失败则 `dev_init` 返回 `-EINVAL`（`hinic3_pmd_ethdev.c:5620-5626`）。
- 通过 `ioctl(nic_dev->fd, 0, &msg)` 获取：内核 netdev 链路状态（:752-769）、TC 数（:770-786）、MTU（:788-807）、RX/TX 队列深度（:809-833）、MAC（:835-855）、TX 用户队列号（:1586-1608）。
- qpool 模式下 `dev_init` 要求内核 netdev 处于 up，否则失败（:5628-5632）；MAC 来自内核（:5710-5714）。
- 同一个 fd 被当作中断 fd（`RTE_INTR_HANDLE_EXT`，:5689-5692），中断回调从 fd 读 `struct netdev_event`（NETDEV_UP/DOWN/CHANGEADDR/CHANGEMTU，:530-587）。
- qpool 模式不支持 `set_link_up`（:918-921）和 `mtu_set`（:3207-3210，直接返回 0）。
- `hinic3_dev_release` 里 `close(nic_dev->fd)`（:3133-3134）。
- 内核模块名：SP620 用 `hinic3`，其他（BP/SP560/SP230）用 `hinic5`；驱动从 `/sys/module/<name>/parameters/<p>` 和 `<name>_nic` 读模块参数（:408-439）。

### 2.3 端口标识

- PCI ID 表 `pci_id_hinic3_map[]`，vendor 为 `PCI_VENDOR_ID_HUAWEI`（`hinic3_pmd_ethdev.c:142-148`）。device id（`hinic3/base/hinic3_pmd_csr.h:9-32`）：

| 型号 | PF | VF |
|---|---|---|
| SP620 | 0x0222 | 0x375f |
| SP920 | 0x0224 | — |
| SP560 | 0x0230 | 0x0231，Hyper VF 0x0232 |
| SP230 | 0x0229 | 0x022a，旧 VF 0x3750 |
| BP2_620 | 0x1120 | 0x1121 |
| BP3_620 | 0x9020 | 0x9001 |
| BP4_230 | 0x0610 | 0x0619 |

- 型号由 device id 决定（`hinic3_pmd_ethdev.c:441-481`）；驱动注册名 `net_hinic3`（:5924）；`nic_dev->dev_name` 为 `dbdf-<BDF>`（:5130-5133）。
- normal 模式下 `dev_init` 的 qinfo_type 再次按 `/dev/bifur_gdev` 判断（:5182-5184）。

### 2.4 复位与关闭

- `hinic3_dev_reset()` 直接 `return 0`，什么都不做（:3192-3195）。
- 端口带 `RTE_ETH_DEV_CLOSE_REMOVE` 标志（:5160-5166，qpool 路径 :5597-5603），`rte_eth_dev_close()` 之后端口被移除，同一进程里不能重新配置。
- `hinic3_dev_close` = `dev_stop` + 删流规则 + 释放（:3158-3190）；`hinic3_dev_release` 释放队列、注销中断、释放 hwdev（:3081-3149）。
- `hinic3_dev_stop`（:2975-3079）：删本进程装的流规则（:3014）、关 port/vport、`rte_delay_ms(100)`（:3042，qpool :3050）、释放全部 TX/RX mbuf（:3058-3060）、`rxq_depth/txq_depth` 归零（:3070-3071）、清 `scattered_rx`。
- 进程被 SIGKILL 后内核侧（vfio 或 hinic3/hinic5 驱动）如何复位：未确认（没有内核驱动源码）。

## 3. 能力（dev_info）与配置校验

### 3.1 `hinic3_dev_info_get`（`hinic3_pmd_ethdev.c:690-750`）

- `rx_offload_capa`（:708-720）：`VLAN_STRIP`、`IPV4_CKSUM`、`UDP_CKSUM`、`TCP_CKSUM`、`SCTP_CKSUM`、`VLAN_FILTER`、`SCATTER`、`JUMBO_FRAME`（仅 `!DPDK_21_11`，24.11 不含）、`TCP_LRO`、`RSS_HASH`、`QINQ_STRIP`。IPsec 初始化成功时再加 `SECURITY`（:873-875）。
- `tx_offload_capa`（:723-733）：`VLAN_INSERT`、`IPV4_CKSUM`、`UDP_CKSUM`、`TCP_CKSUM`、`SCTP_CKSUM`、`OUTER_IPV4_CKSUM`、`OUTER_UDP_CKSUM`、`VXLAN_TNL_TSO`、`TCP_TSO`、`MULTI_SEGS`、`QINQ_INSERT`；硬件支持时再加 `GENEVE_TNL_TSO`、`IPIP_TNL_TSO`（:681-688）；IPsec 时加 `SECURITY`。
- 不在能力列表里的：`UDP_TSO`、`GRE_TNL_TSO`、`UDP_TNL_TSO`、`IP_TNL_TSO`、时间戳、CRC keep。
- 其他字段：`max_rx_queues/max_tx_queues` 来自硬件 `max_rqs/max_sqs`（:692-698，数值未确认）；`min_rx_bufsize=1024`（:700）；`max_rx_pktlen=9626`（:701）；`max_mac_addrs=128`（:702）；`min_mtu=256`、`max_mtu=9600`（:703-704）；`max_lro_pkt_size=65536`（:705）；`hash_key_size=40`、`reta_size=256`（:736-737）。
- `flow_type_rss_offloads`：`IPV4`、`FRAG_IPV4`、`NONFRAG_IPV4_{TCP,UDP,OTHER}`、`IPV6`、`FRAG_IPV6`、`NONFRAG_IPV6_{TCP,UDP,OTHER}`、`IPV6_EX`、`IPV6_TCP_EX`、`IPV6_UDP_EX`（`hinic3/hinic3_pmd_rx.h:227-239`）。
- 描述符限制：`nb_min=128`、`nb_max=16384`、`nb_align=1`（:390-400；`hinic3_pmd_ethdev.h:26-27`）。默认 burst 32、队列数 1、ring 1024（:68-70，:744-749）。
- 支持的 ptype（:4292-4310）：`L3_IPV4_EXT_UNKNOWN`、`L3_IPV6_EXT_UNKNOWN`、`L4_{TCP,UDP,SCTP,NONFRAG}`、`TUNNEL_{IP,GRE,VXLAN,VXLAN_GPE,GENEVE}`、`INNER_L3_*`、`INNER_L4_*`。24.11 下签名带 `size_t *no_of_elements`（:4284-4290）。

### 3.2 `hinic3_dev_configure`（:617-679）

- `nb_rx_q/nb_tx_q` 超过 `max_rqs/max_sqs` → `-EINVAL`（:624-630）。
- MTU 检查用 `HINIC3_MAX_RX_PKT_LEN(rxmode)`，24.11 下就是 `rxmode.mtu`（:97），要求在 `[282, 9626]`（:634-642；`HINIC3_MIN_FRAME_SIZE = 256 + 26`，`HINIC3_MAX_JUMBO_FRAME_SIZE = 9600 + 26`，`base/hinic3_pmd_nic_cfg.h:24-34`）。
- 只在第一次配置时强制打开 `RTE_ETH_RX_OFFLOAD_SCATTER` 和 `RTE_ETH_TX_OFFLOAD_MULTI_SEGS`（`hinic3_offload_initialized`，:650-654）。之后重新配置如果没请求，就真的是关。
- 非 qpool 模式清空 FDIR 规则（:659-660）；`RTE_ETH_MQ_TX_DCB` 时配 COS 和 TM（:662-676）。

### 3.3 `hinic3_rx_queue_setup`（:1406-1584）

- 非 qpool：所有队列的 `nb_desc` 必须等于第一个队列，否则打 warning 并静默改成第一个队列的值（:1417-1425）。qpool：必须等于内核里的深度（:1427-1431）。
- 深度向上取整到 2 的幂（:1435），范围 `[128, 16384]`（:1441-1449）。
- `rx_free_thresh` 为 0 时用默认 32（compact CQE 用 64）（:1461-1468）；必须 `< depth - 1`，否则 `-EINVAL`（:1469-1476）。`rx_conf` 其余字段未使用。
- 缓冲区长度 = `rte_pktmbuf_data_room_size(mp) - RTE_PKTMBUF_HEADROOM`（:1515-1517），再转成硬件支持的大小（:1534；`base/hinic3_pmd_hw_comm.c:221-255`：≥16K 取 16K，≥4K 向下取整到 1K，否则查表 32B…2K），结果存 `rxq->buf_len`（:1566）。装不下最大帧长时只打 warning，靠 scatter 收（:1541-1546）。

### 3.4 `hinic3_tx_queue_setup`（:1737-1846）

- 深度规则同 RX（:1746-1779）。`tx_free_thresh` 为 0 时默认 32，必须 `< depth - 1`（:1791-1799）。`tx_rs_thresh` 等 `tx_conf` 字段未使用。
- `txq->multi_segs` = `txmode.offloads` 里是否有 `MULTI_SEGS` 或任一 TSO 卸载（:1671-1680）。
- `txq->non_tso_max_pkt_len`：非 SP230 为 65536，SP230 为 9626（:1820-1821）。

### 3.5 `hinic3_dev_start`（:2742-2909）

- 非 scatter 时要求 `mtu + 26 - 4 <= first_buf_len`，否则 `-EINVAL`（:2858-2872）。
- LRO 打开且非 scatter 时，要求 `ceil(max_lro_pkt_size / 1024) * 1024 <= first_buf_len`，否则 `-EINVAL`（`hinic3_set_lro`，:2160-2197，检查在 :2176-2185）；`max_lro_pkt_size` 为 0 时按 1 个单位算（:2172-2173）。DPDK 24.11 的 ethdev 层先把 `max_lro_pkt_size` 限制在 `[60, dev_info.max_lro_pkt_size]`（本地 DPDK 24.11 树 `lib/ethdev/rte_ethdev.c:1162-1180`）。
- `first_buf_len = rx_buff_len - 16`（compact CQE 模式，:2150-2158）。

### 3.6 `hinic3_dev_set_mtu`（:3200-3230）

- 范围 `[256, 9600]`，否则 `-EINVAL`（:3215-3219）；qpool 模式直接返回 0（:3207-3210）；已启动且非 scatter 且帧长超过 `first_buf_len` 时报错（:3222-3226）。

### 3.7 驱动私有 devargs（:5388-5447；`hinic3_pmd.rst:8-49`）

`rx_empty_threshold`（默认 3）、`tx_free_loop`（默认 1000）、`tx_pending_limit`（÷8）、`tx_coalescing_time`（÷5）、`rx_cqe_compact_en`（默认 1）、`rx_cqe_coalesce_num`（÷8）、`rx_cqe_timer_loop`（÷5）、`rx_dma_align`（0、1–15、64、128、256、512）、`rx_empty_loop`、`rx_sw_rss`、`sw_rss_flush_us`（默认 10）。值用 `strtol` 解析，必须落在 `[0, UINT_MAX]`（:5399-5410）。

## 4. TX 路径

### 4.1 入口

- `hinic3_dev_init` 按硬件能力位选 burst：`NIC_F_TX_WQE_COMPACT_TASK`（SP230/SP560）用 `hinic3_xmit_pkts_compact_task`，否则（SP620）用 `hinic3_xmit_pkts`（:5825-5836）。
- 两个函数的每包流程相同（`hinic3_pmd_tx.c:1409-1504`；`hinic3_pmd_tx_compact.c:791-875`）：`hinic3_prepare_tx_mbuf` → `hinic3_get_tx_offload*` → 取 WQE → `hinic3_set_tx_offload*` → `hinic3_mbuf_dma_map_*` → 记录 `tx_info` → 统计。出错就 `break`，返回已发送包数 `nb_tx`；失败的那个包和后续包都不由 PMD 释放（`tx.c:1506-1526`）。

### 4.2 读取的 mbuf 字段

`data_len`、`ol_flags`、`tso_segsz`、`nb_segs`、`pkt_len`、`next`、`l2_len`、`l3_len`、`l4_len`、`outer_l2_len`、`outer_l3_len`、`data_off`、`buf_addr`、`buf_len`、`vlan_tci`、`packet_type`。

不读：`refcnt`、`pool`（只在释放时经 `rte_pktmbuf_free` 用到）、`port`、`hash`、`timestamp`、dynfield、`userdata`、`priv_size`、`vlan_tci_outer`。

`RTE_MBUF_F_TX_QINQ` 在 `HINIC3_TX_OFFLOAD_MASK` 里（`hinic3_pmd_tx.h:38-41`），但 VLAN 插入只用了 `RTE_MBUF_F_TX_VLAN` + `vlan_tci`（`tx.c:929-933`；`tx_compact.c:307-311`）。

### 4.3 PMD 往 mbuf 里写

- 非 SP230：`hinic3_prepare_tx_mbuf`（`tx.c:623-648`）对带卸载标志的包调用 `hinic3_calculate_outer_phdr_checksum` / `hinic3_calculate_phdr_checksum`（:517-541），最终在 `hinic3_calculate_tcp_checksum` / `hinic3_calculate_udp_checksum`（:427-481）里把 `ipv4_hdr->hdr_checksum` 置 0、把 `tcp_hdr->cksum` / `udp_hdr->dgram_cksum` 写成伪首部校验和。地址用 `rte_pktmbuf_mtod_offset(mbuf, ..., inner_l3_offset)` 和 `inner_l3_offset + mbuf->l3_len` 计算，**没有对 `data_len` / `pkt_len` 做边界检查**。
- `inner_l3_offset` 由 `hinic3_get_inner_l3_offset`（:558-621）给出：非隧道 = `l2_len`；隧道且带外层校验和或 TSO = `l2_len + outer_l2_len + outer_l3_len`；IPinIP = `l2_len`，`l2_len == 0` 时 = `outer_l2_len + outer_l3_len`。
- IPv6 伪首部校验和会遍历扩展头，最多 9 层（`IPV6_MAX_EXT_HDRS`，`hinic3_pmd_tx.h:460`），按 `xh->len` 累加长度，不检查包长（:349-385, :387-412）。
- SP620 的 IPinIP 走软件全量校验和 `hinic3_ipinip_cksum`（:827-903）：
  - `hinic3_get_outer_l3_hdr`（:662-688）用 `while (ether_type == VLAN || QINQ)` 逐个剥 VLAN 标签，没有次数上限，也不查包长。
  - 算外层 IPv4 校验和后**清掉 `mbuf->ol_flags` 里的 `RTE_MBUF_F_TX_OUTER_IP_CKSUM`**（:868-872）——PMD 会改 mbuf 结构体。
  - `hinic3_process_inner_cksums`（:727-825）里 `mbuf_data_len = rte_pktmbuf_data_len(mbuf) - (l3_hdr - mtod)`（:755-756），`l3_hdr` 超出数据区时会下溢；随后按 IP 头里的 `total_length` 读 L4 数据算校验和。
- 拷贝路径 `hinic3_copy_tx_mbuf`（:1189-1219）：目的缓冲区有边界检查（:1206-1209），源端 `(buf_addr + data_off, data_len)` 没有对 `buf_len` 的检查（:1210-1212）；目的 mbuf `data_off = 0`（:1203）。拷贝用 `nic_dev->cpy_mpool`（深度 1024、cache 128、`4096 + headroom`，`hinic3_pmd_ethdev.h:101-103`）。

### 4.4 校验与拒绝（返回 `-EINVAL`，包不发送）

- 隧道类型不在 VXLAN / VXLAN_GPE / GENEVE / IPIP 之内（`tx.c:579-584`）；`hinic3_set_tx_offload` 的隧道 switch 默认分支（:998-1001）。
- L4 标志掩码非法（:980-983）。
- TSO：`payload_offset >> 1 > 221`（`MAX_PAYLOAD_OFFSET`，:956-957）；`tso_segsz == 0`（:1036-1039）；`tso_segsz > 0x3FFF`（:1040-1044）；分片数 `> 1024`（:1047-1050）；首段 `data_len < payload_offset` 且 `nb_segs > 38`（:1030-1035）；`nb_segs > 255`（:1164-1166）；IPinIP + TSO（:947-950）；VXLAN_GPE + TSO（:951-954）。
- 非 TSO：`pkt_len > 65536`（:1132-1134）；`nb_segs >= 38` 时走拷贝或拒绝（:1136-1157）。
- DMA 映射：段指针为 NULL（:1234-1237）；段 `data_len == 0`（:1239-1242）；compact WQE 首段 `data_len > 0x3FFF`（:1246-1250）。
- 只有在编译了 `RTE_LIBRTE_ETHDEV_DEBUG` 时才调用 `rte_validate_tx_offload()`（:589-592）。也就是说 DPDK debug 构建会提前拒掉一部分不自洽的 mbuf。

### 4.5 不查 NULL 的链遍历（`nb_segs` 与实际链长不一致时）

- `tx.c:1145-1148`：`nb_segs >= 38` 时连走 37 次 `->next`，不查 NULL。
- `tx.c:1062-1088`：TSO 校验里按 `max_sges` 走 `->next`，不查 NULL。
- `tx.c:1283`：`hinic3_copy_tx_mbuf` 传入的是走完 37 次 `->next` 之后的指针；`nb_segs >= 38` 而实际链长恰为 37 时该指针为 NULL，`hinic3_copy_tx_mbuf` 在 :1206 解引用 `mbuf->data_len`。函数内部 `mbuf = mbuf->next` 也不查 NULL（:1205-1216）。
- `tx_compact.c:438-441` 和 :473-476：各连走 28 次 `->next`，不查 NULL。

### 4.6 长度算术

- `payload_offset` 是 `u16`（`hinic3_pmd_tx.h:108`），`inner_l3_offset + l3_len + l4_len` 赋值时截断到 16 位（`tx.c:1161-1162`；`tx_compact.c:518-519`）。
- `payload_len = pkt_len - payload_offset` 按 `u32` 计算（`tx.c:1045`；`tx_compact.c:386`），下溢后分片数检查会拒掉。
- `tx_compact.c:463` 的 `total_len` 是 `u16`，28 段 `data_len` 累加会回绕。
- `txq->multi_segs == false` 时走 `hinic3_mbuf_dma_map_single`（`tx.c:1320-1344`），只映射第一段，后续段被忽略。

### 4.7 释放路径

- `hinic3_xmit_mbuf_cleanup`（`tx.c:228-292`）：`mbuf->nb_segs == 1` 时 `rte_pktmbuf_prefree_seg` 后按 `mbuf->pool` 批量归还（:261-279）；否则 `rte_pktmbuf_free`（:280-283）。`nb_segs == 1` 但 `next != NULL` 的 mbuf 只释放首段，尾部泄漏。
- 支持 `rte_eth_tx_done_cleanup`，`free_cnt == 0` 时按队列深度回收（:335-340）。
- 每队列错误计数在 xstats 里可见：`tx_busy`、`offload_errors`、`sge_len0`、`mbuf_null` 等（`hinic3_pmd_ethdev.c:349-353`），并计入 `stats->oerrors`（:3946-3947）。

## 5. RX 路径

### 5.1 入口选择（`hinic3_pmd_ethdev.c:2712-2740`）

- `rx_cqe_compact_en == 1`（默认，`hinic3_pmd_ethdev.h:115`）→ `hinic3_recv_pkts_compact_cqe`。
- 否则硬件支持 compact CQE → `hinic3_recv_pkts_sep_compact_cqe`，不支持 → `hinic3_recv_pkts`。
- devarg `rx_sw_rss` 非 0 时外包一层 `hinic3_recv_pkts_sw_rss`（只对 SP230 有效，:2708-2710）。
- 向量化入口（`hinic3_recv_pkts_compact_cqe_vec_avx2` / `hinic3_recv_pkts_vec`）要求 `nic_dev->vec_allowed == 1`。`vec_allowed` 在整个驱动里只有读、没有赋值（读的位置：`hinic3_pmd_ethdev.c:1248, 1879, 2718-2734`，`hinic3_pmd_rx.c:1420, 1464`；字段定义 `hinic3_pmd_ethdev.h:310`），`nic_dev` 是 `rte_zmalloc` 出来的，所以恒为 false。**当前分支上向量 RX 路径不可达。**

### 5.2 `hinic3_recv_pkts`（`hinic3_pmd_rx.c:1711-1853`）

- CQE `status` 的 RXDONE 位判断收包（:1738-1744）；`pkt_len` 来自 CQE 的 16 位字段（`hinic3_pmd_rx.h:62-74`）。
- scatter（`rxq->is_scattered_rx`）：`pkt_len <= rx_buf_len` 时单段；否则首段填满，`hinic3_recv_jumbo_pkt`（:1359-1395）继续从环上取 mbuf 串成链，累加 `head->pkt_len`、`head->nb_segs`，不检查 `rx_info->mbuf` 是否为 NULL。
- 非 scatter：`rxm->data_len = (u16)pkt_len; rxm->pkt_len = pkt_len;`，**不检查 `pkt_len` 是否超过 `rx_buf_len`**（:1778-1782）。
- 设置的字段：`port`（:1791）、`ol_flags`（校验和 :1794、VLAN :1799、RSS :1809、LRO :1816）、`vlan_tci`、`packet_type = ptype_tbl->ptype[12 位索引]`（:1805，表长 4096，`hinic3_pmd_ethdev.h:187`）、`hash.rss`、LRO 时 `tso_segsz = pkt_len / lro_num`（:1814-1818）。不设置 `l2_len/l3_len/l4_len`。
- 校验和标志由 `hinic3_rx_csum` 给出（:1296-1345）：`IP_CKSUM_GOOD | L4_CKSUM_GOOD` / `IP_CKSUM_BAD` / `L4_CKSUM_BAD` / `IP_CKSUM_UNKNOWN`。
- `data_off` 在 rearm 时就设好了，收包时不再调整（:1784-1790）。

### 5.3 `hinic3_recv_pkts_compact_cqe`（:1518-1709）

- 结构同上。`rx_buf_len = rxq->buf_len - cqe_len`（:1573）；`data_off += cqe_len`（:1642-1643）；非 scatter 分支同样不查长度（:1626-1630）；只有 `rxq->delta > rx_free_thresh` 时才 rearm（:1697）。

### 5.4 关于 `fix/rx-nonscatter-oob-lro`

- 远端分支 `fix/rx-nonscatter-oob-lro`（`ff23d94`）与 `hinic3_master` 在 `hinic3_pmd_rx.c` 上的差异只有 Kunpeng 950 预取代码，没有长度检查。也就是说 master 已经包含了防护：`hinic3_set_lro` 在 dev_start 时拒绝"LRO 打开、非 scatter、LRO 最大包长超过首缓冲"的组合（`hinic3_pmd_ethdev.c:2176-2185`）。
- 收包函数本身仍然没有逐包的 `pkt_len <= rx_buf_len` 检查。硬件是否会给出超过首缓冲的 LRO 包：未确认。

## 6. 现有单元测试 / mock 框架（无硬件模式的基础）

- `test/` 共 22.5k 行，`install_ut.sh` 把它拷到 `app/test/test_hinic3/` 并接入 `dpdk-test`（`install_ut.sh:317-338`）。只在静态库模式下构建（`test/meson.build:4-7`）。
- 硬件函数用链接器 `--wrap` 重定向到 mock，约 50 个符号（`test/meson.build:31`）。
- 驱动的 static 符号用 `objcopy --globalize-symbol` 提升为全局，并加 `-fno-inline`（`install_ut.sh:43-77`；`test/test_hinic3_mock.h:93-101`）。测试因此能直接设置 `rte_eth_devices[].dev_ops` 并调用 `hinic3_pmd_ops` / `hinic3_flow_ops`。
- TX 测试：用 `rte_zmalloc` 造出假的 `hinic3_nic_dev` / `hinic3_txq`（WQE 环、CI 字、doorbell 都是普通内存），用真实 mempool 的 mbuf 直接调 `hinic3_xmit_pkts`（`test/test_hinic3_tx.c:87-230, 411`）。`test_hinic3_tx_compact.c` 对 compact 路径做同样的事。
- RX 测试：在内存里填 CQE 环（`fill_cqe_slot`，`test/test_hinic3_rx.c:229-235`），配一个假 rxq（:110-190），直接调 `hinic3_recv_pkts`（:248, 276）。
- 结论：可以在同一套构建方式上做无硬件 fuzz —— TX 喂任意 mbuf，RX 喂任意 CQE 字，不需要网卡和内核驱动。是否能在 DPDK 24.11 上编译通过：未确认（没有构建过）。
- mock 控制变量定义在 `test/test_hinic3_mock.c` / `.h`（:50-127），可用来注入硬件返回值。

## 7. 其他值得 fuzz 的面

- `rte_flow`：`hinic3_pmd_flow.c`（3531 行），ops 只有 validate / create / destroy / flush / query（:3525-3531）。
  - 出现的 item：`ETH`、`IPV4`、`IPV6`、`UDP`、`TCP`、`VLAN`、`VXLAN`、`VXLAN_GPE`、`GENEVE`、`GRE`、`ICMP`、`ANY`、`VOID`、`END`。
  - 出现的 action：`QUEUE`、`RSS`、`DROP`、`VOID`、`END`。
  - 关联模块：`hinic3_pmd_fdir.c`（1665 行）、`hinic3_pmd_flow_sem.c`（496 行）、`hinic3_pmd_flow_sec.c`（1735 行）。
- Hairpin：`hinic3_rx_hairpin_queue_setup` / `hinic3_tx_hairpin_queue_setup`（`hinic3_pmd_hairpin.c:132, 225`），dev_start 时自动补充 hairpin 队列（`hinic3_pmd_ethdev.c:2799-2806`）。
- Inline IPsec：`rte_security_ops`（`hinic3_pmd_ipsec.c:781-794`），芯片能力带 `CFG_SVC_IPSEC_BIT4` 时初始化（`hinic3_pmd_ethdev.c:5746-5750`）。
- Traffic manager：`hinic3_tm_ops`（`hinic3_pmd_tm.c:1370-1386`），但 README 特性表里 Traffic manager 一栏是空的（`README.md:96`）。实际可用性未确认。
- DCB：`hinic3_pmd_dcb.c`（647 行）；`get_dcb_info` 在 ops 表里（`hinic3_pmd_ethdev.c:4758`）。
- SW RSS：`hinic3_pmd_sw_rss.c`（628 行），devarg `rx_sw_rss` 打开，队列数 < 2 时回退（`hinic3_pmd_ethdev.c:2772-2793`）。
- Telemetry：只注册了一个命令 `/hinic3/mbox_cnt`（`hinic3_pmd_telemetry.c:105`）。
- PF 的 `eth_dev_ops`（`hinic3_pmd_ethdev.c:4696-4772`）：`dev_configure`、`dev_infos_get`、`dev_supported_ptypes_get`、`fw_version_get`、`dev_set_link_up/down`、`link_update`、`rx/tx_queue_setup/release/start/stop`、`rx_queue_intr_enable/disable`、`rx_queue_count`、`rx/tx_descriptor_status`、`dev_start/stop/close/reset`、`mtu_set`、`vlan_filter_set`、`vlan_offload_set`、`allmulticast_enable/disable`、`promiscuous_enable/disable`、`flow_ctrl_get/set`、`rss_hash_update`、`rss_hash_conf_get`、`reta_update/query`、`stats_get/reset`、`xstats_get/reset/get_names`、`rxq_info_get`、`txq_info_get`、`mac_addr_set/remove/add`、`set_mc_addr_list`、`flow_ops_get`、`get_reg`、`get_dcb_info`、`tm_ops_get`、`hairpin_cap_get`、`rx/tx_hairpin_queue_setup`、`tx_burst_mode_get`、FEC（仅 20.11 分支）。VF 的 ops 是其子集（:4774 起）。
- 断言：`hinic3_add_rq_to_rx_queue_list` 在 `rx_queue_list[num_rss] = queue_id` 之前只有 `RTE_ASSERT(rss_queue_count < RTE_DIM(rx_queue_list))`（`hinic3_pmd_rx.c:719-728`，另见 :941）；数组长 256（`hinic3_pmd_ethdev.h:111, 258`）。release 构建里 `RTE_ASSERT` 被编译掉。`hinic3_pmd_flow.c:44, 53, 62` 的位操作助手也有同类断言。
- 阻塞等待：`dev_stop` 两次 100 ms（`hinic3_pmd_ethdev.c:3042, 3050`）、`dev_start` 100 ms（:2687, 2917）、RQ quiesce 轮询（`hinic3_pmd_rx.c:1022, 1054, 1078`；`hinic3_pmd_tx.c:1547`）、cmdq / mbox 等待（`base/hinic3_pmd_cmdq.c:878`；`base/hinic3_pmd_mbox.c:578, 638`）。
- 使用约束：DPU 场景下，下发 `eth / ipv4 [/ tcp]` → `queue` 或 `rss` 的流规则会把管理口 SSH 报文送到用户态，可能导致 DPU 断链（`README.md:165-172`）。

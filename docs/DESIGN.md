# PMDFuzz 设计

针对 DPDK PMD 的 fuzz 测试平台。当前被测对象是 openEuler 的 hinic3 PMD
（`https://atomgit.com/tourist/dpdk` 的 `hinic3_master` 分支），DPDK 版本 24.11。
PMD 源码事实见 [PMD_NOTES.md](PMD_NOTES.md)，模块之间的接口见
[INTERFACES.md](INTERFACES.md)。

## 1. 目标

- 构造各种报文和各种 mbuf：卸载与非卸载、单段与多段、clone、indirect、extbuf，
  以及合法、违反 API 约定、越界三类状态。
- 覆盖发送、接收、控制面路径。
- Python 控制中台负责生成、变异、调度、判定和归因；C agent 只负责执行和观测。
- 两种后端：有网卡（真实收发）和无网卡（基于驱动自带的单元测试 mock，
  直接调用 PMD 的收发函数）。
- 白盒（覆盖率、ASan/UBSan、进程内不变量）和黑盒（只看外部可观测行为）。

## 2. 总体架构

```
┌────────────────────────── Python 中台（Windows / Linux） ──────────────────────────┐
│ 用例模型 │ 生成/变异（报文·mbuf·拓扑·配置·序列） │ 调度 │ 判定 │ 复现 │ 存储 │ CLI │
└───────────────┬──────────────────────────────────────────────┬────────────────────┘
                │ TCP（proto/fuzzproto.h）                      │ TCP
┌───────────────▼──────────────────┐            ┌──────────────▼───────────────────┐
│ 主机 A                          │            │ 主机 B                          │
│ ┌────────────┐ fork+exec ┌─────┐│ ══网线/═══ │ ┌────────────┐ fork+exec ┌─────┐│
│ │ supervisor │──────────▶│worker││  交换机    │ │ │ supervisor │──────────▶│worker││
│ │（不碰 DPDK）│           │(DPDK)││            │ │ │（不碰 DPDK）│           │(DPDK)││
│ └────────────┘           └─────┘│            │ └────────────┘           └─────┘│
│   网口 A（被测 PMD）            │            │   网口 B（被测 PMD）            │
└────────────────────────────────┘            └──────────────────────────────────┘

无硬件模式：supervisor 启动 pmdfuzz-mock 代替 worker，端口是内存里的假队列。
单端模式：只起主机 A。
```

## 3. 核心取舍

1. **中台是唯一的大脑。** 换策略不用重编 agent。
2. **一个协议，两种执行后端。** `pmdfuzz-worker`（真实网卡，走 DPDK ethdev API）和
   `pmdfuzz-mock`（直接调用 PMD 收发函数，队列是内存里的假队列）回答同一套消息。
3. **supervisor / worker 父子进程。** EAL 不能在同一进程里重新初始化，hinic3 的
   `rte_eth_dev_close` 还会把端口移除，所以崩溃后只能换新进程。父进程不碰 DPDK，
   独占控制通道，worker 崩溃时中台的连接不断。
4. **worker 单线程。** 所有 DPDK 调用都在主 lcore 上串行执行，不引入竞争。
   长循环里刷新共享页的心跳，supervisor 据此判挂死。
5. **用例自包含。** 端口配置、mbuf 覆盖字段、操作序列、硬件描述符都在用例里，
   一个用例文件可以原样重放。

## 4. 协议与用例模型

线协议是 `proto/fuzzproto.h`：长度前缀帧，小端，结构体全部显式对齐并带
`_Static_assert`。C 侧用 `agent/include/fz_case.h` 解析用例和拼结果，
Python 侧用 `pmdfuzz/proto.py` 和 `pmdfuzz/wire.py`。
`scripts/devcheck.py proto` 校验两边逐字节一致。

用例（`pmdfuzz/model/case.py`）：

```
Case
├─ cfg      端口配置：MTU、收发 offload、队列数与深度、阈值
├─ ops      控制面 / mbuf 库操作序列
├─ pkts     报文列表
│   └─ Pkt  段列表（怎么切分）+ mbuf 元数据（标志、各层长度、覆盖字段）+ 拓扑
├─ hw       硬件描述符（mock 后端用：完成队列项、接收缓冲区填充模式）
├─ tx       队列、循环次数、间隔、drain 超时
└─ role     NONE / TX / RX / TX_RX / ECHO / INJECT
```

mbuf 元数据分三类：

- 始终写入：offload 标志、`l2_len`/`l3_len`/`l4_len`/`tso_segsz`、外层长度、
  VLAN、`packet_type`、hash、时间戳。
- 派生但可覆盖：`pkt_len`、`data_len`、`nb_segs`、`refcnt`、`port`、`priv_size`、
  `data_off`、`buf_len`。覆盖值直接写进结构体，用来造不自洽的 mbuf。
- 拓扑：direct、multi-seg（含零长段）、clone、indirect、extbuf。

覆盖值由 agent 的 builder 做边界检查：越界请求记为 `BUILDER_REJECTED`，
不算 PMD 的问题。

双端对齐靠 16 字节的 tag（magic 与会话密钥异或、case_id、序号），写在载荷起始处。
TSO 时硬件会把它复制到每个分段。接收端在头部窗口内搜 magic。

## 5. 后端与运行模式

| 模式 | 后端 | 覆盖路径 |
|---|---|---|
| mock | `pmdfuzz-mock` | 直接喂任意 mbuf 给 `hinic3_xmit_pkts` / compact 版本；喂任意完成队列项给 `hinic3_recv_pkts*`；通过 `dev_ops` 和 flow ops 打控制面。不需要网卡 |
| pair / fanout（多网口） | worker × N | 完整 TX→线→RX；两端可同时是被测 PMD，可做差分 |
| loop | worker | 同一网口收发全路径（环回头） |
| txonly | worker | 只测发送路径，不接线：构造、发送、释放；泄漏、canary、崩溃 |
| rx-only | worker + 外部发包器 | 收包路径、scatter/LRO、RX offload 的 mbuf 字段 |
| control（策略） | worker / mock | 只打控制面：配置切换序列、`rte_flow`、mbuf 库操作 |

mock 后端没有"线"，只接受 `NONE`、`TX`、`INJECT` 三种角色：收包路径靠
`INJECT`（把完成队列项写进假环，再调 PMD 的收包函数）。完成队列项有三种形式
（separate、sep_compact、compact），由打开参数 `model` 和 `rx_cqe_compact_en`
决定，Python 侧由 `pmdfuzz/mock/` 构造。细节见 [MOCK_DESIGN.md](MOCK_DESIGN.md)。

网口识别：supervisor 读 sysfs 列出所有网络类 PCI 设备（Huawei vendor 0x19e5，
以及 qpool / bifur 模式依赖的 `/sys/class/nic_cdev`、`/dev/bifur_gdev`）；
worker 启动后在 `HELLO_ACK` 里报 PMD 名（`net_hinic3`）和运行时能力。
测试人员把网口加入"对联组"，中台用带 tag 的探测包测出连通矩阵，不描述接线方式。

## 6. 判定体系

白盒（插桩构建加进程内检查）：

| 检查 | 抓什么 |
|---|---|
| ASan / UBSan | 越界、释放后使用、未定义行为 |
| headroom / tailroom canary | mbuf 数据区的越界读写。hugepage 不受 ASan 监管，只能靠 canary |
| `rte_mbuf_sanity_check` | 收发两侧的长度、段数、标志不自洽 |
| mempool 审计 | 泄漏、double free、cookie 被踩 |
| mbuf 结构体快照 diff | PMD 改了不该改的字段（允许 refcnt / next / nb_segs，以及 hinic3 IPinIP 路径清 `ol_flags` 位） |
| xstats 差分 | `offload_errors`、`sge_len0`、`mbuf_null`、`tx_busy` 等非零变化，计数回退 |
| 队列 / 端口状态 | 队列 off、link 掉、设备被移除 |
| PMD 日志行 | 驱动自己报的错，按用例捕获 |
| 覆盖率新颖度 | 新基本块 |

黑盒（release 构建，只看外部）：

- 进程崩溃或挂死、dmesg oops、link 掉、设备消失、同一组计数器。
- **差分判定**：Python 的参考模型按 offload 预测线上字节（校验和、TSO 分段、
  VLAN / 隧道头插入），与接收端快照比对；多个接收端之间互相比对。
- 形状新颖度：RX mbuf 的（标志类、段数、各层长度桶、包长桶）哈希。

## 7. 覆盖率与白盒构建

DPDK 用 `-Db_sanitize=address,undefined` 加
`-Dc_args=-fsanitize-coverage=trace-pc-guard`（clang）另建一个构建目录。
agent 自带 64 KiB 位图，每个用例前清零，用例后与"已见"位图比较，只上报新 ID。
离线用 `-fprofile-instr-generate -fcoverage-mapping` 回放语料，出源码级报告。
无硬件 mock 后端让白盒成为成本最低的模式，所以先做。

## 8. 崩溃处理与恢复

```
worker 崩溃 / 挂死
  → supervisor 读共享页里的在途 case_id，收集 wait status、stderr 尾部、dmesg 尾部
  → 上报 EVENT(crash | hang, case_id)
  → 自动重启（清残留的 DPDK 运行时文件，epoch 加一）；必要时 FLR、驱动重绑
  → 中台存崩溃包：{用例, 环境, 日志, 前 N 个用例}
  → 同步模式重放确认 → 最小化 → 入库
```

hinic3 的 `hinic3_dev_reset` 是空函数，恢复只能靠新进程。

## 9. 仓库结构

```
proto/        线协议头文件（C 与 Python 共用同一份规范）
agent/
  include/    帧、用例编解码、共享页（不依赖 DPDK）
  common/     上述的实现
  supervisor/ pmdfuzz-supervisor
  worker/     pmdfuzz-worker（真实网卡）
  mock/       pmdfuzz-mock（无硬件）
pmdfuzz/      Python 中台：model / abi / gen / mut / sched / feedback /
              oracle / triage / flow / agent / store / mock
scripts/      构建、部署、开发期检查
tests/        tests/c（C 交叉校验）、tests/py（pytest）
docs/         本文件、PMD_NOTES.md、INTERFACES.md、MOCK_DESIGN.md
```

## 10. 阶段

1. **基础**（已完成）：协议、用例模型、C 公共编解码、交叉校验、开发期检查工具。
2. **中台核心**（已完成）：agent 客户端、假 agent、生成与变异、调度、判定、复现、
   存储、命令行、rte_flow 规则、完成队列项模型。
3. **无硬件后端**（代码完成，未上机）：`pmdfuzz-mock` 及其构建脚本。
4. **真实网卡后端**（代码完成，未上机）：supervisor + worker。
5. **没有做的**：源码级覆盖率报告、图形界面。

## 11. 验证状态

在这台 Windows 开发机上验证过的：

- C 与 Python 的编解码逐字节一致（`devcheck.py proto`）。
- C 解析器对 1.7 万个截断和损坏的输入不崩溃。
- Python 侧各模块的单元测试（`pytest tests/py`）。
- 全部 C 源码（supervisor、worker、mock）能按 Linux 目标对着 DPDK 24.11 头文件
  和 hinic3 驱动头文件编译，无警告（`devcheck.py syntax`）。

没有验证、需要 Linux 主机才能验证的：任何 agent 二进制的链接和运行、
驱动自带的单元测试 mock 能否在 24.11 上编译链接、真实网卡上的行为。

## 12. 已知的后续项

- worker 和 mock 各有一份 mbuf builder，规则相同，应合并到 `agent/common/`。
- mock 后端对发送队列描述符的一致性检查（WQE check）是照源码写的，第一次
  使用时需要按实际输出校准。
- 种子选择按"能量"（新颖度除以被选次数）加权，每个有新颖度的用例都会进入
  候选池；长时间运行后候选池是否过于集中，需要在实际数据上看。
- 界面（TUI / Web）没有做，命令行已覆盖全部功能。

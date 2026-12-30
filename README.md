# PMDFuzz

针对 DPDK PMD 的 fuzz 测试平台。当前被测对象是 openEuler 的 hinic3 PMD
（`https://atomgit.com/tourist/dpdk` 的 `hinic3_master` 分支），DPDK 版本 24.11。

- Python 中台负责生成、变异、调度、判定和复现；C agent 只负责执行和观测。
- 构造各种报文和各种 mbuf：卸载与非卸载、单段与多段、clone、indirect、extbuf，
  以及合法、违反 API 约定、越界三类状态。
- 两种后端：真实网卡（收发全路径）和无硬件（直接调用 PMD 的收发函数）。
- 白盒（覆盖率、ASan/UBSan、进程内不变量）和黑盒（只看外部可观测行为）。

设计见 [docs/DESIGN.md](docs/DESIGN.md)，PMD 源码事实见
[docs/PMD_NOTES.md](docs/PMD_NOTES.md)，无硬件后端见
[docs/MOCK_DESIGN.md](docs/MOCK_DESIGN.md)。第一次上机的完整步骤见
[docs/ONHOST_VERIFY.md](docs/ONHOST_VERIFY.md)。

## 验证状态

本仓库是在一台没有 C 工具链的 Windows 机器上写成的。已验证的只有：

- C 与 Python 的线协议编解码逐字节一致，解析器对 1.7 万个损坏输入不崩溃；
- Python 侧 960 项单元测试；
- 全部 C 源码（supervisor、worker、mock）能按 Linux 目标对着 DPDK 24.11 和
  hinic3 的头文件编译，无警告。

**没有在 Linux 上链接或运行过任何 agent 二进制**，驱动自带的单元测试 mock
能否在 24.11 上编译链接也未验证。第一次上机时预计要修构建脚本和链接问题。

## 仓库结构

```
proto/            线协议头文件（C 与 Python 共用）
agent/
  include/ common/   帧、用例编解码、共享页（不依赖 DPDK）
  supervisor/        pmdfuzz-supervisor：进程管理、看门狗、崩溃收集、复位
  worker/            pmdfuzz-worker：真实网卡
  mock/              pmdfuzz-mock：无硬件
pmdfuzz/          Python 中台
  model/ abi/        用例模型、offload 规则表、DPDK 常量表
  gen/ mut/          报文生成、变异器（含硬件描述符变异）
  sched/             会话、对联组、fuzz 循环
  feedback/ oracle/  覆盖率与新颖度、线上预测与差异判定
  triage/            复现确认、最小化、崩溃包
  agent/ store/      agent 客户端、清单、部署、sqlite、语料库
  flow/ mock/        rte_flow 规则、完成队列项模型
scripts/          构建、部署、开发期检查
tests/            tests/c（C 交叉校验）、tests/py（pytest）
docs/             设计、PMD 笔记、接口约定、mock 设计
```

## 在 Linux 主机上准备

依赖（hinic3 仓库 README 的清单）：`gcc libatomic python3-devel meson ninja-build
python3-pyelftools libibverbs numactl numactl-devel zlib-devel`；覆盖率构建另需
`clang`。

```bash
# 源码
wget https://fast.dpdk.org/rel/dpdk-24.11.7.tar.xz && tar -xf dpdk-24.11.7.tar.xz
git clone https://atomgit.com/tourist/dpdk.git -b hinic3_master hinic3

# 真实网卡后端：把驱动装进 DPDK 并构建，再构建 agent
scripts/build_dpdk.sh  dpdk-24.11.7  hinic3  /opt/pmdfuzz/dpdk-build
scripts/build_agent.sh /opt/pmdfuzz/dpdk-build/pkgconfig /opt/pmdfuzz/builds/rel
sudo scripts/install_supervisor.sh /opt/pmdfuzz --bin-dir /opt/pmdfuzz/builds/rel

# 无硬件后端：静态 DPDK + 驱动自带的测试 mock，产物在 <build-dir>/agent/
scripts/build_mock.sh dpdk-24.11.7 hinic3 /opt/pmdfuzz/dpdk-mock --asan --cov
# 让 supervisor 找到它：装到同一目录，并在已有的
# /opt/pmdfuzz/etc/supervisor.conf 里加一行（安装脚本只在配置不存在时写配置）
cp /opt/pmdfuzz/dpdk-mock/agent/pmdfuzz-mock /opt/pmdfuzz/builds/rel/
sudo scripts/install_supervisor.sh /opt/pmdfuzz --bin-dir /opt/pmdfuzz/builds/rel
echo "build mock /opt/pmdfuzz/bin/pmdfuzz-mock" | sudo tee -a /opt/pmdfuzz/etc/supervisor.conf

# 白盒：给上面两条构建命令加 --asan 和/或 --cov，得到插桩构建
```

`install_supervisor.sh` 写好 `/opt/pmdfuzz/etc/supervisor.conf` 和 systemd 单元，
并打印启用服务的命令。

网卡准备（normal 模式）：大页内存，然后
`modprobe vfio enable_unsafe_noiommu_mode=1; modprobe vfio-pci;
dpdk-devbind.py -b vfio-pci <BDF>`。qpool / bifur 模式依赖内核驱动，条件见
`docs/PMD_NOTES.md` 第 2 节。

也可以从中台远程完成：`pmdfuzz deploy --host A --dpdk /path/dpdk --hinic3 /path/hinic3
--builds rel,asan,mock`。

## 使用

```bash
pip install -e .                       # 或直接 python -m pmdfuzz.cli
export PMDFUZZ_INVENTORY=pmdfuzz/agent/examples/inventory.yaml

pmdfuzz hosts --check                  # 主机与 supervisor 是否可达
pmdfuzz ports --caps                   # 网口列表；--caps 打开 worker 打印能力
pmdfuzz probe --group cable0           # 测出组内网口的连通矩阵
pmdfuzz run pmdfuzz/sched/examples/campaign.yaml
```

清单里描述主机、网口和对联组，不描述接线方式：

```yaml
hosts:
  A: {addr: 10.0.0.1, builds: {rel: /opt/pmdfuzz/builds/rel/pmdfuzz-worker}}
ports:
  A0: {host: A, bdf: "0000:3b:00.0"}
groups:
  cable0: {ports: [A0, B0], mode: pair}     # pair | fanout | loop | txonly
  solo0:  {ports: [A0],    mode: txonly}    # 只测发送路径，不接线
```

无硬件后端的网口：`build` 指向 `pmdfuzz-mock`，`flags: 16`（`FZ_OPEN_F_MOCK`），
`bdf` 只是一个标签，`eal_extra` 选网卡型号和完成队列项布局（见
`pmdfuzz/agent/examples/inventory.yaml` 里的 `M0`）。

| 命令 | 作用 |
|---|---|
| `hosts` / `ports` | 清单里的主机、网口；`--check` / `--caps` 实际连上去 |
| `deploy` | 同步源码到主机，在主机上构建并安装 |
| `selftest` | 用假 agent 把中台端到端跑一遍 |
| `probe` | 带 tag 的探测包，测出连通矩阵 |
| `run` | 跑一次 fuzz |
| `replay` / `minimize` | 重放一个用例确认；缩小到仍能复现的最小形式 |
| `seeds` / `case` | 列出或生成种子用例；新建、查看、校验单个用例 |
| `profile` | 变异器用的 PMD 边界值表 |
| `corpus` / `crashes` / `findings` / `cov` | 查看语料库、崩溃包、发现、覆盖率 |
| `flow` / `mock` | rte_flow 规则的生成与变异；完成队列项的构造与查看 |

`run` 的配置（`pmdfuzz/sched/examples/` 有两个例子）：

| 字段 | 含义 |
|---|---|
| `group` | 清单里的对联组 |
| `mode` | `sync` 一次一个用例，归因准确；`batch` 批量，异常时二分 |
| `strategy` | `blackbox` 靠异常和收包形状驱动；`coverage` 覆盖率引导（需插桩构建）；`control` 只打控制面 |
| `duration_s` / `max_cases` / `max_findings` | 停止条件 |
| `seeds` | 用例文件或目录；不填则用生成器的种子语料 |
| `minimize` / `replay_on_fault` | 确认后最小化；崩溃后重放 |

## 用例文件

```yaml
id: 1
role: TX                       # NONE | TX | RX | TX_RX | ECHO | INJECT
port:
  mtu: 1500
  tx_offloads: [IPV4_CKSUM, TCP_CKSUM, TCP_TSO, MULTI_SEGS]
pkts:
  - topology: direct           # direct | clone | indirect | extbuf
    mbuf:
      ol_flags: [TX_IPV4, TX_IP_CKSUM, TX_TCP_CKSUM, TX_TCP_SEG]
      l2_len: 14
      l3_len: 20
      l4_len: 20
      tso_segsz: 1460
      overrides: {nb_segs: 9}  # 直接写进结构体的字段：不写则由 builder 推导
    segs:                      # 怎么切分：头和载荷可以分在不同段
      - {bytes: "00112233445566778899aabb08004500..."}   # L2+L3+L4 头
      - {bytes: "f5b16522...", data_off: 64}
tx: {queue: 0, cycles: 1}
```

`pmdfuzz case new --template ipv4-tcp-tso --segs split --set tso_segsz=1460 -o c.json`
生成一个，`pmdfuzz case validate c.json` 按 offload 规则表校验。没有名字的 flag 位写成
`bitN`，文件往返不丢位。

## 判定与产出

| 类别 | 抓什么 |
|---|---|
| 进程 | 崩溃、挂死、设备被移除、link 掉 |
| 内存 | headroom / tailroom canary 被改（mbuf 数据区越界）、mempool 审计失败、mbuf 泄漏 |
| mbuf | 收发两侧不自洽、PMD 改了不该改的字段、发送队列描述符与 mbuf 不一致 |
| 计数器 | xstats 错误计数非零变化、计数回退 |
| 线上 | 收包数与发包数不符、收包内容与按 offload 预测的线上字节不符、多个接收端互不一致、收包 mbuf 元数据不合理 |
| 驱动日志 | PMD 自己打印的 WARNING / ERROR |

一次 `run` 产出：

- `runs/pmdfuzz.sqlite`：跑过的用例、结果和发现（`pmdfuzz findings`）
- `corpus/`：带来新覆盖率、新异常签名或新收包形状的用例
- `crashes/<id>/`：确认并最小化后的用例、环境和日志（`pmdfuzz crashes`）

## 开发期检查

```bash
python -m pytest tests/py                 # Python 测试
pip install ziglang                       # 没有 C 工具链时用它做语法检查
python scripts/devcheck.py proto          # C 与 Python 的编解码交叉校验
python scripts/devcheck.py syntax         # 按 Linux 目标对着 DPDK 头文件编译 agent
```

`syntax` 需要一棵 DPDK 源码树（只读头文件）：`--dpdk <路径>`、环境变量
`PMDFUZZ_DPDK_SRC`，或仓库根目录的 `devcheck.json`（`{"dpdk_src": "...", "hinic3": "..."}`）。

## 已知的后续项

- worker 和 mock 各有一份 mbuf builder，规则相同，应合并到 `agent/common/`。
- mock 后端对发送队列描述符的一致性检查是照源码写的，第一次使用时要按实际输出校准。
- 没有图形界面，命令行已覆盖全部功能。

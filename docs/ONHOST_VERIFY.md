# 上机验证流程

这份流程按"先不接网卡、再接网卡、最后白盒"的顺序排，每一步都给出通过标准和
失败时要收集的东西。第一次上机预计不会一次通过：agent 的三个二进制都没有在
Linux 上链接或运行过，`scripts/build_mock.sh` 尤其可能需要修。

约定：主机 A 是被测网卡所在机器，可选的主机 B 是对端；中台（`pmdfuzz`）可以装在
主机 A 上，也可以装在 Windows 开发机上，只依赖 Python 3.9+。下面假设中台在主机 A
上，命令里的 `pmdfuzz` 都在仓库根目录执行。

## 0. 准备

```bash
# 依赖（openEuler / CentOS 系；Debian 系换 apt）
sudo yum install -y git gcc libatomic python3-devel meson ninja-build \
    python3-pyelftools libibverbs numactl numactl-devel zlib-devel pkgconfig
sudo yum install -y clang            # 只有覆盖率构建需要

# 大页内存（worker 和 mock 都要）
echo 1024 | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
grep -i huge /proc/meminfo

# 源码
wget https://fast.dpdk.org/rel/dpdk-24.11.7.tar.xz && tar -xf dpdk-24.11.7.tar.xz
git clone https://atomgit.com/tourist/dpdk.git -b hinic3_master hinic3
git clone -b pmdfuzz-initial https://github.com/touristx26/PMDFuzz.git pmdfuzz && cd pmdfuzz
pip install -e .
```

网卡型号、固件和三种加载模式（normal / qpool / bifur）的条件见
[PMD_NOTES.md](PMD_NOTES.md) 第 2 节。下面只走 normal 模式（vfio）。

## 1. 无硬件后端：先不接网卡

这一步验证 supervisor、线协议、中台、发送路径和收包路径（注入完成队列项），
不需要网卡，也不需要接线。

### 1.1 构建 pmdfuzz-mock

```bash
cp -a ../dpdk-24.11 ../dpdk-24.11-mock        # mock 构建会改驱动的 meson.build，单独一棵源码树
scripts/build_mock.sh ../dpdk-24.11-mock ../hinic3 /opt/pmdfuzz/dpdk-mock 2>&1 | tee /tmp/build-mock.log
```

通过标准：最后一行是 `built: /opt/pmdfuzz/dpdk-mock/agent/pmdfuzz-mock`。

失败时看 `/tmp/build-mock.log` 里最后一个 `==` 步骤：

| 卡在哪 | 多半是 | 收集 |
|---|---|---|
| `installing the hinic3 PMD` | 仓库的 `install.sh` 在这版 DPDK 上的行为 | 该步骤的输出 |
| `ninja -C` | 驱动或 `test/test_hinic3_mock.c` 在 24.11 上编译不过 | 第一个报错前后 40 行 |
| `objcopy` / `make mock` | `--wrap` 链接缺符号，或 `sources.mk` 的变量 | 链接命令和全部 undefined reference |

### 1.2 安装并启动 supervisor

```bash
make supervisor OUT=/opt/pmdfuzz/builds/rel                      # 不需要 DPDK
cp /opt/pmdfuzz/dpdk-mock/agent/pmdfuzz-mock /opt/pmdfuzz/builds/rel/
sudo scripts/install_supervisor.sh /opt/pmdfuzz --bin-dir /opt/pmdfuzz/builds/rel
sudo /opt/pmdfuzz/bin/pmdfuzz-supervisor --config /opt/pmdfuzz/etc/supervisor.conf --verbose
```

通过标准：日志里有 `listening on 0.0.0.0:5199, 2 build(s)`。先在前台跑，看日志方便；
验证完再按安装脚本打印的命令改成 systemd 服务。

### 1.3 中台连上去

写一个只含 mock 网口的清单（`pmdfuzz/agent/examples/inventory.yaml` 里有完整例子）：

```yaml
hosts:
  A: {addr: 127.0.0.1, port: 5199, builds: {mock: /opt/pmdfuzz/bin/pmdfuzz-mock}}
ports:
  M0: {host: A, bdf: "mock0", build: mock, flags: 16, eal_extra: "model=sp620 rx_cqe_compact_en=0"}
groups:
  mock0: {ports: [M0], mode: txonly}
```

```bash
export PMDFUZZ_INVENTORY=$PWD/my-inventory.yaml
pmdfuzz hosts --check
pmdfuzz ports --caps
```

通过标准：`hosts --check` 打印主机名、内核、大页余量；`ports --caps` 打印
`net_hinic3 mock0 mac 00:19:e5:01:02:03`、队列与 MTU 范围、收发 offload 列表。
`cannot open a worker` 时看 supervisor 前台日志。

### 1.4 跑一轮

```bash
pmdfuzz run pmdfuzz/sched/examples/campaign-mock.yaml --max-cases 2000 --duration 0
pmdfuzz findings runs/pmdfuzz.sqlite
pmdfuzz cov runs/pmdfuzz.sqlite
pmdfuzz crashes crashes
```

通过标准：每 100 个用例一行进度；Ctrl-C 后打印 summary（用例数、发现数、边数）。
发送路径和收包路径（INJECT）都会被跑到；`cov` 显示已命中的边数。

### 1.5 三种完成队列项布局各跑一轮

改 `eal_extra` 后重跑 1.4：

| `eal_extra` | 布局 | 收包函数 |
|---|---|---|
| `model=sp620 rx_cqe_compact_en=0` | separate | `hinic3_recv_pkts` |
| `model=sp230 rx_cqe_compact_en=0` | sep_compact | `hinic3_recv_pkts_sep_compact_cqe` |
| `model=sp620`（默认 1） | compact | `hinic3_recv_pkts_compact_cqe` |

## 2. 真实网卡：只测发送路径

### 2.1 构建 DPDK 和 worker

```bash
scripts/build_dpdk.sh ../dpdk-24.11 ../hinic3 /opt/pmdfuzz/dpdk-build 2>&1 | tee /tmp/build-dpdk.log
scripts/build_agent.sh /opt/pmdfuzz/dpdk-build/pkgconfig /opt/pmdfuzz/builds/rel 2>&1 | tee /tmp/build-agent.log
sudo scripts/install_supervisor.sh /opt/pmdfuzz --bin-dir /opt/pmdfuzz/builds/rel
sudo systemctl restart pmdfuzz-supervisor     # 或重启前台进程
```

通过标准：`build_dpdk.sh` 打印 `DPDK_PKGCONFIG_DIR=...`（下一条命令要用它），
`build_agent.sh` 打印 `built:` 和两个二进制。

### 2.2 绑定网卡

```bash
sudo modprobe vfio enable_unsafe_noiommu_mode=1    # 平台没有 IOMMU 时才需要
sudo modprobe vfio-pci
sudo dpdk-devbind.py -b vfio-pci 0000:3b:00.0
pmdfuzz ports
```

通过标准：`pmdfuzz ports` 显示该 BDF 的 `driver=vfio-pci`。

### 2.3 打开 worker，看能力

```bash
pmdfuzz ports --caps
```

通过标准：打印 `net_hinic3 <BDF> mac <MAC>`，MTU 256..9600，队列深度 128..16384，
以及 offload 列表。失败时 supervisor 日志里有 worker 的 stderr。

### 2.4 不接线跑发送路径

清单里加一个 `txonly` 组（一个网口），然后：

```bash
pmdfuzz run pmdfuzz/sched/examples/campaign.yaml --group solo0 --max-cases 5000 --duration 0
pmdfuzz findings runs/pmdfuzz.sqlite
```

通过标准：有稳定的用例速率（几十到几百个每秒）；发现列表为空，或只有 `info` 级别
（对故意违例的用例，PMD 拒包属于预期）。

### 2.5 验证检测链路：让 PMD 崩一次

源码分析（PMD_NOTES 4.5 节）认为：单段报文把 `nb_segs` 强制成 38，发送路径会连走
37 次 `->next` 而不查 NULL。实测前这是推断，如果成立，预期现象是 worker 段错误，
supervisor 上报崩溃并重启，中台记录、确认、最小化并写出崩溃包。

```bash
pmdfuzz case new --template ipv4-tcp --out /tmp/nbsegs38.json
# 编辑 /tmp/nbsegs38.json，在 mbuf 里加一行： "overrides": {"nb_segs": 38}
pmdfuzz replay /tmp/nbsegs38.json --group solo0 --n 1
pmdfuzz crashes crashes
```

通过标准：命令报告 `[crash]`，之后 worker 能被重新拉起，`pmdfuzz crashes` 里有一个
崩溃包。如果 PMD 没有崩，也要记下来：说明这条路径有别的保护。

## 3. 对联：收发全路径

### 3.1 接线、探测

```bash
pmdfuzz probe --group cable0 --n 1000
```

通过标准：矩阵里 `A0 -> B0: 1000/1000 ok`、`B0 -> A0: 1000/1000 ok`。有丢包或
"no link" 时先查线、光模块和交换机配置。

### 3.2 同步模式和批量模式

```bash
pmdfuzz run pmdfuzz/sched/examples/campaign.yaml --group cable0 --max-cases 5000 --duration 0
pmdfuzz run pmdfuzz/sched/examples/campaign.yaml --group cable0 --mode batch --batch-size 32 \
    --max-cases 20000 --duration 0
```

通过标准：同步模式逐用例归因；批量模式更快，出现异常时自动二分到单个用例。
`findings` 里的 `rx_*` 类发现是线上字节与预测不符，需要人工判断是 PMD 的问题还是
参考模型没覆盖的卸载。

## 4. 白盒：ASan 和覆盖率

```bash
scripts/build_dpdk.sh ../dpdk-24.11 ../hinic3 /opt/pmdfuzz/dpdk-asan --asan --cov 2>&1 | tee /tmp/build-asan.log
scripts/build_agent.sh /opt/pmdfuzz/dpdk-asan/pkgconfig /opt/pmdfuzz/builds/asan --asan --cov 2>&1 | tee /tmp/build-agent-asan.log
echo "build asan /opt/pmdfuzz/builds/asan/pmdfuzz-worker" | sudo tee -a /opt/pmdfuzz/etc/supervisor.conf
sudo systemctl restart pmdfuzz-supervisor
```

把清单里某个网口的 `build` 改成 `asan`，campaign 的 `strategy` 改成 `coverage`：

```bash
pmdfuzz run pmdfuzz/sched/examples/campaign.yaml --group cable0 --strategy coverage --duration 600
pmdfuzz cov runs/pmdfuzz.sqlite
```

通过标准：ASan 报告出现在崩溃包的 `worker.log` 里（supervisor 收集的 worker stderr
尾部）；`cov` 的边数随运行增长。ASan 构建不要加 `--no-huge`（网口需要大页做 DMA）。

## 5. 控制面

```bash
pmdfuzz run pmdfuzz/sched/examples/campaign.yaml --group cable0 --strategy control --duration 600
```

通过标准：变异只落在端口配置、操作序列和 mbuf 库操作上；其中操作序列包含
`rte_flow` 规则的校验、创建、销毁（`pmdfuzz flow random` 可以单独打印规则）。
注意 PMD 仓库 README 提到的风险：在 DPU 上，`eth/ipv4 → queue|rss` 规则可能把
管理口流量引到用户态导致断链，不要在管理口上跑。

## 6. 复现与最小化

```bash
pmdfuzz crashes crashes --show <id> --log
pmdfuzz replay crashes/<id>/case.json --group cable0 --n 3
pmdfuzz minimize crashes/<id>/case.json --group cable0 -o /tmp/small.json
```

## 7. 出问题时给我什么

- `/tmp/build-*.log`（构建卡住的那一条）
- supervisor 日志（前台输出，或 `journalctl -u pmdfuzz-supervisor -n 500`）
- `pmdfuzz ports --caps` 的输出
- campaign 的完整输出（进度行和发现行）
- 崩溃包目录 `crashes/<id>/`（`case.json`、`env.json`、`worker.log`、`meta.json`）

## 容易踩的点

- `install.sh` 会直接改 DPDK 源码树；mock 构建还会往驱动的 `meson.build` 里加
  `-fno-inline`。两套构建用两棵源码树，或保证先 mock 后 worker。
- 每个 worker 占一个 lcore。supervisor 默认用"除第一个 CPU 外的全部在线 CPU"，
  多网口时在 `supervisor.conf` 里用 `lcores = 2-7` 限定。
- qpool / bifur 模式不走 vfio，绑卡方式和这里不同，见 PMD_NOTES 2.1。
- worker 被强杀后网口是否需要复位取决于内核驱动；supervisor 的恢复阶梯是
  重启 → FLR → 驱动重绑，遇到"需要人工介入"时把 supervisor 日志给我。

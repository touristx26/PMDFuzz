"""What the console knows about a host, a PCI device or a DPDK port."""

from __future__ import annotations

from dataclasses import dataclass, field

from .. import proto as P
from ..abi import Abi

HUAWEI_VENDOR = 0x19E5


def _fmt_mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw[:6])


@dataclass
class PortCaps:
    """Everything the worker reported about one port in HELLO_ACK."""

    pmd_name: str = ""
    bdf: str = ""
    mac: str = ""
    port_id: int = 0
    dpdk_version: str = ""
    dpdk_version_num: int = 0
    git_hash: str = ""
    build_flags: int = 0
    flags: int = 0
    cov_map_size: int = 0
    max_rx_queues: int = 1
    max_tx_queues: int = 1
    min_rx_desc: int = 0
    max_rx_desc: int = 0
    min_tx_desc: int = 0
    max_tx_desc: int = 0
    min_mtu: int = 68
    max_mtu: int = 1500
    max_lro_pkt_size: int = 0
    rx_burst_max: int = 0
    tx_burst_max: int = 0
    reta_size: int = 0
    rx_offload_capa: int = 0
    tx_offload_capa: int = 0
    rss_offload_capa: int = 0
    ptypes: tuple[int, ...] = ()
    flag_table: dict = field(default_factory=dict)
    xstats: list = field(default_factory=list)
    mempool_mbufs: int = 0
    mempool_cache: int = 0
    data_room_size: int = 0
    priv_size: int = 0
    headroom: int = 0
    abi: Abi = field(default_factory=Abi)

    @classmethod
    def from_hello(cls, info: P.WorkerInfo, flag_table: dict, xstats: list) -> "PortCaps":
        return cls(
            pmd_name=info.pmd_name, bdf=info.bdf, mac=_fmt_mac(info.mac),
            port_id=info.port_id, dpdk_version=info.dpdk_version_str,
            dpdk_version_num=info.dpdk_version, git_hash=info.git_hash,
            build_flags=info.build_flags, flags=info.flags,
            cov_map_size=info.cov_map_size,
            max_rx_queues=info.max_rx_queues, max_tx_queues=info.max_tx_queues,
            min_rx_desc=info.min_rx_desc, max_rx_desc=info.max_rx_desc,
            min_tx_desc=info.min_tx_desc, max_tx_desc=info.max_tx_desc,
            min_mtu=info.min_mtu, max_mtu=info.max_mtu,
            max_lro_pkt_size=info.max_lro_pkt_size,
            rx_burst_max=info.rx_burst_max, tx_burst_max=info.tx_burst_max,
            reta_size=info.reta_size, rx_offload_capa=info.rx_offload_capa,
            tx_offload_capa=info.tx_offload_capa,
            rss_offload_capa=info.rss_offload_capa, ptypes=tuple(info.ptypes),
            flag_table=dict(flag_table), xstats=list(xstats),
            mempool_mbufs=info.mempool_mbufs, mempool_cache=info.mempool_cache,
            data_room_size=info.data_room_size, priv_size=info.priv_size,
            headroom=info.headroom,
            abi=Abi.from_flag_table(flag_table, version=info.dpdk_version_str or None),
        )

    # -- capability questions -------------------------------------------------

    @property
    def is_hinic3(self) -> bool:
        return self.pmd_name == "net_hinic3"

    @property
    def has_coverage(self) -> bool:
        return self.cov_map_size > 0

    @property
    def has_asan(self) -> bool:
        return bool(self.build_flags & P.BUILD_ASAN)

    @property
    def has_ubsan(self) -> bool:
        return bool(self.build_flags & P.BUILD_UBSAN)

    @property
    def has_canary(self) -> bool:
        return bool(self.flags & P.WF_HAS_CANARY)

    def supports_tx(self, mask: int) -> bool:
        return (mask & ~self.tx_offload_capa) == 0

    def supports_rx(self, mask: int) -> bool:
        return (mask & ~self.rx_offload_capa) == 0

    def tx_offload_names(self) -> list[str]:
        return self.abi.names("tx_offload", self.tx_offload_capa)

    def rx_offload_names(self) -> list[str]:
        return self.abi.names("rx_offload", self.rx_offload_capa)

    def describe(self) -> str:
        version = self.dpdk_version or "unknown"
        if not version.startswith("DPDK"):
            version = f"DPDK {version}"
        lines = [
            f"{self.pmd_name} {self.bdf} mac {self.mac} port {self.port_id}",
            f"  {version} ({self.git_hash or 'unknown commit'})",
            f"  queues rx<={self.max_rx_queues} tx<={self.max_tx_queues}  "
            f"desc rx {self.min_rx_desc}..{self.max_rx_desc} "
            f"tx {self.min_tx_desc}..{self.max_tx_desc}  "
            f"mtu {self.min_mtu}..{self.max_mtu}",
            f"  tx offloads: {' '.join(self.tx_offload_names()) or '-'}",
            f"  rx offloads: {' '.join(self.rx_offload_names()) or '-'}",
            f"  build: {self.build_flags:#x} flags: {self.flags:#x} "
            f"coverage map: {self.cov_map_size}",
        ]
        return "\n".join(lines)


@dataclass
class PciDevice:
    """One PCI network function as seen from the host (no DPDK involved)."""

    bdf: str = ""
    vendor_id: int = 0
    device_id: int = 0
    subsystem_vendor_id: int = 0
    subsystem_device_id: int = 0
    numa_node: int = 0
    driver: str = ""
    netdev: str = ""
    mac: str = ""
    link_up: bool = False
    speed_mbps: int = 0
    iommu_group: str = ""
    dpdk_bound: bool = False
    nic_cdev: bool = False       # /sys/class/nic_cdev/nic_cdev!<BDF> (hinic3 qpool mode)
    bifur_cdev: bool = False     # /sys/class/bifur_cdev/bifur_cdev!<BDF>

    @classmethod
    def from_wire(cls, d: P.PciDev) -> "PciDevice":
        side = d.reserved[0] if d.reserved else 0
        return cls(bdf=d.bdf, vendor_id=d.vendor_id, device_id=d.device_id,
                   subsystem_vendor_id=d.subsystem_vendor_id,
                   subsystem_device_id=d.subsystem_device_id,
                   numa_node=d.numa_node, driver=d.driver, netdev=d.netdev,
                   mac=_fmt_mac(d.mac), link_up=bool(d.link_up),
                   speed_mbps=d.speed_mbps, iommu_group=d.iommu_group,
                   dpdk_bound=bool(d.dpdk_bound),
                   nic_cdev=bool(side & P.PCIDEV_F_NIC_CDEV),
                   bifur_cdev=bool(side & P.PCIDEV_F_BIFUR_CDEV))

    @property
    def is_huawei(self) -> bool:
        return self.vendor_id == HUAWEI_VENDOR

    def describe(self) -> str:
        state = "up" if self.link_up else "down"
        bits = [f"{self.bdf}", f"{self.vendor_id:04x}:{self.device_id:04x}"]
        if self.driver:
            bits.append(f"driver={self.driver}")
        if self.netdev:
            bits.append(f"netdev={self.netdev}")
        if self.mac and self.mac != "00:00:00:00:00:00":
            bits.append(f"mac={self.mac}")
        bits.append(f"link={state}")
        if self.link_up and self.speed_mbps:
            bits.append(f"{self.speed_mbps}Mb/s")
        if self.iommu_group:
            bits.append(f"iommu={self.iommu_group}")
        if self.nic_cdev:
            bits.append("nic_cdev(qpool)")
        if self.bifur_cdev:
            bits.append("bifur_cdev")
        return "  ".join(bits)


@dataclass
class HostInfo:
    """HOST_INFO, as reported by a supervisor."""

    hostname: str = ""
    kernel: str = ""
    hugepages_free: int = 0
    hugepages_total: int = 0
    numa_nodes: int = 0
    bifur_gdev: bool = False     # /dev/bifur_gdev exists (hinic3 bifur mode)
    pid: int = 0                 # supervisor pid
    version: str = ""
    builds: list = field(default_factory=list)   # [{"id", "worker", "dpdk_version", "flags"}]

    @classmethod
    def from_json(cls, obj: dict) -> "HostInfo":
        return cls(hostname=obj.get("hostname", ""), kernel=obj.get("kernel", ""),
                   hugepages_free=int(obj.get("hugepages_free", 0)),
                   hugepages_total=int(obj.get("hugepages_total", 0)),
                   numa_nodes=int(obj.get("numa_nodes", 0)),
                   bifur_gdev=bool(obj.get("bifur_gdev", False)),
                   pid=int(obj.get("pid", 0)), version=obj.get("version", ""),
                   builds=list(obj.get("builds", [])))

    def build_ids(self) -> list[str]:
        return [b.get("id", "") for b in self.builds]

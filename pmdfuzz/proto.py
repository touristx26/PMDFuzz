"""PMDFuzz wire protocol v1 — Python mirror of ``proto/fuzzproto.h``.

Everything here is stdlib-only and independent of the rest of the package so
that it can be imported by the console, the fake agent used in tests, and the
cross-check test that compares it against the C header.

All integers are little endian. Strings are UTF-8; fixed-size ``char`` arrays
are NUL padded and decoded with the trailing NULs stripped.
"""
from __future__ import annotations

import struct
from collections import namedtuple
from enum import IntEnum

MAGIC = 0x5A464D50
PROTO_VERSION = 1
MAX_FRAME = 32 * 1024 * 1024
MAX_SEGS = 64
MAX_DYN = 8
MAX_PKTS = 1024
MAX_OPS = 256
COV_MAP_SIZE = 65536
COV_MAX_IDS = 4096
TAG_LEN = 16
TAG_MAGIC = 0x47545A46
NO_TAG_OFF = 0xFFFF
NO_DATA_LEN = 0xFFFF


class ProtoError(ValueError):
    """Malformed or truncated protocol data."""


class MsgType(IntEnum):
    NONE = 0
    HOST_HELLO = 1
    HOST_INFO = 2
    LIST_PCI = 3
    PCI_LIST = 4
    RECOVER = 5
    RECOVER_ACK = 6
    HOST_LOG = 7
    HOST_BYE = 8
    OPEN = 10
    OPEN_ACK = 11
    CLOSE = 12
    HELLO = 13
    HELLO_ACK = 14
    PING = 15
    PONG = 16
    CONFIGURE = 17
    CONFIGURE_ACK = 18
    CASE_BATCH = 19
    CASE_RESULT = 20
    BATCH_DONE = 21
    EVENT = 22
    COV_SYNC = 23
    COV_SYNC_ACK = 24
    COV_GET = 25
    COV_DATA = 26


class Role(IntEnum):
    NONE = 0
    TX = 1
    RX = 2
    TX_RX = 3
    ECHO = 4
    INJECT = 5


class Topology(IntEnum):
    DIRECT = 0
    CLONE = 1
    INDIRECT = 2
    EXTBUF = 3


class SegKind(IntEnum):
    DATA = 0
    EMPTY = 1


class HwKind(IntEnum):
    """Kind of a hardware descriptor carried by a case (mock / injection)."""
    CQE = 0
    FILL = 1
    RAW = 2


class Status(IntEnum):
    OK = 0
    BUILDER_REJECTED = 1
    TX_PARTIAL = 2
    TIMEOUT = 3
    ANOMALY = 4
    ERROR = 5
    SKIPPED = 6


class AnomalyCode(IntEnum):
    NONE = 0
    BUILD_REJECTED = 1
    MBUF_LEAK = 2
    POOL_AUDIT = 3
    SANITY_TX = 4
    SANITY_RX = 5
    CANARY = 6
    STRUCT_MODIFIED = 7
    XSTAT = 8
    QUEUE_OFF = 9
    LINK_DOWN = 10
    DEV_REMOVED = 11
    TX_TIMEOUT = 12
    TX_REJECT = 13
    OP_ERROR = 14
    PMD_LOG = 15
    INTERNAL = 16


class Severity(IntEnum):
    INFO = 0
    WARN = 1
    ERROR = 2
    CRIT = 3


class EventCode(IntEnum):
    WORKER_CRASH = 1
    WORKER_HANG = 2
    WORKER_RESTARTED = 3
    WORKER_EXIT = 4
    LINK = 5
    DEV_REMOVED = 6
    LOG = 7
    RECOVER = 8


class Opcode(IntEnum):
    NOP = 0
    DEV_START = 1
    DEV_STOP = 2
    DEV_RESET = 3
    MTU_SET = 4
    MAC_SET = 5
    MAC_ADD = 6
    MAC_REMOVE = 7
    VLAN_FILTER_SET = 8
    VLAN_OFFLOAD_SET = 9
    VLAN_TPID_SET = 10
    RSS_RETA_UPDATE = 11
    RSS_HASH_UPDATE = 12
    FLOW_VALIDATE = 13
    FLOW_CREATE = 14
    FLOW_DESTROY = 15
    FLOW_FLUSH = 16
    FLOW_QUERY = 17
    UDP_TUNNEL_PORT_ADD = 18
    UDP_TUNNEL_PORT_DEL = 19
    PRIORITY_FLOW_CTRL_SET = 20
    EEPROM_READ = 22
    EEPROM_WRITE = 23
    READ_CLOCK = 24
    RX_BURST_MODE_GET = 25
    TX_BURST_MODE_GET = 26
    STATS_GET = 27
    LINK_GET = 28
    QUEUE_STATE = 29
    HARDWARE_RESET = 30
    MBUF_ALLOC = 40
    MBUF_CLONE = 41
    MBUF_ATTACH = 42
    MBUF_ATTACH_EXTBUF = 43
    MBUF_FREE = 44
    MBUF_FREE_SEG = 45
    MBUF_READ = 46
    MBUF_COPY = 47
    MBUF_LINEARIZE = 48
    MBUF_CONTIGUOUS = 49
    MBUF_PREPEND = 50
    MBUF_APPEND = 51
    MBUF_ADJ = 52
    MBUF_TRIM = 53
    MBUF_SANITY = 54
    MBUF_DUMP = 55
    MBUF_REALLOC = 56
    MBUF_CHAIN = 57
    MBUF_DYNFIELD_REGISTER = 58
    MBUF_DYNFIELD_GET = 59
    MBUF_DYNFIELD_SET = 60


class RecoverLevel(IntEnum):
    NONE = 0
    RESTART = 1
    FLR = 2
    REBIND = 3


# ---- flag bits -------------------------------------------------------------

OPEN_F_AUTO_RESTART = 0x1
OPEN_F_NO_HUGE = 0x2
OPEN_F_NO_PCI = 0x4
OPEN_F_VDEV = 0x8
OPEN_F_MOCK = 0x10

HELLO_F_WANT_COV = 0x1

BUILD_ASAN = 0x1
BUILD_UBSAN = 0x2
BUILD_COV = 0x4
BUILD_MBUF_DEBUG = 0x8
BUILD_MEMPOOL_DEBUG = 0x10
BUILD_POISON = 0x20

WF_HAS_COV = 0x1
WF_HAS_INDIRECT = 0x2
WF_HAS_EXTBUF = 0x4
WF_HAS_CLONE = 0x8
WF_HAS_CANARY = 0x10
WF_HAS_LOG_CAPTURE = 0x20
WF_HAS_FLOW = 0x40
WF_MOCK = 0x80
WF_HAS_INJECT = 0x100

HW_F_VERBATIM = 0x1

CFG_F_FORCE = 0x1
CFG_F_NEW_POOL = 0x2
ADV_F_RX_RSS = 0x1
ADV_F_RX_SCTP_CKSUM = 0x2
ADV_F_TX_QINQ = 0x4
CFGACK_F_XSTATS = 0x1

CASE_F_CAPTURE_FULL = 0x1
CASE_F_STOP_ON_ANOMALY = 0x2
CASE_F_SKIP_COV = 0x4
CASE_F_NO_CANARY = 0x8
CASE_F_ECHO_SWAP_MAC = 0x10
CASE_F_NO_DRAIN = 0x20
CASE_F_NO_SANITY = 0x40
CASE_F_KEEP_MBUFS = 0x80

TX_F_CLONE_SEND = 0x1
TX_F_NO_FREE = 0x2
TX_F_DUMMY_TAIL = 0x4

PKT_F_TAG = 0x1
PKT_F_NO_SANITY = 0x2

M_PKT_LEN = 0x1
M_DATA_LEN = 0x2
M_NB_SEGS = 0x4
M_REFCNT = 0x8
M_PORT = 0x10
M_PRIV_SIZE = 0x20
M_DATA_OFF = 0x40
M_BUF_LEN = 0x80
M_ALL = 0xFF

RES_F_COV_TRUNC = 0x1
RES_F_RX_TRUNC = 0x2
RES_F_RECONFIGURED = 0x4

RX_F_TAG_OK = 0x1
RX_F_SANITY_BAD = 0x2
RX_F_TRUNCATED = 0x4

# fz_pci_dev.reserved[0]: side channels that select the hinic3 PMD's mode
PCIDEV_F_NIC_CDEV = 0x1
PCIDEV_F_BIFUR_CDEV = 0x2


# ---- structs ---------------------------------------------------------------

def _s(fmt: str) -> struct.Struct:
    return struct.Struct("<" + fmt)


S_FRAME_HDR = _s("IHHII")
S_HOST_HELLO = _s("II")
S_PCI_DEV = _s("16sHHHHBBBB16s16s6sBBI16s8s")
S_RECOVER_REQ = _s("16sII")
S_RECOVER_ACK = _s("II232s")
S_OPEN_REQ = _s("IIIIIHH16s64s256s")
S_OPEN_ACK = _s("IIII144s")
S_HELLO = _s("IIQ")
S_WORKER_INFO = _s("26I4Q32s32s16s48s6sH32I")
S_KV_U64 = _s("Q56s")
S_XSTAT_NAME = _s("I60s")
S_PORT_CFG = _s("IIQQ14HIII")
S_CONFIGURE_ACK = _s("IiIIII64s80s")
S_TX_SPEC = _s("HHIII")
S_CASE_HDR = _s("QQQIIIHHHH16sHH64s")
S_BATCH_HDR = _s("IIQ")
S_OP_HDR = _s("HHI")
S_OP_RESULT = _s("HHI")
S_FLOW_HDR = _s("IIHHBBBB")
S_FLOW_ITEM = _s("HHII")
S_FLOW_ACTION = _s("HHI")
S_MBUF_META = _s("5Q4I8HI7H3IH")
S_DYNFIELD = _s("HBBIQ")
S_PKT_HDR = _s("104sHHBBBBI5I")
S_SEG_HDR = _s("IHHHBB")
S_HW_DESC = _s("IHH")
S_TAG = _s("IQI")
S_CASE_RESULT = _s("Q15I")
S_ANOMALY = _s("HHI")
S_XSTAT_DELTA = _s("IIq")
S_RX_SEG = _s("HHHH")
S_RX_SNAP = _s("104sQQIIIIHHIII")
S_BATCH_DONE = _s("QIIII")
S_EVENT = _s("IIQII")

#: name -> struct, used by the cross-check test against the C header
STRUCTS = {
    "fz_frame_hdr": S_FRAME_HDR,
    "fz_host_hello": S_HOST_HELLO,
    "fz_pci_dev": S_PCI_DEV,
    "fz_recover_req": S_RECOVER_REQ,
    "fz_recover_ack": S_RECOVER_ACK,
    "fz_open_req": S_OPEN_REQ,
    "fz_open_ack": S_OPEN_ACK,
    "fz_hello": S_HELLO,
    "fz_worker_info": S_WORKER_INFO,
    "fz_kv_u64": S_KV_U64,
    "fz_xstat_name": S_XSTAT_NAME,
    "fz_port_cfg": S_PORT_CFG,
    "fz_configure_ack": S_CONFIGURE_ACK,
    "fz_tx_spec": S_TX_SPEC,
    "fz_case_hdr": S_CASE_HDR,
    "fz_batch_hdr": S_BATCH_HDR,
    "fz_op_hdr": S_OP_HDR,
    "fz_op_result": S_OP_RESULT,
    "fz_flow_hdr": S_FLOW_HDR,
    "fz_flow_item": S_FLOW_ITEM,
    "fz_flow_action": S_FLOW_ACTION,
    "fz_mbuf_meta": S_MBUF_META,
    "fz_dynfield": S_DYNFIELD,
    "fz_pkt_hdr": S_PKT_HDR,
    "fz_seg_hdr": S_SEG_HDR,
    "fz_hw_desc": S_HW_DESC,
    "fz_tag": S_TAG,
    "fz_case_result": S_CASE_RESULT,
    "fz_anomaly": S_ANOMALY,
    "fz_xstat_delta": S_XSTAT_DELTA,
    "fz_rx_seg": S_RX_SEG,
    "fz_rx_snap": S_RX_SNAP,
    "fz_batch_done": S_BATCH_DONE,
    "fz_event": S_EVENT,
}

# ---- named field views ------------------------------------------------------

_PCI_FIELDS = (
    "bdf vendor_id device_id subsystem_vendor_id subsystem_device_id numa_node "
    "is_huawei dpdk_bound has_netdev driver netdev mac link_up pad0 "
    "speed_mbps iommu_group reserved"
).split()
PciDev = namedtuple("PciDev", _PCI_FIELDS)

_WORKER_FIELDS = (
    "dpdk_version build_flags flags cov_map_size max_rx_queues max_tx_queues "
    "min_rx_desc max_rx_desc min_tx_desc max_tx_desc max_mtu min_mtu "
    "max_lro_pkt_size rx_burst_max tx_burst_max reta_size n_ptypes n_flags "
    "n_xstats port_id mempool_mbufs mempool_cache data_room_size priv_size "
    "headroom reserved0 rx_offload_capa tx_offload_capa rss_offload_capa "
    "tag_key dpdk_version_str pmd_name bdf git_hash mac reserved1 ptypes"
).split()
WorkerInfo = namedtuple("WorkerInfo", _WORKER_FIELDS)

_CFG_FIELDS = (
    "flags mtu rx_offloads tx_offloads nb_rx_q nb_tx_q nb_rx_desc nb_tx_desc "
    "rx_free_thresh tx_free_thresh tx_rs_thresh reserved0 lpbk_mode "
    "adv_flags pvid inner_vlan_tpid rx_drop_en reserved rss_hf "
    "max_lro_pkt_size reserved2"
).split()
PortCfgWire = namedtuple("PortCfgWire", _CFG_FIELDS)

_TX_FIELDS = "queue cycles gap_us drain_us reserved".split()
TxSpecWire = namedtuple("TxSpecWire", _TX_FIELDS)

_CASE_FIELDS = (
    "case_id tag_lo tag_hi flags timeout_us expect_pkts role n_ops n_pkts "
    "tx_flags tx n_hw hw_flags cfg"
).split()
CaseHdrWire = namedtuple("CaseHdrWire", _CASE_FIELDS)

_HW_FIELDS = "len kind flags".split()
HwDescWire = namedtuple("HwDescWire", _HW_FIELDS)

_META_FIELDS = (
    "set_mask ol_flags timestamp userdata userdata2 packet_type rss fdir_lo "
    "fdir_hi l2_len l3_len l4_len tso_segsz outer_l2_len outer_l3_len "
    "vlan_tci vlan_tci_outer pkt_len data_len nb_segs refcnt port priv_size "
    "data_off buf_len reserved reserved2 reserved3 reserved4"
).split()
MbufMetaWire = namedtuple("MbufMetaWire", _META_FIELDS)

_PKT_FIELDS = (
    "meta tag_off repeat topology n_segs n_dyn flags clone_count reserved"
).split()
PktHdrWire = namedtuple("PktHdrWire", _PKT_FIELDS)

_SEG_FIELDS = "len data_off buf_len data_len kind flags".split()
SegHdrWire = namedtuple("SegHdrWire", _SEG_FIELDS)

_DYN_FIELDS = "off size reserved0 reserved1 value".split()
DynFieldWire = namedtuple("DynFieldWire", _DYN_FIELDS)

_RESULT_FIELDS = (
    "case_id status flags elapsed_us tx_sent tx_not_sent tx_freed rx_count "
    "n_op_results n_anomalies n_xstats n_cov n_rx reserved0 reserved1 reserved2"
).split()
CaseResultWire = namedtuple("CaseResultWire", _RESULT_FIELDS)

_SNAP_FIELDS = (
    "meta tag_case rx_ns tag_seq payload_len payload_hash n_segs tag_off "
    "flags queue reserved"
).split()
RxSnapWire = namedtuple("RxSnapWire", _SNAP_FIELDS)

_EVENT_FIELDS = "code epoch case_id len reserved".split()
EventWire = namedtuple("EventWire", _EVENT_FIELDS)

_OPEN_REQ_FIELDS = (
    "flags watchdog_ms lcore mempool_mbufs mempool_cache data_room_size "
    "priv_size port_bdf build_id eal_extra"
).split()
OpenReqWire = namedtuple("OpenReqWire", _OPEN_REQ_FIELDS)

_OPEN_ACK_FIELDS = "status session_id epoch worker_pid message".split()
OpenAckWire = namedtuple("OpenAckWire", _OPEN_ACK_FIELDS)

_CFGACK_FIELDS = (
    "status err reconfigured flags n_xstats reserved applied message"
).split()
ConfigureAckWire = namedtuple("ConfigureAckWire", _CFGACK_FIELDS)

_ANOM_FIELDS = "code severity len".split()
AnomalyWire = namedtuple("AnomalyWire", _ANOM_FIELDS)

_OPRES_FIELDS = "opcode status len".split()
OpResultWire = namedtuple("OpResultWire", _OPRES_FIELDS)

_XSTAT_DELTA_FIELDS = "id reserved delta".split()
XstatDeltaWire = namedtuple("XstatDeltaWire", _XSTAT_DELTA_FIELDS)

_RXSEG_FIELDS = "data_off data_len buf_len reserved".split()
RxSegWire = namedtuple("RxSegWire", _RXSEG_FIELDS)

_BATCH_DONE_FIELDS = "first_case_id n_cases n_anomalies flags reserved".split()
BatchDoneWire = namedtuple("BatchDoneWire", _BATCH_DONE_FIELDS)

_FLOW_HDR_FIELDS = (
    "n_items n_actions group priority ingress egress transfer reserved"
).split()
FlowHdrWire = namedtuple("FlowHdrWire", _FLOW_HDR_FIELDS)

_FLOW_ITEM_FIELDS = "type flags spec_len mask_len".split()
FlowItemWire = namedtuple("FlowItemWire", _FLOW_ITEM_FIELDS)

_FLOW_ACTION_FIELDS = "type flags conf_len".split()
FlowActionWire = namedtuple("FlowActionWire", _FLOW_ACTION_FIELDS)


def cstr(raw: bytes) -> str:
    """Decode a NUL padded fixed-size char array."""
    return raw.split(b"\0", 1)[0].decode("utf-8", "replace")


def pstr(text: str, size: int) -> bytes:
    """Encode text into a NUL padded fixed-size char array."""
    raw = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    if len(raw) > size:
        raise ProtoError(f"string too long for {size}-byte field: {text!r}")
    return raw + b"\0" * (size - len(raw))


# ---- framing ---------------------------------------------------------------

def pack_frame(msg_type: int, seq: int, payload: bytes = b"") -> bytes:
    if len(payload) > MAX_FRAME:
        raise ProtoError(f"frame payload too large: {len(payload)}")
    return S_FRAME_HDR.pack(MAGIC, PROTO_VERSION, int(msg_type), len(payload), seq) + payload


def unpack_frame_header(buf: bytes) -> tuple[int, int, int]:
    """Return (msg_type, seq, payload_len) from at least 16 bytes."""
    if len(buf) < S_FRAME_HDR.size:
        raise ProtoError("short frame header")
    magic, version, msg_type, length, seq = S_FRAME_HDR.unpack_from(buf)
    if magic != MAGIC:
        raise ProtoError(f"bad frame magic {magic:#x}")
    if version != PROTO_VERSION:
        raise ProtoError(f"unsupported protocol version {version}")
    if length > MAX_FRAME:
        raise ProtoError(f"frame length {length} exceeds limit")
    return msg_type, seq, length


def iter_frames(buf: bytes):
    """Yield (msg_type, seq, payload) for every complete frame in ``buf``.

    Raises ProtoError if the buffer ends in the middle of a frame; callers
    that read from a stream should keep the remainder and retry.
    """
    off = 0
    while off < len(buf):
        if len(buf) - off < S_FRAME_HDR.size:
            raise ProtoError("truncated frame header")
        msg_type, seq, length = unpack_frame_header(buf[off:])
        end = off + S_FRAME_HDR.size + length
        if end > len(buf):
            raise ProtoError("truncated frame payload")
        yield msg_type, seq, buf[off + S_FRAME_HDR.size:end]
        off = end


class Reader:
    """Bounds-checked cursor over a payload."""

    __slots__ = ("_buf", "_off")

    def __init__(self, buf: bytes):
        self._buf = buf
        self._off = 0

    @property
    def remaining(self) -> int:
        return len(self._buf) - self._off

    def take(self, n: int) -> bytes:
        if n < 0 or self.remaining < n:
            raise ProtoError(f"truncated payload: need {n} bytes, {self.remaining} left")
        out = self._buf[self._off:self._off + n]
        self._off += n
        return out

    def unpack(self, st: struct.Struct):
        return st.unpack(self.take(st.size))

    def done(self) -> bool:
        return self.remaining == 0


# ---- message codecs ---------------------------------------------------------

def encode_host_hello() -> bytes:
    return S_HOST_HELLO.pack(PROTO_VERSION, 0)


def encode_open_req(flags: int = 0, watchdog_ms: int = 0, lcore: int = 0,
                    mempool_mbufs: int = 0, mempool_cache: int = 0,
                    data_room_size: int = 0, priv_size: int = 0,
                    port_bdf: str = "", build_id: str = "",
                    eal_extra: str = "") -> bytes:
    return S_OPEN_REQ.pack(flags, watchdog_ms, lcore, mempool_mbufs,
                           mempool_cache, data_room_size, priv_size,
                           pstr(port_bdf, 16), pstr(build_id, 64),
                           pstr(eal_extra, 256))


def decode_open_req(payload: bytes) -> OpenReqWire:
    req = OpenReqWire._make(S_OPEN_REQ.unpack(payload))
    return req._replace(port_bdf=cstr(req.port_bdf), build_id=cstr(req.build_id),
                        eal_extra=cstr(req.eal_extra))


def encode_open_ack(status: int, session_id: int, epoch: int, worker_pid: int,
                    message: str = "") -> bytes:
    return S_OPEN_ACK.pack(status, session_id, epoch, worker_pid, pstr(message, 144))


def decode_open_ack(payload: bytes) -> OpenAckWire:
    status, session_id, epoch, worker_pid, message = S_OPEN_ACK.unpack(payload)
    return OpenAckWire(status, session_id, epoch, worker_pid, cstr(message))


def encode_hello(flags: int = 0, tag_key: int = 0) -> bytes:
    return S_HELLO.pack(flags, 0, tag_key)


def decode_hello(payload: bytes) -> tuple[int, int]:
    flags, _reserved, tag_key = S_HELLO.unpack(payload)
    return flags, tag_key


def encode_worker_info(info: WorkerInfo, flags_table: list[tuple[str, int]],
                       xstats: list[str]) -> bytes:
    """Serialize a WorkerInfo plus its flag and xstats name tables."""
    ptypes = list(info.ptypes)[:32] + [0] * (32 - len(info.ptypes[:32]))
    base = info._replace(n_flags=len(flags_table), n_xstats=len(xstats),
                         ptypes=tuple(ptypes))
    # struct fz_worker_info stores ptypes as 32 separate integers
    values = list(base)
    values[-1:] = ptypes
    out = [S_WORKER_INFO.pack(*values)]
    for name, value in flags_table:
        out.append(S_KV_U64.pack(value, pstr(name, 56)))
    for idx, name in enumerate(xstats):
        out.append(S_XSTAT_NAME.pack(idx, pstr(name, 60)))
    return b"".join(out)


def decode_worker_info(payload: bytes) -> tuple[WorkerInfo, dict[str, int], list[str]]:
    r = Reader(payload)
    raw = r.unpack(S_WORKER_INFO)
    info = WorkerInfo._make(raw[:-32] + (raw[-32:],))
    flags = {}
    for _ in range(info.n_flags):
        value, name = r.unpack(S_KV_U64)
        flags[cstr(name)] = value
    xstats = [cstr(r.unpack(S_XSTAT_NAME)[1]) for _ in range(info.n_xstats)]
    if not r.done():
        raise ProtoError("trailing bytes after worker info")
    info = info._replace(
        dpdk_version_str=cstr(info.dpdk_version_str),
        pmd_name=cstr(info.pmd_name), bdf=cstr(info.bdf),
        git_hash=cstr(info.git_hash),
        ptypes=tuple(info.ptypes[:info.n_ptypes]),
    )
    return info, flags, xstats


def encode_pci_list(devs: list[PciDev]) -> bytes:
    return b"".join(S_PCI_DEV.pack(*d) for d in devs)


def decode_pci_list(payload: bytes) -> list[PciDev]:
    if len(payload) % S_PCI_DEV.size:
        raise ProtoError("pci list is not a whole number of entries")
    out = []
    for off in range(0, len(payload), S_PCI_DEV.size):
        d = PciDev._make(S_PCI_DEV.unpack_from(payload, off))
        out.append(d._replace(
            bdf=cstr(d.bdf), driver=cstr(d.driver), netdev=cstr(d.netdev),
            iommu_group=cstr(d.iommu_group),
            mac=bytes(d.mac), reserved=bytes(d.reserved)))
    return out


def encode_recover_req(bdf: str, level: int, session_id: int = 0) -> bytes:
    return S_RECOVER_REQ.pack(pstr(bdf, 16), level, session_id)


def decode_recover_req(payload: bytes) -> tuple[str, int, int]:
    bdf, level, session_id = S_RECOVER_REQ.unpack(payload)
    return cstr(bdf), level, session_id


def encode_recover_ack(status: int, level_done: int, message: str = "") -> bytes:
    return S_RECOVER_ACK.pack(status, level_done, pstr(message, 232))


def decode_recover_ack(payload: bytes) -> tuple[int, int, str]:
    status, level_done, message = S_RECOVER_ACK.unpack(payload)
    return status, level_done, cstr(message)


def encode_port_cfg(cfg: PortCfgWire) -> bytes:
    return S_PORT_CFG.pack(*cfg)


def decode_port_cfg(payload: bytes) -> PortCfgWire:
    return PortCfgWire._make(S_PORT_CFG.unpack(payload))


def encode_configure_ack(status: int, err: int, reconfigured: int, flags: int,
                         applied: PortCfgWire, message: str = "",
                         xstats: list[str] | None = None) -> bytes:
    xstats = xstats or []
    out = [S_CONFIGURE_ACK.pack(status, err, reconfigured, flags, len(xstats), 0,
                                encode_port_cfg(applied), pstr(message, 80))]
    for idx, name in enumerate(xstats):
        out.append(S_XSTAT_NAME.pack(idx, pstr(name, 60)))
    return b"".join(out)


def decode_configure_ack(payload: bytes) -> tuple[ConfigureAckWire, list[str]]:
    r = Reader(payload)
    status, err, reconfigured, flags, n_xstats, _res, applied, message = r.unpack(S_CONFIGURE_ACK)
    xstats = [cstr(r.unpack(S_XSTAT_NAME)[1]) for _ in range(n_xstats)]
    ack = ConfigureAckWire(status, err, reconfigured, flags, n_xstats, 0,
                           decode_port_cfg(applied), cstr(message))
    return ack, xstats


def encode_batch_hdr(n_cases: int, first_case_id: int, flags: int = 0) -> bytes:
    return S_BATCH_HDR.pack(n_cases, flags, first_case_id)


def decode_batch_hdr(payload: bytes) -> tuple[int, int, int]:
    n_cases, flags, first_case_id = S_BATCH_HDR.unpack(payload)
    return n_cases, flags, first_case_id


def encode_op(opcode: int, args: bytes = b"", flags: int = 0) -> bytes:
    return S_OP_HDR.pack(opcode, flags, len(args)) + args


def encode_flow_hdr(hdr: FlowHdrWire) -> bytes:
    return S_FLOW_HDR.pack(*hdr)


def encode_flow_item(item: FlowItemWire, spec: bytes, mask: bytes) -> bytes:
    return S_FLOW_ITEM.pack(item.type, item.flags, len(spec), len(mask)) + spec + mask


def encode_flow_action(action: FlowActionWire, conf: bytes) -> bytes:
    return S_FLOW_ACTION.pack(action.type, action.flags, len(conf)) + conf


def decode_flow_blob(payload: bytes):
    """Return (hdr, [(item, spec, mask)], [(action, conf)])."""
    r = Reader(payload)
    hdr = FlowHdrWire._make(r.unpack(S_FLOW_HDR))
    items = []
    for _ in range(hdr.n_items):
        it = FlowItemWire._make(r.unpack(S_FLOW_ITEM))
        items.append((it, r.take(it.spec_len), r.take(it.mask_len)))
    actions = []
    for _ in range(hdr.n_actions):
        ac = FlowActionWire._make(r.unpack(S_FLOW_ACTION))
        actions.append((ac, r.take(ac.conf_len)))
    return hdr, items, actions


def encode_mbuf_meta(meta: MbufMetaWire) -> bytes:
    return S_MBUF_META.pack(*meta)


def decode_mbuf_meta(raw: bytes) -> MbufMetaWire:
    return MbufMetaWire._make(S_MBUF_META.unpack(raw))


def encode_dynfield(off: int, size: int, value: int) -> bytes:
    return S_DYNFIELD.pack(off, size, 0, 0, value)


def decode_dynfield(raw: bytes) -> DynFieldWire:
    return DynFieldWire._make(S_DYNFIELD.unpack(raw))


def encode_pkt_hdr(hdr: PktHdrWire) -> bytes:
    return S_PKT_HDR.pack(encode_mbuf_meta(hdr.meta), hdr.tag_off, hdr.repeat,
                          hdr.topology, hdr.n_segs, hdr.n_dyn, hdr.flags,
                          hdr.clone_count, *hdr.reserved)


def decode_pkt_hdr(raw: bytes) -> PktHdrWire:
    meta, tag_off, repeat, topology, n_segs, n_dyn, flags, clone_count, *res = \
        S_PKT_HDR.unpack(raw)
    return PktHdrWire(decode_mbuf_meta(meta), tag_off, repeat, topology, n_segs,
                      n_dyn, flags, clone_count, tuple(res))


def encode_seg_hdr(hdr: SegHdrWire) -> bytes:
    return S_SEG_HDR.pack(*hdr)


def decode_seg_hdr(raw: bytes) -> SegHdrWire:
    return SegHdrWire._make(S_SEG_HDR.unpack(raw))


def encode_hw_desc(kind: int, data: bytes, flags: int = 0) -> bytes:
    return S_HW_DESC.pack(len(data), kind, flags) + data


def decode_hw_desc(r: Reader) -> tuple[HwDescWire, bytes]:
    hdr = HwDescWire._make(r.unpack(S_HW_DESC))
    return hdr, r.take(hdr.len)


def encode_tag(tag_key: int, case_id: int, seq: int) -> bytes:
    return S_TAG.pack(TAG_MAGIC ^ (tag_key & 0xFFFFFFFF), case_id, seq)


def decode_tag(raw: bytes, tag_key: int) -> tuple[int, int] | None:
    """Return (case_id, seq) if ``raw`` starts with a valid tag, else None."""
    if len(raw) < TAG_LEN:
        return None
    magic, case_id, seq = S_TAG.unpack_from(raw)
    if magic != (TAG_MAGIC ^ (tag_key & 0xFFFFFFFF)):
        return None
    return case_id, seq


def fnv1a32(data: bytes) -> int:
    h = 0x811C9DC5
    for b in data:
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def encode_case_result(res: CaseResultWire, op_results: list[tuple[OpResultWire, bytes]],
                       anomalies: list[tuple[AnomalyWire, bytes]],
                       xstats: list[XstatDeltaWire], cov_ids: list[int],
                       rx: list[tuple[RxSnapWire, list[RxSegWire], bytes]]) -> bytes:
    """Serialize a case result and its variable parts.

    ``rx`` entries are (snapshot, per-segment descriptors, payload bytes or b"").
    """
    out = [S_CASE_RESULT.pack(*res)]
    for hdr, data in op_results:
        if len(data) != hdr.len:
            raise ProtoError("op result length mismatch")
        out.append(S_OP_RESULT.pack(*hdr))
        out.append(data)
    for hdr, data in anomalies:
        if len(data) != hdr.len:
            raise ProtoError("anomaly length mismatch")
        out.append(S_ANOMALY.pack(*hdr))
        out.append(data)
    for x in xstats:
        out.append(S_XSTAT_DELTA.pack(*x))
    for cid in cov_ids:
        out.append(struct.pack("<I", cid))
    for snap, segs, payload in rx:
        if len(segs) != snap.n_segs:
            raise ProtoError("rx snapshot segment count mismatch")
        out.append(S_RX_SNAP.pack(encode_mbuf_meta(snap.meta), snap.tag_case,
                                  snap.rx_ns, snap.tag_seq, snap.payload_len,
                                  snap.payload_hash, snap.n_segs, snap.tag_off,
                                  snap.flags, snap.queue, *snap.reserved))
        for seg in segs:
            out.append(S_RX_SEG.pack(*seg))
        out.append(payload)
    return b"".join(out)


def decode_case_result(payload: bytes) -> dict:
    """Parse a case result into a dict with its variable parts.

    Returns ``{"hdr": CaseResultWire, "ops": [(OpResultWire, bytes)],
    "anomalies": [(AnomalyWire, str)], "xstats": [XstatDeltaWire],
    "cov": [int], "rx": [(RxSnapWire, [RxSegWire], bytes)]}``.
    """
    r = Reader(payload)
    hdr = CaseResultWire._make(r.unpack(S_CASE_RESULT))
    ops = []
    for _ in range(hdr.n_op_results):
        oh = OpResultWire._make(r.unpack(S_OP_RESULT))
        ops.append((oh, r.take(oh.len)))
    anomalies = []
    for _ in range(hdr.n_anomalies):
        ah = AnomalyWire._make(r.unpack(S_ANOMALY))
        anomalies.append((ah, r.take(ah.len).decode("utf-8", "replace")))
    xstats = [XstatDeltaWire._make(r.unpack(S_XSTAT_DELTA)) for _ in range(hdr.n_xstats)]
    cov = list(struct.unpack(f"<{hdr.n_cov}I", r.take(4 * hdr.n_cov))) if hdr.n_cov else []
    rx = []
    for _ in range(hdr.n_rx):
        raw = r.take(S_RX_SNAP.size)
        meta, tag_case, rx_ns, tag_seq, plen, phash, n_segs, tag_off, flags, queue, *res = \
            S_RX_SNAP.unpack(raw)
        snap = RxSnapWire(decode_mbuf_meta(meta), tag_case, rx_ns, tag_seq, plen,
                          phash, n_segs, tag_off, flags, queue, tuple(res))
        segs = [RxSegWire._make(r.unpack(S_RX_SEG)) for _ in range(n_segs)]
        payload = r.take(plen) if plen else b""
        rx.append((snap, segs, payload))
    if not r.done():
        raise ProtoError("trailing bytes after case result")
    return {"hdr": hdr, "ops": ops, "anomalies": anomalies, "xstats": xstats,
            "cov": cov, "rx": rx}


def encode_batch_done(n_cases: int, n_anomalies: int, first_case_id: int = 0,
                      flags: int = 0) -> bytes:
    return S_BATCH_DONE.pack(first_case_id, n_cases, n_anomalies, flags, 0)


def decode_batch_done(payload: bytes) -> BatchDoneWire:
    return BatchDoneWire._make(S_BATCH_DONE.unpack(payload))


def encode_event(code: int, epoch: int, case_id: int, text: str = "") -> bytes:
    raw = text.encode("utf-8")
    return S_EVENT.pack(code, epoch, case_id, len(raw), 0) + raw


def decode_event(payload: bytes) -> tuple[EventWire, str]:
    r = Reader(payload)
    code, epoch, case_id, length, _res = r.unpack(S_EVENT)
    text = r.take(length).decode("utf-8", "replace")
    return EventWire(code, epoch, case_id, length, 0), text

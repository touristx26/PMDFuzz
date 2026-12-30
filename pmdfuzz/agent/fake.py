"""In-process fake of the supervisor and its workers.

``FakeHost`` listens on 127.0.0.1 and speaks the real wire protocol, so the
console's client, session and campaign code can be exercised without DPDK, a
NIC or a second machine. The simulated workers are deliberately simple: they
move bytes, not hardware, but they keep the contract of the real ones.

What a simulated worker does with a case:

* TX / TX_RX: builds the wire image of every packet (tag patched at
  ``tag_off``; TSO split into ``tso_segsz`` chunks; one VLAN tag inserted for
  ``TX_VLAN``, two for ``TX_QINQ``; checksums left exactly as sent) and hands
  it to every other worker of its wire group, with the configured loss,
  duplication, reordering and latency. TX_RX also receives its own frames.
* RX: waits for frames whose tag is in ``[tag_lo, tag_hi]`` for the case's
  ``timeout_us`` (or a short default), stops early after ``expect_pkts``
  tagged frames and a quiet gap, and snapshots what arrived.
* ECHO: receives like RX, then puts the frames back on the wire.
* INJECT: not supported by a simulated NIC; the result is an error.

Fault knobs (constructor keyword arguments, readable and writable at run
time): ``loss``, ``dup``, ``reorder`` (probabilities), ``latency_us``,
``crash_at`` / ``crash_after`` (a case id / the Nth case a worker sees),
``crash_restart_delay`` (seconds; ``None`` drops the session instead of
restarting), ``hang_at`` / ``hang_after`` / ``hang_restart_delay``,
``anomaly`` (an anomaly code, or a callable ``(case, worker) -> code | None``),
``cov`` (a callable ``case -> list[int]`` of coverage ids), ``rx_timeout``,
``arm_grace`` (seconds a frame is held for a receiver that has not opened its
window yet; 0 drops it at once, as hardware would), ``seed``, ``build_flags``,
``pmd_name``.
"""

from __future__ import annotations

import itertools
import json
import os
import random
import re
import select
import socket
import struct
import threading
import time

from .. import proto as P
from .. import wire
from ..abi import dpdk_24_11 as abi24
from ..model import Case, Pkt

HUAWEI_VENDOR = 0x19E5
SP620_PF_DEVICE = 0x0222
BUF_LEN = 2048
HEADROOM = 128
TAG_SCAN = 128

XSTATS = [
    "rx_packets", "rx_bytes", "rx_errors", "rx_missed_errors",
    "rx_mbuf_allocation_errors", "rx_q0_errors", "tx_packets", "tx_bytes",
    "tx_errors", "tx_q0_offload_errors", "tx_q0_sge_len0", "tx_q0_mbuf_null",
    "tx_q0_tx_busy",
]

_TX = abi24.MBUF_F_TX
_RX = abi24.MBUF_F_RX
_RX_OFF = abi24.ETH_RX_OFFLOAD

# what a net_hinic3 port reports, from the PMD's dev_info (docs/PMD_NOTES.md)
HINIC3_RX_OFFLOADS = (
    _RX_OFF["VLAN_STRIP"] | _RX_OFF["IPV4_CKSUM"] | _RX_OFF["UDP_CKSUM"]
    | _RX_OFF["TCP_CKSUM"] | _RX_OFF["SCTP_CKSUM"] | _RX_OFF["VLAN_FILTER"]
    | _RX_OFF["SCATTER"] | _RX_OFF["TCP_LRO"] | _RX_OFF["RSS_HASH"]
    | _RX_OFF["QINQ_STRIP"])
HINIC3_TX_OFFLOADS = (
    abi24.ETH_TX_OFFLOAD["VLAN_INSERT"] | abi24.ETH_TX_OFFLOAD["IPV4_CKSUM"]
    | abi24.ETH_TX_OFFLOAD["UDP_CKSUM"] | abi24.ETH_TX_OFFLOAD["TCP_CKSUM"]
    | abi24.ETH_TX_OFFLOAD["SCTP_CKSUM"] | abi24.ETH_TX_OFFLOAD["OUTER_IPV4_CKSUM"]
    | abi24.ETH_TX_OFFLOAD["OUTER_UDP_CKSUM"] | abi24.ETH_TX_OFFLOAD["VXLAN_TNL_TSO"]
    | abi24.ETH_TX_OFFLOAD["TCP_TSO"] | abi24.ETH_TX_OFFLOAD["MULTI_SEGS"]
    | abi24.ETH_TX_OFFLOAD["QINQ_INSERT"] | abi24.ETH_TX_OFFLOAD["GENEVE_TNL_TSO"]
    | abi24.ETH_TX_OFFLOAD["IPIP_TNL_TSO"])
HINIC3_RSS = (
    abi24.ETH_RSS["IPV4"] | abi24.ETH_RSS["FRAG_IPV4"]
    | abi24.ETH_RSS["NONFRAG_IPV4_TCP"] | abi24.ETH_RSS["NONFRAG_IPV4_UDP"]
    | abi24.ETH_RSS["NONFRAG_IPV4_OTHER"] | abi24.ETH_RSS["IPV6"]
    | abi24.ETH_RSS["FRAG_IPV6"] | abi24.ETH_RSS["NONFRAG_IPV6_TCP"]
    | abi24.ETH_RSS["NONFRAG_IPV6_UDP"] | abi24.ETH_RSS["NONFRAG_IPV6_OTHER"]
    | abi24.ETH_RSS["IPV6_EX"] | abi24.ETH_RSS["IPV6_TCP_EX"]
    | abi24.ETH_RSS["IPV6_UDP_EX"])

_BDF_RE = re.compile(r"^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$")


def _flag_table() -> list[tuple[str, int]]:
    """Full C macro names for every flag, as the real worker reports them."""
    out: list[tuple[str, int]] = []
    for prefix, table in (("RTE_MBUF_F_", abi24.MBUF_F_TX),
                          ("RTE_MBUF_F_", abi24.MBUF_F_RX),
                          ("RTE_ETH_TX_OFFLOAD_", abi24.ETH_TX_OFFLOAD),
                          ("RTE_ETH_RX_OFFLOAD_", abi24.ETH_RX_OFFLOAD),
                          ("RTE_ETH_RSS_", abi24.ETH_RSS)):
        for name, value in table.items():
            if value:
                out.append((prefix + name, value))
    return out


FLAG_TABLE = _flag_table()


def _looks_like_bdf(name: str) -> bool:
    return bool(_BDF_RE.match(name))


def find_tag(frame: bytes, tag_key: int) -> tuple[int, int, int] | None:
    """(offset, case_id, seq) of the first valid tag in the frame's head."""
    limit = min(len(frame), TAG_SCAN) - P.TAG_LEN
    for off in range(limit + 1):
        found = P.decode_tag(frame[off:off + P.TAG_LEN], tag_key)
        if found is not None:
            return off, found[0], found[1]
    return None


def wire_frames(pkt: Pkt, case_id: int, seq: int, tag_key: int) -> list[bytes]:
    """The frames a PMD would put on the wire for one packet."""
    data = pkt.data
    off = pkt.tag_off
    if off is not None and off + P.TAG_LEN <= len(data):
        data = data[:off] + P.encode_tag(tag_key, case_id, seq) + data[off + P.TAG_LEN:]
    meta = pkt.meta
    flags = meta.ol_flags
    if flags & _TX["TX_VLAN"] and len(data) >= 12:
        data = data[:12] + struct.pack("!HH", 0x8100, meta.vlan_tci & 0xFFFF) + data[12:]
    if flags & _TX["TX_QINQ"] and len(data) >= 12:
        data = data[:12] + struct.pack("!HH", 0x88A8, meta.vlan_tci_outer & 0xFFFF) + data[12:]
    if (flags & _TX["TX_TCP_SEG"]) and meta.tso_segsz > 0:
        hdr_len = meta.l2_len + meta.l3_len + meta.l4_len
        if 0 < hdr_len < len(data):
            return _tso_segments(data, hdr_len, meta.l2_len, meta.l3_len,
                                 meta.l4_len, meta.tso_segsz)
    return [data]


def _tso_segments(data: bytes, hdr_len: int, l2_len: int, l3_len: int, l4_len: int,
                  segsz: int) -> list[bytes]:
    header = data[:hdr_len]
    payload = data[hdr_len:]
    l4_off = l2_len + l3_len
    seqno = 0
    if l4_off + 8 <= len(header):
        seqno = int.from_bytes(header[l4_off + 4:l4_off + 8], "big")
    out = []
    for i in range(0, max(len(payload), 1), segsz):
        chunk = payload[i:i + segsz]
        h = bytearray(header)
        version = (h[l2_len] >> 4) if l2_len < len(h) else 0
        total = hdr_len + len(chunk)
        if version == 4 and l2_len + 6 <= len(h):
            h[l2_len + 2:l2_len + 4] = struct.pack("!H", (total - l2_len) & 0xFFFF)
            ident = int.from_bytes(h[l2_len + 4:l2_len + 6], "big")
            h[l2_len + 4:l2_len + 6] = struct.pack("!H", (ident + i // segsz) & 0xFFFF)
        elif version == 6 and l2_len + 6 <= len(h):
            h[l2_len + 4:l2_len + 6] = struct.pack("!H", (total - l2_len - 40) & 0xFFFF)
        if l4_off + 14 <= len(h):
            h[l4_off + 4:l4_off + 8] = struct.pack("!I", (seqno + i) & 0xFFFFFFFF)
            last = i + segsz >= len(payload)
            h[l4_off + 13] = (h[l4_off + 13] | 0x08 | (0x01 if last else 0)) & 0xFF
        out.append(bytes(h) + chunk)
    return out


def parse_lengths(data: bytes) -> tuple[int, int, int, int, int]:
    """(l2_len, l3_len, l4_len, ethertype, ip_proto) of a received frame."""
    if len(data) < 14:
        return len(data), 0, 0, 0, 0
    ethertype = int.from_bytes(data[12:14], "big")
    off = 14
    while ethertype in (0x8100, 0x88A8) and len(data) >= off + 4:
        ethertype = int.from_bytes(data[off + 2:off + 4], "big")
        off += 4
    l2_len = off
    if ethertype == 0x0800 and len(data) >= off + 20:
        l3_len = (data[off] & 0x0F) * 4
        proto = data[off + 9]
    elif ethertype == 0x86DD and len(data) >= off + 40:
        l3_len = 40
        proto = data[off + 6]
    else:
        return l2_len, 0, 0, ethertype, 0
    l4_len = {6: 20, 17: 8, 132: 12}.get(proto, 0)
    l4_len = max(0, min(l4_len, len(data) - l2_len - l3_len))
    return l2_len, l3_len, l4_len, ethertype, proto


def default_cov(case: Case) -> list[int]:
    """A deterministic stand-in for coverage: new ids as cases vary."""
    ids = []
    for pkt in case.pkts:
        data = pkt.data
        ids.append(P.fnv1a32(bytes([pkt.meta.ol_flags & 0xFF, pkt.n_segs & 0xFF,
                                     len(data) & 0xFF, (len(data) >> 8) & 0xFF])) % 256)
    if case.ops:
        ids.append(1000 + (case.ops[0].opcode % 64))
    ids.append(2000 + (int(case.role) & 0x7))
    return ids


# ---- connection -------------------------------------------------------------

class _FakeConn:
    """Frame I/O on one accepted socket."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.closed = False
        self._buf = bytearray()
        self._send_lock = threading.Lock()

    def _take(self):
        hdr = P.S_FRAME_HDR.size
        if len(self._buf) < hdr:
            return None
        try:
            msg_type, seq, length = P.unpack_frame_header(bytes(self._buf[:hdr]))
        except P.ProtoError:
            self.close()
            return None
        if len(self._buf) < hdr + length:
            return None
        payload = bytes(self._buf[hdr:hdr + length])
        del self._buf[:hdr + length]
        return msg_type, seq, payload

    def recv_frame(self, stop: threading.Event, on_idle=None):
        """Next frame as (type, seq, payload); None on close or stop."""
        while True:
            frame = self._take()
            if frame is not None:
                return frame
            if stop.is_set() or self.closed:
                return None
            try:
                ready, _, _ = select.select([self.sock], [], [], 0.05)
            except (OSError, ValueError):
                return None
            if not ready:
                if on_idle is not None:
                    on_idle()
                continue
            try:
                data = self.sock.recv(65536)
            except (socket.timeout, BlockingIOError):
                continue
            except OSError:
                return None
            if not data:
                return None
            self._buf += data

    def send(self, msg_type: int, seq: int = 0, payload: bytes = b"") -> bool:
        with self._send_lock:
            if self.closed:
                return False
            try:
                self.sock.sendall(P.pack_frame(msg_type, seq, payload))
                return True
            except OSError:
                self.closed = True
                return False

    def close(self) -> None:
        self.closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


# ---- simulated worker -------------------------------------------------------

class FakeWorker:
    """One simulated port: state, a receive window and case execution."""

    def __init__(self, host: "FakeHost", name: str, index: int):
        self.host = host
        self.name = name
        self.index = index
        self.bdf = name if _looks_like_bdf(name) else f"0000:3b:00.{index}"
        self.epoch = 0
        self.cfg: P.PortCfgWire | None = None
        self.tag_key = 0
        self.seen: set[int] = set()
        self.cases_seen = 0
        self.dropped = 0
        self.dead = False
        self.hang = False
        self.hang_case = 0
        self.restart_at: float | None = None
        self.last_anomalies = 0
        self._flow_handles = itertools.count(1)
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._window: tuple[int, int] | None = None
        self._inbox: list[bytes] = []
        self._pending: list[tuple[float, list[bytes]]] = []

    # -- lifecycle ------------------------------------------------------------

    def start(self) -> None:
        with self._lock:
            self.epoch += 1
            self.dead = False
            self.hang = False
            self.restart_at = None
            self.cfg = None

    def _die(self, hang: bool, case_id: int, delay: float | None) -> None:
        with self._lock:
            self.dead = True
            self.hang = hang
            self.hang_case = case_id
            self.restart_at = None if delay is None else time.monotonic() + delay
            self._window = None
            self._inbox = []

    def maybe_restart(self, conn: _FakeConn) -> None:
        """Bring a dead worker back once its restart delay has passed."""
        with self._lock:
            if not self.dead or self.restart_at is None:
                return
            if time.monotonic() < self.restart_at:
                return
            was_hang, hang_case, old_epoch = self.hang, self.hang_case, self.epoch
            self.epoch += 1
            self.dead = False
            self.hang = False
            self.restart_at = None
            self.cfg = None
            epoch = self.epoch
        if was_hang:
            conn.send(P.MsgType.EVENT, 0, P.encode_event(
                P.EventCode.WORKER_HANG, old_epoch, hang_case,
                f"watchdog: {self.name} made no progress in case {hang_case}"))
        conn.send(P.MsgType.EVENT, 0, P.encode_event(
            P.EventCode.WORKER_RESTARTED, epoch, 0,
            f"worker {self.name} restarted (epoch {epoch})"))

    # -- receive window -------------------------------------------------------

    def deliver(self, frames: list[bytes]) -> None:
        with self._cond:
            if self._window is None:
                # No window yet. Real hardware drops such frames; keep them
                # for a moment so that a receiver armed just after the sender
                # started still sees them (see FakeHost.arm_grace).
                now = time.monotonic()
                self._expire_pending(now)
                if self.host.arm_grace > 0:
                    self._pending.append((now, list(frames)))
                else:
                    self.dropped += len(frames)
                return
            self._inbox.extend(frames)
            self._cond.notify_all()

    def _expire_pending(self, now: float) -> None:
        keep = []
        for stamp, frames in self._pending:
            if now - stamp <= self.host.arm_grace:
                keep.append((stamp, frames))
            else:
                self.dropped += len(frames)
        self._pending = keep

    def open_window(self, lo: int, hi: int) -> None:
        with self._cond:
            self._expire_pending(time.monotonic())
            for _stamp, frames in self._pending:
                self._inbox.extend(frames)
            self._pending = []
            self._window = (lo, hi)

    def wait_window(self, lo: int, hi: int, timeout: float, expect: int,
                    quiet: float = 0.002) -> list[bytes]:
        """Frames that arrived since the window opened, in arrival order."""
        deadline = time.monotonic() + timeout
        frames: list[bytes] = []
        key = self.tag_key
        with self._cond:
            last_new = time.monotonic()
            while True:
                if self._inbox:
                    frames.extend(self._inbox)
                    self._inbox = []
                    last_new = time.monotonic()
                now = time.monotonic()
                matched = 0
                for frame in frames:
                    tag = find_tag(frame, key)
                    if tag is not None and lo <= tag[1] <= hi:
                        matched += 1
                if expect and matched >= expect and now - last_new >= quiet:
                    break
                if now >= deadline or self.host.stopping.is_set():
                    break
                if expect and matched >= expect:
                    wait = min(deadline - now, quiet - (now - last_new))
                else:
                    wait = deadline - now
                self._cond.wait(timeout=max(wait, 0.0005))
            self._window = None
            self._inbox = []
        return frames

    # -- coverage -------------------------------------------------------------

    def cov_sync(self, bitmap: bytes) -> None:
        seen = {i for i in range(len(bitmap) * 8) if bitmap[i >> 3] & (1 << (i & 7))}
        with self._lock:
            self.seen = seen

    def cov_bitmap(self) -> bytes:
        with self._lock:
            seen = set(self.seen)
        out = bytearray(P.COV_MAP_SIZE)
        for i in seen:
            if i < P.COV_MAP_SIZE * 8:
                out[i >> 3] |= 1 << (i & 7)
        return bytes(out)

    # -- messages -------------------------------------------------------------

    def worker_info(self) -> bytes:
        info = P.WorkerInfo(
            dpdk_version=0x18110700, build_flags=self.host.build_flags,
            flags=(P.WF_HAS_COV | P.WF_HAS_CANARY | P.WF_HAS_LOG_CAPTURE
                   | P.WF_HAS_FLOW | P.WF_HAS_INDIRECT | P.WF_HAS_EXTBUF
                   | P.WF_HAS_CLONE),
            cov_map_size=P.COV_MAP_SIZE, max_rx_queues=8, max_tx_queues=8,
            min_rx_desc=128, max_rx_desc=16384, min_tx_desc=128, max_tx_desc=16384,
            min_mtu=256, max_mtu=9600, max_lro_pkt_size=65536, rx_burst_max=32,
            tx_burst_max=32, reta_size=256, n_ptypes=0, n_flags=0, n_xstats=0,
            port_id=self.index, mempool_mbufs=8192, mempool_cache=256,
            data_room_size=BUF_LEN, priv_size=0, headroom=HEADROOM, reserved0=0,
            rx_offload_capa=HINIC3_RX_OFFLOADS, tx_offload_capa=HINIC3_TX_OFFLOADS,
            rss_offload_capa=HINIC3_RSS, tag_key=self.tag_key,
            dpdk_version_str=b"DPDK 24.11.7",
            pmd_name=self.host.pmd_name.encode(), bdf=self.bdf.encode(),
            git_hash=b"0a8ab69cd6d2ad2afa454b81bc5942ca57597e1f",
            mac=bytes([0x00, 0x19, 0xE5, 0x00, 0x00, self.index & 0xFF]),
            reserved1=0, ptypes=())
        return P.encode_worker_info(info, FLAG_TABLE, XSTATS)

    def configure(self, cfg: P.PortCfgWire) -> tuple[int, int, str]:
        if cfg.mtu and not (256 <= cfg.mtu <= 9600):
            return 1, 22, f"mtu {cfg.mtu} outside [256, 9600]"
        if cfg.nb_rx_q > 8 or cfg.nb_tx_q > 8:
            return 1, 22, "too many queues"
        for depth in (cfg.nb_rx_desc, cfg.nb_tx_desc):
            if depth and not (128 <= depth <= 16384):
                return 1, 22, f"descriptor count {depth} outside [128, 16384]"
        with self._lock:
            changed = self.cfg != cfg
            self.cfg = cfg
        return 0, 0, "reconfigured" if changed else "unchanged"

    def run_op(self, op) -> tuple[P.OpResultWire, bytes]:
        code = op.opcode
        status, data = 0, b""
        if code == P.Opcode.FLOW_CREATE:
            data = struct.pack("<Q", next(self._flow_handles))
        elif code == P.Opcode.READ_CLOCK:
            data = struct.pack("<Q", time.time_ns())
        elif code == P.Opcode.LINK_GET:
            data = struct.pack("<BIB", 1, 25000, 1)
        elif code == P.Opcode.QUEUE_STATE:
            data = b"\x00"
        elif code == P.Opcode.MTU_SET:
            if len(op.args) >= 4:
                mtu = struct.unpack_from("<I", op.args)[0]
                if not (256 <= mtu <= 9600):
                    status = 22
        elif code == P.Opcode.MBUF_ALLOC:
            data = struct.pack("<Q", next(self._flow_handles))
        elif code == P.Opcode.MBUF_DYNFIELD_REGISTER:
            data = struct.pack("<H", 64)
        return P.OpResultWire(code, status, len(data)), data

    def _snapshot(self, frame: bytes, full: bool):
        with self._lock:
            cfg = self.cfg
        rx_off = cfg.rx_offloads if cfg is not None else 0
        flags = 0
        vlan_tci = vlan_tci_outer = 0
        data = frame
        if (rx_off & _RX_OFF["VLAN_STRIP"]) and len(data) >= 18 and data[12:14] == b"\x81\x00":
            vlan_tci = int.from_bytes(data[14:16], "big")
            flags |= _RX["RX_VLAN"] | _RX["RX_VLAN_STRIPPED"]
            data = data[:12] + data[16:]
        if (rx_off & _RX_OFF["QINQ_STRIP"]) and len(data) >= 18 and data[12:14] == b"\x88\xa8":
            vlan_tci_outer = int.from_bytes(data[14:16], "big")
            flags |= _RX["RX_QINQ"] | _RX["RX_QINQ_STRIPPED"]
            data = data[:12] + data[16:]
        l2_len, l3_len, l4_len, ethertype, ip_proto = parse_lengths(data)
        if ethertype == 0x0800 and (rx_off & _RX_OFF["IPV4_CKSUM"]):
            flags |= _RX["RX_IP_CKSUM_GOOD"]
        if ((ip_proto == 6 and rx_off & _RX_OFF["TCP_CKSUM"])
                or (ip_proto == 17 and rx_off & _RX_OFF["UDP_CKSUM"])
                or (ip_proto == 132 and rx_off & _RX_OFF["SCTP_CKSUM"])):
            flags |= _RX["RX_L4_CKSUM_GOOD"]
        rss = 0
        if rx_off & _RX_OFF["RSS_HASH"]:
            flags |= _RX["RX_RSS_HASH"]
            rss = P.fnv1a32(data)
        tag = find_tag(data, self.tag_key)
        snap_flags = P.RX_F_TRUNCATED
        tag_case = tag_seq = 0
        tag_off = P.NO_TAG_OFF
        if tag is not None:
            tag_off, tag_case, tag_seq = tag
            snap_flags |= P.RX_F_TAG_OK
        if full:
            snap_flags &= ~P.RX_F_TRUNCATED
        room = BUF_LEN - HEADROOM
        segs: list[P.RxSegWire] = []
        left = len(data)
        while left > 0:
            take = min(room, left)
            segs.append(P.RxSegWire(HEADROOM, take, BUF_LEN, 0))
            left -= take
        if not segs:
            segs.append(P.RxSegWire(HEADROOM, 0, BUF_LEN, 0))
        meta = P.MbufMetaWire(
            set_mask=P.M_ALL, ol_flags=flags, timestamp=0, userdata=0, userdata2=0,
            packet_type=0, rss=rss, fdir_lo=0, fdir_hi=0, l2_len=l2_len,
            l3_len=l3_len, l4_len=l4_len, tso_segsz=0, outer_l2_len=0,
            outer_l3_len=0, vlan_tci=vlan_tci, vlan_tci_outer=vlan_tci_outer,
            pkt_len=len(data), data_len=segs[0].data_len, nb_segs=len(segs),
            refcnt=1, port=self.index, priv_size=0, data_off=HEADROOM,
            buf_len=BUF_LEN, reserved=0, reserved2=0, reserved3=0, reserved4=0)
        snap = P.RxSnapWire(
            meta=meta, tag_case=tag_case, rx_ns=time.time_ns(), tag_seq=tag_seq,
            payload_len=len(data), payload_hash=P.fnv1a32(data), n_segs=len(segs),
            tag_off=tag_off, flags=snap_flags, queue=0, reserved=(0, 0))
        return snap, segs, (data if full else b"\x00" * len(data))

    def run_case(self, conn: _FakeConn, case: Case) -> bytes | None:
        """Execute one case; None when the worker died instead of answering."""
        with self._lock:
            self.cases_seen += 1
        fault = self.host.should_fault(self, case)
        if fault == "crash":
            delay = self.host.crash_restart_delay
            self._die(False, case.case_id, delay)
            conn.send(P.MsgType.EVENT, 0, P.encode_event(
                P.EventCode.WORKER_CRASH, self.epoch, case.case_id,
                f"signal=11 exit=139 fake crash in case {case.case_id}"))
            return None
        if fault == "hang":
            self._die(True, case.case_id, self.host.hang_restart_delay)
            return None

        started = time.monotonic()
        wanted = wire.cfg_to_wire(case.cfg)
        with self._lock:
            cfg_changed = self.cfg != wanted
            self.cfg = wanted
        ops = [self.run_op(op) for op in case.ops]
        role = case.role
        full = bool(case.flags & P.CASE_F_CAPTURE_FULL)
        tx_sent = tx_freed = rx_count = 0
        tx_bytes = rx_bytes = 0
        snaps = []
        anomalies: list[tuple[P.AnomalyWire, bytes]] = []
        status = P.Status.OK

        if role in (P.Role.TX, P.Role.TX_RX):
            lo = case.tag_lo or case.case_id
            hi = case.tag_hi or case.case_id
            if role == P.Role.TX_RX:
                self.open_window(lo, hi)
            frames: list[bytes] = []
            rejected = False
            for pkt in case.pkts:
                if pkt.tag_off is not None and pkt.tag_off + P.TAG_LEN > pkt.pkt_len:
                    text = (f"no room for the {P.TAG_LEN}-byte tag at offset "
                            f"{pkt.tag_off} in a {pkt.pkt_len}-byte packet").encode()
                    anomalies.append((P.AnomalyWire(
                        P.AnomalyCode.BUILD_REJECTED, P.Severity.WARN, len(text)), text))
                    status = P.Status.BUILDER_REJECTED
                    rejected = True
                    break
            cycles = max(case.tx.cycles, 1)
            if not rejected:
                for cycle in range(cycles):
                    for index, pkt in enumerate(case.pkts):
                        for _ in range(pkt.copies):
                            frames.extend(wire_frames(pkt, case.case_id, index, self.tag_key))
                    if cycle + 1 < cycles and case.tx.gap_us:
                        time.sleep(case.tx.gap_us / 1e6)
            tx_sent = tx_freed = (0 if rejected else
                                  sum(pkt.copies for pkt in case.pkts) * cycles)
            tx_bytes = sum(len(f) for f in frames)
            self.host.send_on_wire(self, frames)
        elif role == P.Role.INJECT:
            status = P.Status.ERROR
            text = b"INJECT is not implemented by the simulated NIC backend"
            anomalies.append((P.AnomalyWire(P.AnomalyCode.INTERNAL, P.Severity.ERROR,
                                            len(text)), text))

        if role in (P.Role.RX, P.Role.ECHO, P.Role.TX_RX):
            lo = case.tag_lo or case.case_id
            hi = case.tag_hi or case.case_id
            timeout = (case.timeout_us / 1e6) if case.timeout_us else self.host.rx_timeout
            if role != P.Role.TX_RX:
                self.open_window(lo, hi)
            frames = self.wait_window(lo, hi, timeout, case.expect_pkts)
            rx_count = len(frames)
            rx_bytes = sum(len(f) for f in frames)
            snaps = [self._snapshot(f, full) for f in frames]
            if role == P.Role.ECHO:
                echo = []
                for frame in frames:
                    if (case.flags & P.CASE_F_ECHO_SWAP_MAC) and len(frame) >= 12:
                        frame = frame[6:12] + frame[:6] + frame[12:]
                    echo.append(frame)
                self.host.send_on_wire(self, echo)
                tx_sent = tx_freed = len(echo)
                tx_bytes = sum(len(f) for f in echo)

        code = self.host.anomaly_for(case, self)
        if code is not None:
            text = self.host.anomaly_text.encode("utf-8")
            anomalies.append((P.AnomalyWire(int(code), P.Severity.ERROR, len(text)), text))
        if anomalies and status == P.Status.OK:
            status = P.Status.ANOMALY

        cov: list[int] = []
        if not (case.flags & P.CASE_F_SKIP_COV):
            ids = self.host.cov(case) if self.host.cov is not None else default_cov(case)
            with self._lock:
                cov = [i for i in ids if i not in self.seen]
                self.seen.update(cov)

        deltas = {"tx_packets": tx_sent, "tx_bytes": tx_bytes,
                  "rx_packets": rx_count, "rx_bytes": rx_bytes}
        xstats = [P.XstatDeltaWire(XSTATS.index(name), 0, delta)
                  for name, delta in deltas.items() if delta]
        res_flags = P.RES_F_RECONFIGURED if cfg_changed else 0
        elapsed = int((time.monotonic() - started) * 1e6)
        self.last_anomalies = len(anomalies)
        hdr = P.CaseResultWire(
            case_id=case.case_id, status=int(status), flags=res_flags,
            elapsed_us=elapsed, tx_sent=tx_sent, tx_not_sent=0, tx_freed=tx_freed,
            rx_count=rx_count, n_op_results=len(ops), n_anomalies=len(anomalies),
            n_xstats=len(xstats), n_cov=len(cov), n_rx=len(snaps),
            reserved0=0, reserved1=0, reserved2=0)
        return P.encode_case_result(hdr, ops, anomalies, xstats, cov, snaps)


# ---- host -------------------------------------------------------------------

class FakeHost:
    """Supervisor plus simulated workers, on a loopback TCP port."""

    def __init__(self, ports: list[str], wire_groups: list[list[str]] | None = None,
                 **knobs):
        if not ports:
            raise ValueError("at least one port is required")
        self.ports = {name: FakeWorker(self, name, i) for i, name in enumerate(ports)}
        groups = [list(g) for g in (wire_groups if wire_groups is not None else [list(ports)])]
        for group in groups:
            for name in group:
                if name not in self.ports:
                    raise ValueError(f"wire group names unknown port {name!r}")
        self.wire_groups = groups
        self.wires: dict[str, list[FakeWorker]] = {}
        for group in groups:
            members = [self.ports[n] for n in group]
            for name in group:
                self.wires.setdefault(name, members)
        for name, worker in self.ports.items():
            self.wires.setdefault(name, [worker])

        self.loss = float(knobs.get("loss", 0.0))
        self.dup = float(knobs.get("dup", 0.0))
        self.reorder = float(knobs.get("reorder", 0.0))
        self.latency_us = int(knobs.get("latency_us", 0))
        self.crash_at = knobs.get("crash_at")
        self.crash_after = knobs.get("crash_after")
        self.crash_restart_delay = knobs.get("crash_restart_delay", 0.05)
        self.hang_at = knobs.get("hang_at")
        self.hang_after = knobs.get("hang_after")
        self.hang_restart_delay = knobs.get("hang_restart_delay", 0.2)
        self.anomaly = knobs.get("anomaly")
        self.anomaly_text = knobs.get("anomaly_text", "injected by FakeHost")
        self.cov = knobs.get("cov")
        self.rx_timeout = float(knobs.get("rx_timeout", 0.02))
        self.arm_grace = float(knobs.get("arm_grace", 0.1))
        self.build_flags = int(knobs.get("build_flags", 0))
        self.pmd_name = knobs.get("pmd_name", "net_hinic3")
        self.debug = bool(knobs.get("debug", False))

        self.stopping = threading.Event()
        self.errors: list[BaseException] = []   # what connection threads died of
        self.addr: str | None = None            # set by start()
        self.port: int = 0
        self._rng = random.Random(knobs.get("seed"))
        self._rng_lock = threading.Lock()
        self._session_ids = itertools.count(1)
        self._server: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._conns: set[_FakeConn] = set()
        self._conns_lock = threading.Lock()

    # -- lifecycle ------------------------------------------------------------

    def start(self) -> tuple[str, int]:
        if self._server is not None:
            return self.addr, self.port
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(16)
        self._server = server
        self.addr, self.port = server.getsockname()
        self.stopping.clear()
        self._thread = threading.Thread(target=self._accept_loop,
                                         name="pmdfuzz-fake-host", daemon=True)
        self._thread.start()
        return self.addr, self.port

    def stop(self) -> None:
        self.stopping.set()
        server, self._server = self._server, None
        if server is not None:
            try:
                server.close()
            except OSError:
                pass
        with self._conns_lock:
            conns = list(self._conns)
        for conn in conns:
            conn.close()
        thread, self._thread = self._thread, None
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)

    def __enter__(self) -> "FakeHost":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

    def _note(self, exc: BaseException, loud: bool = False) -> None:
        self.errors.append(exc)
        if loud or self.debug:
            import traceback
            traceback.print_exception(type(exc), exc, exc.__traceback__)

    def _accept_loop(self) -> None:
        server = self._server
        while server is not None and not self.stopping.is_set():
            try:
                ready, _, _ = select.select([server], [], [], 0.1)
            except (OSError, ValueError):
                break
            if not ready:
                continue
            try:
                sock, _addr = server.accept()
            except OSError:
                break
            threading.Thread(target=self._serve, args=(sock,), daemon=True).start()

    def _serve(self, sock: socket.socket) -> None:
        conn = _FakeConn(sock)
        with self._conns_lock:
            self._conns.add(conn)
        try:
            first = conn.recv_frame(self.stopping)
            if first is None:
                return
            msg_type, seq, payload = first
            if msg_type == P.MsgType.HOST_HELLO:
                self._host_session(conn, first=(msg_type, seq, payload))
            elif msg_type == P.MsgType.OPEN:
                self._worker_session(conn, seq, payload)
            else:
                conn.send(P.MsgType.EVENT, 0, P.encode_event(
                    P.EventCode.LOG, 0, 0, "expected HOST_HELLO or OPEN"))
        except (OSError, P.ProtoError) as exc:
            self._note(exc)          # the client went away or sent garbage
        except Exception as exc:
            self._note(exc, loud=True)
        finally:
            with self._conns_lock:
                self._conns.discard(conn)
            conn.close()

    # -- host session ---------------------------------------------------------

    def host_info(self) -> dict:
        return {
            "hostname": "fake-host",
            "kernel": "fake 0.0",
            "hugepages_free": 1024,
            "numa_nodes": 1,
            "builds": [{"id": "rel", "worker": "/fake/pmdfuzz-worker",
                        "dpdk_version": "24.11.7", "flags": self.build_flags}],
        }

    def pci_list(self) -> list[P.PciDev]:
        out = []
        for worker in self.ports.values():
            out.append(P.PciDev(
                bdf=P.pstr(worker.bdf, 16), vendor_id=HUAWEI_VENDOR,
                device_id=SP620_PF_DEVICE, subsystem_vendor_id=HUAWEI_VENDOR,
                subsystem_device_id=SP620_PF_DEVICE, numa_node=0, is_huawei=1,
                dpdk_bound=1, has_netdev=0, driver=P.pstr("vfio-pci", 16),
                netdev=P.pstr("", 16),
                mac=bytes([0x00, 0x19, 0xE5, 0x00, 0x00, worker.index & 0xFF]),
                link_up=1, pad0=0, speed_mbps=25000,
                iommu_group=P.pstr(str(10 + worker.index), 16), reserved=b"\0" * 8))
        return out

    def _host_session(self, conn: _FakeConn, first=None) -> None:
        frame = first
        while not self.stopping.is_set():
            if frame is None:
                frame = conn.recv_frame(self.stopping)
                if frame is None:
                    break
            msg_type, seq, payload = frame
            frame = None
            if msg_type == P.MsgType.HOST_HELLO:
                conn.send(P.MsgType.HOST_INFO, seq,
                          json.dumps(self.host_info()).encode("utf-8"))
            elif msg_type == P.MsgType.LIST_PCI:
                conn.send(P.MsgType.PCI_LIST, seq, P.encode_pci_list(self.pci_list()))
            elif msg_type == P.MsgType.RECOVER:
                bdf, level, _sid = P.decode_recover_req(payload)
                conn.send(P.MsgType.RECOVER_ACK, seq, P.encode_recover_ack(
                    0, level, f"fake: {bdf} recovery level {level} done"))
            elif msg_type == P.MsgType.PING:
                conn.send(P.MsgType.PONG, seq)
            elif msg_type == P.MsgType.HOST_BYE:
                break
            else:
                conn.send(P.MsgType.EVENT, 0, P.encode_event(
                    P.EventCode.LOG, 0, 0,
                    f"host session does not handle {P.MsgType(msg_type).name}"))

    # -- worker session -------------------------------------------------------

    def _worker_session(self, conn: _FakeConn, seq: int, payload: bytes) -> None:
        req = P.decode_open_req(payload)
        worker = self.ports.get(req.port_bdf)
        if worker is None:
            conn.send(P.MsgType.OPEN_ACK, seq, P.encode_open_ack(
                1, 0, 0, 0,
                f"unknown port {req.port_bdf!r}; known: {sorted(self.ports)}"))
            return
        was_dead = worker.dead
        worker.start()
        conn.send(P.MsgType.OPEN_ACK, seq, P.encode_open_ack(
            0, next(self._session_ids), worker.epoch, os.getpid(), ""))
        if was_dead:
            conn.send(P.MsgType.EVENT, 0, P.encode_event(
                P.EventCode.WORKER_RESTARTED, worker.epoch, 0,
                f"worker {worker.name} restarted (epoch {worker.epoch})"))
        while not self.stopping.is_set():
            frame = conn.recv_frame(self.stopping,
                                    on_idle=lambda: worker.maybe_restart(conn))
            if frame is None:
                break
            msg_type, fseq, fpayload = frame
            if worker.dead:
                if worker.restart_at is None:
                    break           # crashed for good: the session is over
                continue            # dead until the restart delay has passed
            if msg_type == P.MsgType.HELLO:
                _flags, worker.tag_key = P.decode_hello(fpayload)
                conn.send(P.MsgType.HELLO_ACK, fseq, worker.worker_info())
            elif msg_type == P.MsgType.CONFIGURE:
                cfg = P.decode_port_cfg(fpayload)
                status, err, message = worker.configure(cfg)
                conn.send(P.MsgType.CONFIGURE_ACK, fseq, P.encode_configure_ack(
                    status, err, 1 if status == 0 else 0, 0, cfg, message, XSTATS))
            elif msg_type == P.MsgType.CASE_BATCH:
                self._run_batch(conn, worker, fseq, fpayload)
            elif msg_type == P.MsgType.COV_SYNC:
                worker.cov_sync(fpayload)
                conn.send(P.MsgType.COV_SYNC_ACK, fseq)
            elif msg_type == P.MsgType.COV_GET:
                conn.send(P.MsgType.COV_DATA, fseq, worker.cov_bitmap())
            elif msg_type == P.MsgType.PING:
                conn.send(P.MsgType.PONG, fseq)
            elif msg_type == P.MsgType.CLOSE:
                break
            else:
                conn.send(P.MsgType.EVENT, 0, P.encode_event(
                    P.EventCode.LOG, worker.epoch, 0,
                    f"worker does not handle {P.MsgType(msg_type).name}"))
            if worker.dead and worker.restart_at is None:
                break

    def _run_batch(self, conn: _FakeConn, worker: FakeWorker, seq: int,
                   payload: bytes) -> None:
        cases = wire.decode_batch(payload)
        first = cases[0].case_id
        ran = anomalies = 0
        for case in cases:
            result = worker.run_case(conn, case)
            if result is None:
                return              # the worker died; no result, no BATCH_DONE
            conn.send(P.MsgType.CASE_RESULT, seq, result)
            ran += 1
            anomalies += worker.last_anomalies
            if (case.flags & P.CASE_F_STOP_ON_ANOMALY) and worker.last_anomalies:
                break
        conn.send(P.MsgType.BATCH_DONE, seq, P.encode_batch_done(ran, anomalies, first))

    # -- wire and faults ------------------------------------------------------

    def send_on_wire(self, sender: FakeWorker, frames: list[bytes],
                     loop: bool = False) -> None:
        """Hand frames to the other workers of the sender's wire group.

        A port that is alone in its group receives its own frames, as it
        would through a loopback plug; ``loop`` forces that for any port.
        """
        if not frames:
            return
        if self.latency_us:
            time.sleep(self.latency_us / 1e6)
        if loop:
            members = [sender]
        else:
            members = [m for m in self.wires.get(sender.name, [sender])
                       if m is not sender] or [sender]
        with self._rng_lock:
            for member in members:
                out: list[bytes] = []
                for frame in frames:
                    if self.loss and self._rng.random() < self.loss:
                        continue
                    out.append(frame)
                    if self.dup and self._rng.random() < self.dup:
                        out.append(frame)
                if self.reorder and len(out) > 1:
                    for i in range(len(out) - 1):
                        if self._rng.random() < self.reorder:
                            out[i], out[i + 1] = out[i + 1], out[i]
                member.deliver(out)

    def should_fault(self, worker: FakeWorker, case: Case) -> str | None:
        with worker._lock:
            nth = worker.cases_seen
        if self.crash_at is not None and case.case_id == self.crash_at:
            return "crash"
        if self.crash_after is not None and nth == self.crash_after:
            return "crash"
        if self.hang_at is not None and case.case_id == self.hang_at:
            return "hang"
        if self.hang_after is not None and nth == self.hang_after:
            return "hang"
        return None

    def anomaly_for(self, case: Case, worker: FakeWorker):
        if callable(self.anomaly):
            return self.anomaly(case, worker)
        return self.anomaly

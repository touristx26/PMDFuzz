"""Classic pcap files (Ethernet link type) and frame to :class:`Pkt` conversion."""

from __future__ import annotations

import struct

from .. import proto as P
from ..model import MbufMeta, Pkt, Seg, Truth
from . import packet as pk

_PCAP_MAGIC_LE = 0xA1B2C3D4
_PCAP_MAGIC_BE = 0xD4C3B2A1
_PCAP_MAGIC_NS_LE = 0xA1B23C4D      # nanosecond timestamps
_PCAP_MAGIC_NS_BE = 0x4D3CB2A1
_PCAPNG_MAGIC = 0x0A0D0D0A
_LINKTYPE_ETHERNET = 1


def read_pcap(path) -> list:
    """The frames of a classic pcap file, in capture order.

    pcapng is recognised and refused with a clear message rather than
    misread.
    """
    with open(path, "rb") as fh:
        data = fh.read()
    if len(data) < 24:
        raise ValueError("not a pcap file: shorter than the global header")
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic == _PCAPNG_MAGIC:
        raise ValueError("pcapng is not supported; convert it with 'editcap -F pcap'")
    if magic in (_PCAP_MAGIC_LE, _PCAP_MAGIC_NS_LE):
        endian = "<"
    elif magic in (_PCAP_MAGIC_BE, _PCAP_MAGIC_NS_BE):
        endian = ">"
    else:
        raise ValueError(f"unknown pcap magic {magic:#x}")
    _major, _minor, _zone, _sigfigs, _snaplen, network = struct.unpack_from(
        endian + "HHiIII", data, 4)
    if network != _LINKTYPE_ETHERNET:
        raise ValueError(f"only Ethernet captures are supported (link type {network})")
    frames = []
    off = 24
    while off + 16 <= len(data):
        _sec, _sub, incl_len, _orig = struct.unpack_from(endian + "IIII", data, off)
        off += 16
        if off + incl_len > len(data):
            raise ValueError("truncated packet record in the pcap file")
        frames.append(data[off:off + incl_len])
        off += incl_len
    return frames


def write_pcap(path, frames, snaplen: int = 65535) -> None:
    """Write frames as a little-endian classic pcap file."""
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", _PCAP_MAGIC_LE, 2, 4, 0, 0, snaplen,
                             _LINKTYPE_ETHERNET))
        for i, frame in enumerate(frames):
            fh.write(struct.pack("<IIII", i // 1000000, i % 1000000, len(frame),
                                 len(frame)))
            fh.write(frame)


def pkt_from_frame(frame: bytes, meta: MbufMeta | None = None,
                   tag: bool = True) -> Pkt:
    """Turn one captured frame into a single-segment packet.

    The mbuf lengths describe the outermost headers, as for a packet without
    offload flags. ``meta`` replaces the derived metadata when the caller
    knows better (for instance the flags of an offloaded packet).
    ``Truth.payload_off`` is the innermost L4 payload offset; when ``tag`` is
    set the frame is padded if necessary so that 16 bytes fit there.
    """
    info = pk.parse_frame(frame)
    if info.truncated:
        l2_len = l3_len = l4_len = eth_type = proto = vlan = 0
        payload_off = len(frame)
        outer_type = 0
    else:
        inner = info.innermost()
        l2_len, l3_len, l4_len = info.l2_len, info.l3_len, info.l4_len
        eth_type, proto = inner.eth_type, inner.l4_proto
        vlan = info.vlan_tags
        payload_off = inner.payload_off
        outer_type = info.eth_type if info.inner is not None else 0
    if tag and len(frame) - payload_off < P.TAG_LEN:
        frame = frame + b"\x00" * (P.TAG_LEN - (len(frame) - payload_off))
    truth = Truth(l2_len=l2_len, l3_len=l3_len, l4_len=l4_len, eth_type=eth_type,
                  ip_proto=proto, outer_eth_type=outer_type, payload_off=payload_off,
                  vlan_tags=vlan, template="pcap")
    if meta is None:
        meta = MbufMeta(l2_len=l2_len, l3_len=l3_len, l4_len=l4_len)
    return Pkt(segs=(Seg(frame),), meta=meta,
               tag_off=payload_off if tag else None, truth=truth)

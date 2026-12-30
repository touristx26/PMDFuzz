"""Packet and mbuf description."""

from __future__ import annotations

from dataclasses import dataclass

from .. import proto as P


@dataclass(frozen=True)
class Seg:
    """One segment of an mbuf chain.

    ``data_off``, ``buf_len`` and ``data_len`` are overrides: ``None`` means
    "let the builder derive it" (pool headroom, pool data room size, and the
    payload length). A non-None value is forced into the mbuf after it has
    been built with the normal API, which is how inconsistent mbufs are made.
    """

    payload: bytes = b""
    kind: int = P.SegKind.DATA
    data_off: int | None = None
    buf_len: int | None = None
    data_len: int | None = None

    @property
    def length(self) -> int:
        return len(self.payload) if self.kind == P.SegKind.DATA else 0

    def with_(self, **kw) -> "Seg":
        from dataclasses import replace
        return replace(self, **kw)


@dataclass(frozen=True)
class DynField:
    """A raw mbuf dynfield write: offset, size in bytes, value."""

    off: int
    size: int
    value: int


@dataclass(frozen=True)
class MbufMeta:
    """The mbuf fields the worker writes after building the chain.

    Lengths and flags are always written as given. The fields that end in
    ``None`` are only written when set (they are otherwise derived by the
    builder), which is how malformed values such as ``pkt_len < data_len``
    are expressed.
    """

    ol_flags: int = 0
    l2_len: int = 0
    l3_len: int = 0
    l4_len: int = 0
    tso_segsz: int = 0
    outer_l2_len: int = 0
    outer_l3_len: int = 0
    vlan_tci: int = 0
    vlan_tci_outer: int = 0
    packet_type: int = 0
    rss: int = 0
    fdir_lo: int = 0
    fdir_hi: int = 0
    timestamp: int = 0
    userdata: int = 0
    userdata2: int = 0
    pkt_len: int | None = None
    data_len: int | None = None
    nb_segs: int | None = None
    refcnt: int | None = None
    port: int | None = None
    priv_size: int | None = None
    data_off: int | None = None
    buf_len: int | None = None
    dynfields: tuple[DynField, ...] = ()

    @property
    def header_len(self) -> int:
        return self.l2_len + self.l3_len + self.l4_len

    @property
    def overrides(self) -> dict[str, int]:
        """The forced fields, keyed by the names used in case files."""
        out = {}
        for name in ("pkt_len", "data_len", "nb_segs", "refcnt", "port",
                     "priv_size", "data_off", "buf_len"):
            value = getattr(self, name)
            if value is not None:
                out[name] = value
        return out

    def with_(self, **kw) -> "MbufMeta":
        from dataclasses import replace
        return replace(self, **kw)


@dataclass(frozen=True)
class HwDesc:
    """A hardware descriptor handed to a backend that injects into a device.

    Only used by backends that simulate the device (FZ_ROLE_INJECT); a real
    NIC ignores these. ``kind`` says what the bytes are (a completion entry,
    a fill pattern for receive buffers, or a backend-specific blob).
    """

    kind: int = P.HwKind.CQE
    data: bytes = b""
    flags: int = 0

    def with_(self, **kw) -> "HwDesc":
        from dataclasses import replace
        return replace(self, **kw)


@dataclass(frozen=True)
class Truth:
    """What the generator actually put into the packet bytes.

    Never sent on the wire. The oracles compare the wire against it, and the
    mutators use it to make the declared mbuf lengths disagree with reality
    on purpose.
    """

    l2_len: int = 0
    l3_len: int = 0
    l4_len: int = 0
    outer_l2_len: int = 0
    outer_l3_len: int = 0
    eth_type: int = 0x0800        # inner L3 EtherType
    ip_proto: int = 0             # inner L4 protocol
    outer_eth_type: int = 0
    payload_off: int = 0          # offset of the L4 payload (tag position)
    vlan_tags: int = 0
    template: str = ""

    @property
    def header_len(self) -> int:
        return self.l2_len + self.l3_len + self.l4_len


@dataclass(frozen=True)
class Pkt:
    """One packet: how the bytes are split into segments plus the metadata."""

    segs: tuple[Seg, ...]
    meta: MbufMeta = MbufMeta()
    topology: int = P.Topology.DIRECT
    repeat: int = 1
    tag_off: int | None = None      # where the worker patches the tag
    clone_count: int = 0
    flags: int = 0
    truth: Truth | None = None

    @property
    def data(self) -> bytes:
        """The packet bytes as the wire would see them without offloads."""
        return b"".join(seg.payload for seg in self.segs if seg.kind == P.SegKind.DATA)

    @property
    def pkt_len(self) -> int:
        return sum(seg.length for seg in self.segs)

    @property
    def n_segs(self) -> int:
        return len(self.segs)

    @property
    def copies(self) -> int:
        return self.repeat if self.repeat > 0 else 1

    def with_(self, **kw) -> "Pkt":
        from dataclasses import replace
        return replace(self, **kw)

"""hinic3 receive completion entries (CQE), as the device writes them.

Everything here was derived from the receive path of the openEuler hinic3 PMD
(branch ``hinic3_master``, commit ``0a8ab69``). Citations are ``file:line``
relative to that repository.

Three forms exist. Which one a queue uses is decided by the driver
(``hinic3/hinic3_pmd_ethdev.c:2712-2740``):

==============  =================================================  ==========  ==============
form            structure and where the bytes live                  size        dword order
==============  =================================================  ==========  ==============
``separate``    ``struct hinic3_rq_cqe`` in the CQE ring            32 (slot    little endian
                (``hinic3/hinic3_pmd_rx.h:390-400``)                 64)
``compact``     integrated at the head of the RX buffer, read       16 or 8    big endian
                through ``struct hinic3_rq_cqe *``
                (``hinic3/hinic3_pmd_rx.c:1564-1566``)
``sep_compact`` CQE ring, compact field layout                      32 (slot    little endian
                (``hinic3/hinic3_pmd_rx.c:1928-1971``)               64)
==============  =================================================  ==========  ==============

Byte order. The driver is built with ``-DHW_CONVERT_ENDIAN``
(``hinic3/hinic3/meson.build:16``, ``hinic3/Makefile:28``), which makes
``hinic3_hw_cpu32`` an identity (``hinic3/base/hinic3_compat.h:95-107``), so
ring CQEs are in host order. The integrated compact CQE is converted with
``be32_to_cpu`` unconditionally and its dwords are big endian. The unit test
matches this: host-order writes for the ring
(``test/test_hinic3_rx.c:229-235``) and ``cpu_to_be32`` for the integrated
entry (``test/test_hinic3_rx.c:1300-1302``).

The contract with the C harness: ``HwDesc(kind=proto.HwKind.CQE).data`` is
exactly the bytes of one entry in the form the queue under test uses. The
harness may set the owner bit itself unless the case has ``HW_F_VERBATIM``.
For ``separate`` and ``sep_compact`` the owner bit is the RXDONE bit (bit 31
of the status dword), which the PMD checks and then clears
(``hinic3_pmd_rx.c:1738-1744, 1820``, ``:1958-1964, 2044``). For ``compact``
the scalar receive function checks no bit at all: it goes by the hardware
consumer index (``hinic3_pmd_rx.c:1471-1496``), so the harness must advance
the CI writeback; ``rx_down`` (bit 31) exists in the layout but is unread
there.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import NamedTuple

from .. import proto as P
from ..abi.dpdk_24_11 import MBUF_F_RX
from ..model.pkt import HwDesc

# ---- forms -----------------------------------------------------------------

FORM_SEPARATE = "separate"
FORM_COMPACT = "compact"
FORM_SEP_COMPACT = "sep_compact"
FORMS = (FORM_SEPARATE, FORM_COMPACT, FORM_SEP_COMPACT)

#: bytes of meaningful fields in a ring entry (8 x u32)
SEPARATE_FIELDS_SIZE = 32
#: ``sizeof(struct hinic3_rq_cqe)``: the fields plus ``__rte_cache_aligned``
#: padding to one 64-byte cache line (``hinic3_pmd_rx.h:390-400``)
SEPARATE_SLOT_SIZE = 64
#: ``sizeof(struct hinic3_rx_compact_cqe)`` = dw0 + rss_hash_value + dw2
#: (``hinic3_pmd_rx.h:560-581``)
COMPACT_STRUCT_SIZE = 12
#: hardware lengths of the integrated entry, selected by the cqe_len bit
#: (``hinic3_pmd_rx.h:199-202``)
COMPACT_SIZE_16 = 16
COMPACT_SIZE_8 = 8

# ---- enumerations from the driver -------------------------------------------

#: ``enum IPSU_PKT_TYPE_L45FINAL_E`` (``hinic3_pmd_rx.h:310-343``)
PKT_NULL = 0
PKT_ROCEV2 = 1
PKT_TCPCOCO = 2
PKT_TCP = 3
PKT_UDP = 4
PKT_ICMP = 5
PKT_IGMP = 6
PKT_SCTP = 7
PKT_DHCP = 8
PKT_IPV4_FRAG = 9
PKT_IPV6_MC = 10
PKT_1588 = 11
PKT_AH_OVER_IP = 12
PKT_ESP_OVER_IP = 13
PKT_NATT = 14
PKT_AH_OVER_VXLAN_GPE = 15
PKT_ESP_OVER_VXLAN_GPE = 16
PKT_TSO = 17
PKT_UFO = 18
PKT_INT = 19
PKT_IOAM = 20
PKT_VXLAN_GPE = 21
PKT_GENEVE = 22
PKT_NSH_OVER_GENEVE = 23
PKT_NSH_OVER_VXLAN_GPE = 24
PKT_ESP_OVER_GENEVE = 25
PKT_PPOP_OVER_GENEVE = 26
PKT_OSPF = 27
PKT_VRRP = 28
PKT_BGP = 29
PKT_GRE = 30
PKT_ERR_RSVD = 31

PKT_TYPE_NAMES = {
    "NULL": PKT_NULL, "ROCEV2": PKT_ROCEV2, "TCPCOCO": PKT_TCPCOCO,
    "TCP": PKT_TCP, "UDP": PKT_UDP, "ICMP": PKT_ICMP, "IGMP": PKT_IGMP,
    "SCTP": PKT_SCTP, "DHCP": PKT_DHCP, "IPV4_FRAG": PKT_IPV4_FRAG,
    "IPV6_MC": PKT_IPV6_MC, "1588": PKT_1588, "AH_OVER_IP": PKT_AH_OVER_IP,
    "ESP_OVER_IP": PKT_ESP_OVER_IP, "NATT": PKT_NATT,
    "AH_OVER_VXLAN_GPE": PKT_AH_OVER_VXLAN_GPE,
    "ESP_OVER_VXLAN_GPE": PKT_ESP_OVER_VXLAN_GPE, "TSO": PKT_TSO, "UFO": PKT_UFO,
    "INT": PKT_INT, "IOAM": PKT_IOAM, "VXLAN_GPE": PKT_VXLAN_GPE,
    "GENEVE": PKT_GENEVE, "NSH_OVER_GENEVE": PKT_NSH_OVER_GENEVE,
    "NSH_OVER_VXLAN_GPE": PKT_NSH_OVER_VXLAN_GPE,
    "ESP_OVER_GENEVE": PKT_ESP_OVER_GENEVE, "PPOP_OVER_GENEVE": PKT_PPOP_OVER_GENEVE,
    "OSPF": PKT_OSPF, "VRRP": PKT_VRRP, "BGP": PKT_BGP, "GRE": PKT_GRE,
    "ERR_RSVD": PKT_ERR_RSVD,
}

#: ``enum IPSU_METADATA_L3_TP_E`` (``hinic3_pmd_rx.h:305-308``)
L3_IPV4 = 0
L3_IPV6 = 1
L3_TYPE_NAMES = {"IPV4": L3_IPV4, "IPV6": L3_IPV6}

#: ``enum IPSU_METADATA_FMT_E`` (``hinic3_pmd_rx.h:345-354``)
FMT_NO_ENC = 0
FMT_VXLAN = 1
FMT_NVGRE = 2
FMT_FC = 3
FMT_GPE = 4
FMT_GENEVE = 5
FMT_NSH = 6
FMT_IPIP = 7
FMT_NAMES = {"NO_ENC": FMT_NO_ENC, "VXLAN": FMT_VXLAN, "NVGRE": FMT_NVGRE,
             "FC": FMT_FC, "GPE": FMT_GPE, "GENEVE": FMT_GENEVE, "NSH": FMT_NSH,
             "IPIP": FMT_IPIP}

#: ``HINIC3_RQ_CQE_SEPARATE`` / ``HINIC3_RQ_CQE_INTEGRATE`` (``hinic3_pmd_rx.h:186-187``)
CQE_SEPARATE = 0
CQE_INTEGRATE = 1
#: ``HINIC3_RQ_COMPACT_CQE_16BYTE`` / ``_8BYTE`` (``hinic3_pmd_rx.h:199-200``)
CQE_LEN_16BYTE = 0
CQE_LEN_8BYTE = 1

#: checksum error bits of the ring status dword (``hinic3_pmd_rx.h:204-215``)
CSUM_IP_ERR = 1 << 0
CSUM_TCP_ERR = 1 << 1
CSUM_UDP_ERR = 1 << 2
CSUM_IGMP_ERR = 1 << 3
CSUM_ICMPV4_ERR = 1 << 4
CSUM_ICMPV6_ERR = 1 << 5
CSUM_SCTP_ERR = 1 << 6
CSUM_HW_CHECK_NONE = 1 << 7
CSUM_IPSU_OTHER_ERR = 1 << 8
#: "compact CQE cannot tell L3 from L4, set by software only"
CSUM_L3_L4_ERR = 1 << 9
CSUM_OK = 0
CSUM_BITS = (CSUM_IP_ERR, CSUM_TCP_ERR, CSUM_UDP_ERR, CSUM_IGMP_ERR,
             CSUM_ICMPV4_ERR, CSUM_ICMPV6_ERR, CSUM_SCTP_ERR,
             CSUM_HW_CHECK_NONE, CSUM_IPSU_OTHER_ERR, CSUM_L3_L4_ERR)
CSUM_NAMES = {"good": CSUM_OK, "ip": CSUM_IP_ERR, "tcp": CSUM_TCP_ERR,
              "udp": CSUM_UDP_ERR, "igmp": CSUM_IGMP_ERR,
              "icmpv4": CSUM_ICMPV4_ERR, "icmpv6": CSUM_ICMPV6_ERR,
              "sctp": CSUM_SCTP_ERR, "bypass": CSUM_HW_CHECK_NONE,
              "other": CSUM_IPSU_OTHER_ERR, "l3_l4": CSUM_L3_L4_ERR}

#: ``enum hinic3_compact_cqe_csum_err_type`` (``hinic3_pmd_rx.h:217-222``)
CCSUM_NO_ERROR = 0
CCSUM_L3_L4_ERROR = 1
CCSUM_OTHER_ERROR = 2
CCSUM_HW_BYPASS_ERROR = 3
CCSUM_NAMES = {"good": CCSUM_NO_ERROR, "l3_l4": CCSUM_L3_L4_ERROR,
               "other": CCSUM_OTHER_ERROR, "bypass": CCSUM_HW_BYPASS_ERROR}

#: ``HINIC3_DEFAULT_RX_CSUM_OFFLOAD`` (``hinic3_pmd_rx.h:224``)
DEFAULT_RX_CSUM_OFFLOAD = 0xFFF

# ---- RTE_PTYPE values used by the driver's ptype table ----------------------
# lib/mbuf/rte_mbuf_ptype.h of DPDK 24.11, line numbers in parentheses.

RTE_PTYPE_UNKNOWN = 0x00000000                 # :75
RTE_PTYPE_L2_ETHER = 0x00000001                # :83
RTE_PTYPE_L2_ETHER_NSH = 0x00000005            # :111
RTE_PTYPE_L2_ETHER_FCOE = 0x00000009           # :139
RTE_PTYPE_L3_IPV4_EXT_UNKNOWN = 0x00000090     # :191
RTE_PTYPE_L3_IPV6_EXT_UNKNOWN = 0x000000E0     # :213
RTE_PTYPE_L4_TCP = 0x00000100                  # :230
RTE_PTYPE_L4_UDP = 0x00000200                  # :242
RTE_PTYPE_L4_FRAG = 0x00000300                 # :262
RTE_PTYPE_L4_SCTP = 0x00000400                 # :274
RTE_PTYPE_L4_ICMP = 0x00000500                 # :286
RTE_PTYPE_L4_NONFRAG = 0x00000600              # :303
RTE_PTYPE_L4_IGMP = 0x00000700                 # :311
RTE_PTYPE_L4_ESP = 0x00000800                  # :322
RTE_PTYPE_TUNNEL_IP = 0x00001000               # :338
RTE_PTYPE_TUNNEL_GRE = 0x00002000              # :349
RTE_PTYPE_TUNNEL_VXLAN = 0x00003000            # :362
RTE_PTYPE_TUNNEL_GENEVE = 0x00005000           # :389
RTE_PTYPE_TUNNEL_VXLAN_GPE = 0x0000B000        # :471
RTE_PTYPE_INNER_L2_ETHER = 0x00010000          # :517
RTE_PTYPE_INNER_L3_IPV4_EXT_UNKNOWN = 0x00400000   # :571
RTE_PTYPE_INNER_L3_IPV6_EXT_UNKNOWN = 0x00600000   # :592
#: ``HINIC3_L4_PYTPE_SHIFT`` (``hinic3_pmd_rx.h:242``): the driver moves the
#: L4 class into the inner L4 bits with this shift
INNER_L4_SHIFT = 16


# ---- field tables ------------------------------------------------------------

class Field(NamedTuple):
    """One bit field of an entry: which dword, where in it, how wide."""

    name: str
    word: int     # index of the 32-bit dword
    shift: int
    width: int
    read: frozenset = frozenset()   # receive functions that read it

    @property
    def mask(self) -> int:
        return (1 << self.width) - 1

    @property
    def byte_offset(self) -> int:
        return 4 * self.word

    @property
    def bit_offset(self) -> int:
        return 32 * self.word + self.shift


_RECV = "hinic3_recv_pkts"
_COMPACT_RECV = "hinic3_recv_pkts_compact_cqe"
_SEP_COMPACT_RECV = "hinic3_recv_pkts_sep_compact_cqe"

# struct hinic3_rq_cqe: eight u32 in declaration order, so the dword offsets
# are 0, 4, ..., 28 (hinic3_pmd_rx.h:390-400). Bit positions come from the
# RQ_CQE_*_SHIFT defines (hinic3_pmd_rx.h:11-27, 62-95, 113-152).
SEPARATE_FIELDS = (
    Field("csum_err", 0, 0, 16, frozenset({_RECV})),       # :76, :87
    Field("num_lro", 0, 16, 8, frozenset({_RECV})),        # :77, :88
    Field("lro_push", 0, 25, 1),                           # :78
    Field("lro_enter", 0, 26, 1),                          # :79
    Field("lro_intr", 0, 27, 1),                           # :80
    Field("flush", 0, 28, 1),                              # :85
    Field("decry_pkt", 0, 29, 1),                          # :84
    Field("bp_en", 0, 30, 1),                              # :82
    Field("rxdone", 0, 31, 1, frozenset({_RECV})),         # :83
    Field("vlan", 1, 0, 16, frozenset({_RECV})),           # :62, :65
    Field("pkt_len", 1, 16, 16, frozenset({_RECV})),       # :63, :66
    Field("ptype_offload", 2, 0, 12, frozenset({_RECV})),  # :11, :20 (index)
    Field("pkt_type", 2, 0, 5, frozenset({_RECV})),        # :12, :21
    Field("ip_type", 2, 5, 2, frozenset({_RECV})),         # :13, :22
    Field("enc_l3_type", 2, 7, 1, frozenset({_RECV})),     # :14, :23
    Field("pkt_format", 2, 8, 4, frozenset({_RECV})),      # :15, :24
    Field("pkt_umbcast", 2, 19, 2),                        # :16, :25
    Field("vlan_en", 2, 21, 1, frozenset({_RECV})),        # :17, :26
    Field("rss_type", 2, 24, 8, frozenset({_RECV})),       # :18, :27
    Field("hash_val", 3, 0, 32, frozenset({_RECV})),       # :395
    Field("mark_id_0", 4, 0, 32),                          # :396
    Field("mark_id_1", 5, 0, 32),                          # :397
    Field("mark_id_2", 6, 0, 32),                          # :398
    Field("pkt_info", 7, 0, 32),                           # :399
    Field("super_cqe_en", 7, 0, 1),                        # :113, :118
    Field("pkt_num", 7, 1, 5),                             # :114, :119
    Field("pkt_last_len", 7, 6, 13),                       # :115, :121
    Field("pkt_first_len", 7, 19, 13),                     # :116, :120
)

# struct hinic3_rx_compact_cqe: the bitfields fill a u32 from the least
# significant bit on little-endian compilers, matching the
# RQ_COMPACT_CQE_STATUS_*_SHIFT defines (hinic3_pmd_rx.h:156-180); then two
# u32 follow (hinic3_pmd_rx.h:560-581). dw2 is read with
# HINIC3_RQ_COMPACT_CQE_OFFLOAD_GET (hinic3_pmd_rx.h:189-197).
_COMPACT_READ = frozenset({_COMPACT_RECV, _SEP_COMPACT_RECV})
COMPACT_FIELDS = (
    Field("length", 0, 0, 16, _COMPACT_READ),              # :167, :180
    Field("ptype_index", 0, 16, 12, _COMPACT_READ),        # :166, :179 (index)
    Field("pkt_types", 0, 16, 3, _COMPACT_READ),           # :165, :178
    Field("checksum_err", 0, 19, 2, _COMPACT_READ),        # :164, :177
    Field("pkt_mc", 0, 21, 2),                             # :163, :176
    Field("cqe_len", 0, 23, 1, _COMPACT_READ),             # :162, :175
    Field("ip_type", 0, 24, 1, _COMPACT_READ),             # :161, :174
    Field("pkt_fmt", 0, 25, 3, _COMPACT_READ),             # :160, :173
    Field("vlan_offload", 0, 28, 1, _COMPACT_READ),        # :159, :172
    Field("ts_flag", 0, 29, 1),                            # :158
    Field("cqe_type", 0, 30, 1, frozenset({_COMPACT_RECV})),   # :157
    Field("rx_down", 0, 31, 1, frozenset({_SEP_COMPACT_RECV})),  # :156
    Field("rss_hash_value", 1, 0, 32, _COMPACT_READ),      # :577
    Field("vlan", 2, 8, 16, _COMPACT_READ),                # :191, :194
    Field("num_lro", 2, 24, 8, _COMPACT_READ),             # :190, :193
)

FIELDS = {
    FORM_SEPARATE: SEPARATE_FIELDS,
    FORM_COMPACT: COMPACT_FIELDS,
    FORM_SEP_COMPACT: COMPACT_FIELDS,
}
_FIELD_BY_NAME = {form: {f.name: f for f in fields} for form, fields in FIELDS.items()}
_ALIASES = {
    FORM_COMPACT: {"pkt_len": "length", "rss_hash": "rss_hash_value",
                   "pkt_format": "pkt_fmt", "pkt_type": "pkt_types",
                   "vlan_en": "vlan_offload"},
    FORM_SEP_COMPACT: {"pkt_len": "length", "rss_hash": "rss_hash_value",
                       "pkt_format": "pkt_fmt", "pkt_type": "pkt_types",
                       "vlan_en": "vlan_offload"},
    FORM_SEPARATE: {"rss_hash": "hash_val", "length": "pkt_len"},
}
NWORDS = {FORM_SEPARATE: 8, FORM_COMPACT: 3, FORM_SEP_COMPACT: 8}
#: the form's dwords are big endian in memory
BIG_ENDIAN = {FORM_SEPARATE: False, FORM_COMPACT: True, FORM_SEP_COMPACT: False}


def fields_read(form: str) -> tuple[str, ...]:
    """Names of the fields the scalar receive function of ``form`` reads."""
    fn = {FORM_SEPARATE: _RECV, FORM_COMPACT: _COMPACT_RECV,
          FORM_SEP_COMPACT: _SEP_COMPACT_RECV}[form]
    return tuple(f.name for f in FIELDS[form] if fn in f.read)


# ---- entry -------------------------------------------------------------------

@dataclass
class Cqe:
    """One completion entry: ``words`` are the dwords in logical (host) order.

    ``size`` is how many bytes :meth:`pack` emits; ``None`` means the form's
    default (a 64-byte ring slot, or 16 / 8 bytes for the integrated entry
    depending on its ``cqe_len`` bit).
    """

    form: str
    words: list = field(default_factory=list)
    size: int | None = None

    def __post_init__(self):
        if self.form not in FORMS:
            raise ValueError(f"unknown CQE form {self.form!r}; expected one of {FORMS}")
        want = NWORDS[self.form]
        if not self.words:
            self.words = [0] * want
        elif len(self.words) < want:
            self.words = list(self.words) + [0] * (want - len(self.words))
        elif len(self.words) > want:
            self.words = list(self.words[:want])
        for i, w in enumerate(self.words):
            if not 0 <= int(w) <= 0xFFFFFFFF:
                raise ValueError(f"dword {i} out of range: {w!r}")

    # -- field access --

    def _resolve(self, name: str) -> Field:
        table = _FIELD_BY_NAME[self.form]
        if name in table:
            return table[name]
        alias = _ALIASES[self.form].get(name)
        if alias is not None:
            return table[alias]
        raise KeyError(f"{self.form} entry has no field {name!r}")

    def get(self, name: str) -> int:
        f = self._resolve(name)
        return (self.words[f.word] >> f.shift) & f.mask

    def set(self, name: str, value: int) -> "Cqe":
        f = self._resolve(name)
        if not 0 <= int(value) <= f.mask:
            raise ValueError(f"{name} = {value!r} does not fit in {f.width} bits")
        self.words[f.word] = (self.words[f.word] & ~(f.mask << f.shift)) | \
            ((int(value) & f.mask) << f.shift)
        return self

    def fields(self) -> dict:
        """Every named field of the form, including the unread ones."""
        return {f.name: self.get(f.name) for f in FIELDS[self.form]}

    def copy(self) -> "Cqe":
        return Cqe(self.form, list(self.words), self.size)

    # -- bytes --

    def default_size(self) -> int:
        """Bytes of a well-formed entry: a 64-byte ring slot, or 16 / 8 for
        the integrated entry depending on its ``cqe_len`` bit. An 8-byte
        entry carries dw0 and the hash only, so dw2 is dropped by
        :meth:`pack`."""
        if self.form == FORM_COMPACT:
            return COMPACT_SIZE_8 if self.get("cqe_len") == CQE_LEN_8BYTE else COMPACT_SIZE_16
        return SEPARATE_SLOT_SIZE

    def pack(self, size: int | None = None) -> bytes:
        """Serialize. Fewer bytes than the fields is a truncated entry."""
        n = self.size if size is None else size
        if n is None:
            n = self.default_size()
        if n < 0:
            raise ValueError("negative size")
        fmt = ">" if BIG_ENDIAN[self.form] else "<"
        body = struct.pack(fmt + "I" * len(self.words), *self.words)
        if n <= len(body):
            return body[:n]
        return body + b"\0" * (n - len(body))

    @classmethod
    def unpack(cls, data: bytes, form: str) -> "Cqe":
        """Parse an entry; bytes past the fields are ignored, missing ones are 0."""
        if form not in FORMS:
            raise ValueError(f"unknown CQE form {form!r}")
        nwords = NWORDS[form]
        need = 4 * nwords
        raw = bytes(data[:need]).ljust(need, b"\0")
        fmt = ">" if BIG_ENDIAN[form] else "<"
        words = list(struct.unpack(fmt + "I" * nwords, raw))
        return cls(form, words, size=len(data))

    def to_hwdesc(self, size: int | None = None, flags: int = 0) -> HwDesc:
        return HwDesc(kind=P.HwKind.CQE, data=self.pack(size), flags=flags)

    @classmethod
    def from_hwdesc(cls, hw: HwDesc, form: str) -> "Cqe":
        if hw.kind != P.HwKind.CQE:
            raise ValueError(f"HwDesc kind {hw.kind} is not a completion entry")
        return cls.unpack(hw.data, form)


def zero(form: str) -> Cqe:
    """An all-zero entry (not done, zero length)."""
    return Cqe(form)


def unpack(data: bytes, form: str) -> Cqe:
    """Parse the bytes of one entry of ``form`` (see :meth:`Cqe.unpack`)."""
    return Cqe.unpack(data, form)


def pack(cqe: Cqe, size: int | None = None) -> bytes:
    """Serialize an entry (see :meth:`Cqe.pack`)."""
    return cqe.pack(size)


# ---- what the PMD derives from an entry ---------------------------------------

def csum_flags(csum_err: int, rx_csum_en: int = DEFAULT_RX_CSUM_OFFLOAD) -> int:
    """``hinic3_rx_csum`` (hinic3_pmd_rx.c:1296-1345) as mbuf ol_flags bits."""
    if not (rx_csum_en & DEFAULT_RX_CSUM_OFFLOAD):
        return 0                                    # IP_CKSUM_UNKNOWN
    if csum_err == 0:
        return MBUF_F_RX["RX_IP_CKSUM_GOOD"] | MBUF_F_RX["RX_L4_CKSUM_GOOD"]
    if csum_err & CSUM_HW_CHECK_NONE:
        return 0
    if csum_err == CSUM_L3_L4_ERR:
        return 0
    flags = 0
    if csum_err & CSUM_IP_ERR:
        flags |= MBUF_F_RX["RX_IP_CKSUM_BAD"]
    if csum_err & (CSUM_TCP_ERR | CSUM_UDP_ERR | CSUM_SCTP_ERR):
        flags |= MBUF_F_RX["RX_L4_CKSUM_BAD"]
    return flags


def vlan_result(vlan_offload: int, vlan_tag: int) -> tuple[int, int]:
    """``hinic3_rx_vlan`` (hinic3_pmd_rx.c:1283-1294): (ol_flags, vlan_tci)."""
    if not vlan_offload or vlan_tag == 0:
        return 0, 0
    return MBUF_F_RX["RX_VLAN"] | MBUF_F_RX["RX_VLAN_STRIPPED"], vlan_tag


def compact_csum_err_bits(checksum_err: int) -> int:
    """The 2-bit compact checksum code mapped to the 16-bit error bits
    (hinic3_pmd_rx.c:1647-1660, :2009-2022)."""
    return {
        CCSUM_NO_ERROR: 0,
        CCSUM_L3_L4_ERROR: CSUM_L3_L4_ERR,
        CCSUM_OTHER_ERROR: CSUM_IPSU_OTHER_ERR,
        CCSUM_HW_BYPASS_ERROR: CSUM_HW_CHECK_NONE,
    }.get(checksum_err & 0x3, 0)


def segments_needed(pkt_len: int, buf_len: int, scattered: bool) -> int:
    """How many ring slots / mbufs the receive function consumes for a packet.

    ``hinic3_recv_jumbo_pkt`` (hinic3_pmd_rx.c:1359-1395) fills the first
    buffer and then takes whole ``buf_len`` chunks until the length is used
    up. Without scatter the function never chains, whatever the length.
    """
    if not scattered or pkt_len <= buf_len or buf_len <= 0:
        return 1
    return 1 + (pkt_len - buf_len + buf_len - 1) // buf_len


def pmd_view(cqe: Cqe, buf_len: int = 2048, scattered: bool = False,
             rss_enabled: bool = True,
             rx_csum_en: int = DEFAULT_RX_CSUM_OFFLOAD) -> dict:
    """What the scalar receive function of this form derives from the entry.

    A direct transcription of ``hinic3_recv_pkts``
    (hinic3_pmd_rx.c:1711-1853), ``hinic3_recv_pkts_compact_cqe``
    (:1518-1709) and ``hinic3_recv_pkts_sep_compact_cqe`` (:1928-2076), so
    that tests and oracles can ask "what would the PMD do with this entry"
    without a device.

    ``rss_enabled`` stands for ``nic_dev->rss_type.val != 0``; the compact
    forms take the RSS flag from the device, not from the entry
    (hinic3_pmd_rx.c:1671, :2034).
    """
    form = cqe.form
    w = cqe.words
    view = {"form": form}
    if form == FORM_SEPARATE:
        status, vlan_len, offload, hash_val = w[0], w[1], w[2], w[3]
        view["done"] = bool(status >> 31)
        pkt_len = (vlan_len >> 16) & 0xFFFF
        csum_err = status & 0xFFFF
        num_lro = (status >> 16) & 0xFF
        vlan_flags, vlan_tci = vlan_result((offload >> 21) & 1, vlan_len & 0xFFFF)
        view["ptype_index"] = offload & 0xFFF
        # the ring form takes the RSS flag from the entry itself
        # (hinic3_pmd_rx.c:1807-1811)
        view["rss_hash"] = hash_val if (offload >> 24) & 0xFF else None
        view["rss_flag"] = bool((offload >> 24) & 0xFF)
        view["rx_buf_len"] = buf_len
        view["data_off_adjust"] = 0
    else:
        dw0, dw1, dw2 = w[0], w[1], w[2]
        cqe_len_bytes = COMPACT_SIZE_8 if (dw0 >> 23) & 1 else COMPACT_SIZE_16
        has_dw2 = cqe_len_bytes == COMPACT_SIZE_16
        pkt_len = dw0 & 0xFFFF
        csum_err = compact_csum_err_bits((dw0 >> 19) & 0x3)
        num_lro = (dw2 >> 24) & 0xFF if has_dw2 else 0
        vlan_flags, vlan_tci = vlan_result((dw0 >> 28) & 1,
                                           ((dw2 >> 8) & 0xFFFF) if has_dw2 else 0)
        view["ptype_index"] = (dw0 >> 16) & 0xFFF
        view["rss_hash"] = dw1 if rss_enabled else None
        view["rss_flag"] = bool(rss_enabled)
        if form == FORM_COMPACT:
            integrate = (dw0 >> 30) & 1
            view["done"] = None       # decided by the hardware CI, not by a bit
            view["rx_buf_len"] = buf_len - (cqe_len_bytes if integrate else 0)
            view["data_off_adjust"] = cqe_len_bytes if integrate else 0
        else:
            view["done"] = bool(dw0 >> 31)
            view["rx_buf_len"] = buf_len
            view["data_off_adjust"] = 0
        view["cqe_len_bytes"] = cqe_len_bytes
    rx_buf_len = view["rx_buf_len"]
    nb_segs = segments_needed(pkt_len, rx_buf_len, scattered)
    view["pkt_len"] = pkt_len
    view["nb_segs"] = nb_segs
    view["data_len"] = rx_buf_len if nb_segs > 1 else pkt_len
    view["csum_err"] = csum_err
    view["csum_flags"] = csum_flags(csum_err, rx_csum_en)
    view["vlan_tci"] = vlan_tci
    view["vlan_flags"] = vlan_flags
    view["lro_num"] = num_lro
    ol_flags = view["csum_flags"] | vlan_flags
    if view["rss_flag"]:
        ol_flags |= MBUF_F_RX["RX_RSS_HASH"]
    view["tso_segsz"] = 0
    if num_lro:
        ol_flags |= MBUF_F_RX["RX_LRO"]
        view["tso_segsz"] = pkt_len // num_lro
    view["ol_flags"] = ol_flags
    return view


# ---- ptype table --------------------------------------------------------------

def _l3_ptype(ip_type: int) -> int:
    """``hinic3_get_l3_ptype`` (hinic3_pmd_rx.c:22-31)."""
    if ip_type == L3_IPV4:
        return RTE_PTYPE_L3_IPV4_EXT_UNKNOWN
    if ip_type == L3_IPV6:
        return RTE_PTYPE_L3_IPV6_EXT_UNKNOWN
    return 0


def _l4_ptype(packet_type: int) -> int:
    """``hinic3_get_l4_ptype`` (hinic3_pmd_rx.c:32-66), DPDK_24_11 build."""
    return {
        PKT_NULL: 0,
        PKT_TCP: RTE_PTYPE_L4_TCP,
        PKT_UDP: RTE_PTYPE_L4_UDP,
        PKT_IPV4_FRAG: RTE_PTYPE_L4_FRAG,
        PKT_SCTP: RTE_PTYPE_L4_SCTP,
        PKT_ICMP: RTE_PTYPE_L4_ICMP,
        PKT_IGMP: RTE_PTYPE_L4_IGMP,
        PKT_ESP_OVER_IP: RTE_PTYPE_L4_ESP,
    }.get(packet_type, RTE_PTYPE_L4_NONFRAG)


def ptype_for_separate(index: int, compact_tx: bool = False) -> int:
    """``hinic3_calc_rx_ptype_table`` (hinic3_pmd_rx.c:76-155).

    ``compact_tx`` is ``nic_dev->feature_cap & NIC_F_TX_WQE_COMPACT_TASK``
    (SP230 / SP560), which changes how the IPinIP case is decoded.
    """
    packet_type = index & 0x1F
    ip_type = (index >> 5) & 0x3
    enc_l3_type = (index >> 7) & 0x1
    pkt_fmt = (index >> 8) & 0xF
    ptype = RTE_PTYPE_UNKNOWN
    if pkt_fmt == FMT_NO_ENC:
        return ptype | RTE_PTYPE_L2_ETHER | _l3_ptype(ip_type) | _l4_ptype(packet_type)
    if pkt_fmt == FMT_FC:
        return ptype | RTE_PTYPE_L2_ETHER_FCOE
    if pkt_fmt == FMT_NSH:
        return ptype | RTE_PTYPE_L2_ETHER_NSH
    if pkt_fmt == FMT_IPIP:
        ptype |= RTE_PTYPE_L2_ETHER | RTE_PTYPE_TUNNEL_IP
        if not compact_tx:
            ptype |= _l3_ptype(ip_type)
        else:
            ptype |= _l3_ptype(enc_l3_type)
            ptype |= _l4_ptype(packet_type) << INNER_L4_SHIFT
            if ip_type == L3_IPV4:
                ptype |= RTE_PTYPE_INNER_L3_IPV4_EXT_UNKNOWN
            elif ip_type == L3_IPV6:
                ptype |= RTE_PTYPE_INNER_L3_IPV6_EXT_UNKNOWN
        return ptype
    # VXLAN, NVGRE, VXLAN_GPE, GENEVE and anything else
    ptype |= RTE_PTYPE_L2_ETHER | _l3_ptype(enc_l3_type)
    if pkt_fmt == FMT_VXLAN:
        ptype |= RTE_PTYPE_L4_UDP | RTE_PTYPE_TUNNEL_VXLAN | RTE_PTYPE_INNER_L2_ETHER
    elif pkt_fmt == FMT_NVGRE:
        ptype |= RTE_PTYPE_TUNNEL_GRE
        if not compact_tx:
            return ptype
    elif pkt_fmt == FMT_GPE:
        ptype |= RTE_PTYPE_L4_UDP | RTE_PTYPE_TUNNEL_VXLAN_GPE
    elif pkt_fmt == FMT_GENEVE:
        ptype |= RTE_PTYPE_L4_UDP | RTE_PTYPE_TUNNEL_GENEVE | RTE_PTYPE_INNER_L2_ETHER
    else:
        ptype |= RTE_PTYPE_L4_NONFRAG
    if ip_type == L3_IPV4:
        ptype |= RTE_PTYPE_INNER_L3_IPV4_EXT_UNKNOWN
    elif ip_type == L3_IPV6:
        ptype |= RTE_PTYPE_INNER_L3_IPV6_EXT_UNKNOWN
    else:
        return ptype
    return ptype | (_l4_ptype(packet_type) << INNER_L4_SHIFT)


def ptype_for_compact(index: int) -> int:
    """``hinic3_calc_rx_ptype_compact_table`` (hinic3_pmd_rx.c:157-216).

    The 12-bit index is dw0[27:16]; only ``pkt_types`` (bits 0-2 of the
    index), ``ip_type`` (bit 8) and ``pkt_fmt`` (bits 9-11) take part, so the
    checksum, multicast and cqe_len bits in between do not change the result.
    """
    packet_type = index & 0x7
    ip_type = (index >> 8) & 0x1
    pkt_fmt = (index >> 9) & 0x7
    ptype = RTE_PTYPE_UNKNOWN
    if pkt_fmt == FMT_NO_ENC:
        return ptype | RTE_PTYPE_L2_ETHER | _l3_ptype(ip_type) | _l4_ptype(packet_type)
    if pkt_fmt == FMT_FC:
        return ptype | RTE_PTYPE_L2_ETHER_FCOE
    if pkt_fmt == FMT_NSH:
        return ptype | RTE_PTYPE_L2_ETHER_NSH
    ptype |= RTE_PTYPE_L2_ETHER
    if pkt_fmt == FMT_VXLAN:
        ptype |= RTE_PTYPE_L4_UDP | RTE_PTYPE_TUNNEL_VXLAN | RTE_PTYPE_INNER_L2_ETHER
    elif pkt_fmt == FMT_NVGRE:
        return ptype | RTE_PTYPE_TUNNEL_GRE
    elif pkt_fmt == FMT_GENEVE:
        ptype |= RTE_PTYPE_L4_UDP | RTE_PTYPE_TUNNEL_GENEVE | RTE_PTYPE_INNER_L2_ETHER
    elif pkt_fmt == FMT_IPIP:
        ptype |= RTE_PTYPE_TUNNEL_IP
    else:
        ptype |= RTE_PTYPE_L4_NONFRAG
    if ip_type == L3_IPV4:
        ptype |= RTE_PTYPE_INNER_L3_IPV4_EXT_UNKNOWN
    elif ip_type == L3_IPV6:
        ptype |= RTE_PTYPE_INNER_L3_IPV6_EXT_UNKNOWN
    else:
        return ptype
    return ptype | (_l4_ptype(packet_type) << INNER_L4_SHIFT)


def expected_ptype(index: int, form: str, compact_tx: bool = False) -> int:
    """The ``rte_mbuf.packet_type`` the ptype table yields for an index."""
    if form == FORM_SEPARATE:
        return ptype_for_separate(index & 0xFFF, compact_tx)
    return ptype_for_compact(index & 0xFFF)


# ---- builder ------------------------------------------------------------------

def ptype_index_separate(pkt_type: int = PKT_TCP, ip_type: int = L3_IPV4,
                         enc_l3_type: int = 0, pkt_format: int = FMT_NO_ENC) -> int:
    """The 12-bit offload_type index: pkt_format:enc_l3:ip_type:pkt_type."""
    return ((pkt_format & 0xF) << 8) | ((enc_l3_type & 0x1) << 7) | \
        ((ip_type & 0x3) << 5) | (pkt_type & 0x1F)


def ptype_index_compact(pkt_types: int = PKT_TCP, ip_type: int = L3_IPV4,
                        pkt_fmt: int = FMT_NO_ENC) -> int:
    """The 12-bit dw0[27:16] index: pkt_fmt:ip_type:pkt_types (pkt_types is 3 bits)."""
    return ((pkt_fmt & 0x7) << 9) | ((ip_type & 0x1) << 8) | (pkt_types & 0x7)


def _name(value, table: dict, what: str) -> int:
    if isinstance(value, str):
        for key in (value, value.upper(), value.lower()):
            if key in table:
                return table[key]
        raise KeyError(f"unknown {what} {value!r}; known: {sorted(table)}")
    return int(value)


def build(form: str = FORM_SEPARATE, pkt_len: int = 64, *, done: bool = True,
          csum: int = CSUM_OK, vlan_tci: int = 0, vlan_en: bool | None = None,
          rss_hash: int = 0, rss_type: int = 1, lro_num: int = 0,
          pkt_type: int = PKT_TCP, ip_type: int = L3_IPV4, enc_l3_type: int = 0,
          pkt_format: int = FMT_NO_ENC, umbcast: int = 0,
          cqe_len: int = CQE_LEN_16BYTE, cqe_type: int = CQE_INTEGRATE,
          pkt_mc: int = 0, ts_flag: int = 0, size: int | None = None) -> Cqe:
    """Build a well-formed entry for a packet.

    ``csum`` is the 16-bit error mask for the ring form and the 2-bit code
    for the compact forms (names from :data:`CSUM_NAMES` /
    :data:`CCSUM_NAMES` are accepted). ``vlan_en`` defaults to "on when a
    tag is given". ``done`` sets the owner bit where the PMD looks at it.
    The entry is the whole description the device gives: for a scattered
    packet the length is the total and the receive function derives the
    segment count (see :func:`segments_needed`).
    """
    if form not in FORMS:
        raise ValueError(f"unknown CQE form {form!r}")
    if not 0 <= pkt_len <= 0xFFFF:
        raise ValueError("pkt_len is a 16-bit field")
    if vlan_en is None:
        vlan_en = vlan_tci != 0
    c = Cqe(form, size=size)
    if form == FORM_SEPARATE:
        c.set("pkt_len", pkt_len)
        c.set("vlan", vlan_tci)
        c.set("csum_err", _name(csum, CSUM_NAMES, "checksum status") if isinstance(csum, str)
              else csum)
        c.set("num_lro", lro_num)
        c.set("rxdone", 1 if done else 0)
        c.set("ptype_offload", ptype_index_separate(
            _name(pkt_type, PKT_TYPE_NAMES, "packet type"),
            _name(ip_type, L3_TYPE_NAMES, "L3 type"), enc_l3_type,
            _name(pkt_format, FMT_NAMES, "packet format")))
        c.set("pkt_umbcast", umbcast)
        c.set("vlan_en", 1 if vlan_en else 0)
        c.set("rss_type", rss_type)
        c.set("hash_val", rss_hash)
    else:
        c.set("length", pkt_len)
        c.set("checksum_err", _name(csum, CCSUM_NAMES, "compact checksum status")
              if isinstance(csum, str) else csum)
        c.set("pkt_mc", pkt_mc)
        c.set("cqe_len", cqe_len)
        c.set("ip_type", _name(ip_type, L3_TYPE_NAMES, "L3 type"))
        c.set("pkt_fmt", _name(pkt_format, FMT_NAMES, "packet format"))
        c.set("vlan_offload", 1 if vlan_en else 0)
        c.set("ts_flag", ts_flag)
        c.set("cqe_type", cqe_type)
        c.set("rx_down", 1 if done else 0)
        c.set("rss_hash_value", rss_hash)
        c.set("vlan", vlan_tci)
        c.set("num_lro", lro_num)
        # pkt_types is only three bits wide in the compact layout
        c.set("pkt_types", _name(pkt_type, PKT_TYPE_NAMES, "packet type"))
    return c


def form_from_eal_extra(eal_extra: str) -> str:
    """The entry form a mock worker uses, from its open-request options.

    The driver's choice (hinic3_pmd_ethdev.c:2712-2740) is: the
    ``rx_cqe_compact_en`` devarg (default 1) selects the integrated compact
    entry; with it off, a NIC whose hardware supports compact CQEs uses the
    separate ring with the compact layout, everything else the full ring
    entry. The mock's ``model=`` option names the NIC (SP230 and SP560 have
    ``NIC_F_RX_HW_COMPACT_CQE``); it is assumed for ``sp230`` / ``sp560``.
    """
    opts = {}
    for token in (eal_extra or "").replace(",", " ").split():
        if "=" in token:
            key, _, value = token.partition("=")
            opts[key.strip().lstrip("-")] = value.strip()
    if opts.get("rx_cqe_compact_en", "1") not in ("0", "false", "no"):
        return FORM_COMPACT
    if opts.get("model", "sp620").lower() in ("sp230", "sp560"):
        return FORM_SEP_COMPACT
    return FORM_SEPARATE


def describe(form: str) -> str:
    """Human-readable layout of one form: field, dword, bit offset, width."""
    lines = [f"{form}: {'big' if BIG_ENDIAN[form] else 'little'} endian dwords, "
             f"{NWORDS[form]} x u32, default {zero(form).default_size()} bytes"]
    read = set(fields_read(form))
    for f in FIELDS[form]:
        lines.append(
            f"  {f.name:<16} dword {f.word} (byte {f.byte_offset:>2})  "
            f"bits {f.bit_offset:>3}..{f.bit_offset + f.width - 1:<3} width {f.width:<2} "
            f"{'read' if f.name in read else '-'}")
    return "\n".join(lines)

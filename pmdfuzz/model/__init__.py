"""Case model: what the console builds, mutates, stores and sends.

Everything is an immutable dataclass so that a case can be shared between
the scheduler, the oracles and the store without anyone changing it by
accident. Use ``dataclasses.replace`` (or the ``with_`` helpers) to derive a
new case.
"""

from .case import Case, PortCfg, TxSpec, next_case_id
from .caps import HostInfo, PciDevice, PortCaps
from .offload import TxRule, Violation, TX_RULES, check_tx, triggered_rules
from .ops import Op, make as make_op, pack_args, parse_result
from .pkt import DynField, HwDesc, MbufMeta, Pkt, Seg, Truth

__all__ = [
    "Case", "PortCfg", "TxSpec", "next_case_id",
    "HostInfo", "PciDevice", "PortCaps",
    "TxRule", "Violation", "TX_RULES", "check_tx", "triggered_rules",
    "Op", "make_op", "pack_args", "parse_result",
    "DynField", "HwDesc", "MbufMeta", "Pkt", "Seg", "Truth",
]

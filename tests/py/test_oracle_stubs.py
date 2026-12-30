"""Test doubles for the result types of ``pmdfuzz.agent.client``.

The engine only ever reads attributes from results, so these stand-ins are
enough to exercise it without an agent. They mirror the dataclasses of
``pmdfuzz/agent/client.py`` as described in docs/INTERFACES.md.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from pmdfuzz import proto as P
from pmdfuzz.model import MbufMeta


@dataclass
class Anomaly:
    code: int
    severity: int
    text: str = ""


@dataclass
class OpResult:
    opcode: int
    status: int
    data: bytes = b""


@dataclass
class RxSeg:
    data_off: int
    data_len: int
    buf_len: int


@dataclass
class RxSnap:
    meta: MbufMeta
    tag_case: int = 0
    tag_seq: int = 0
    tag_off: int | None = None
    rx_ns: int = 0
    payload_len: int = 0
    payload_hash: int = 0
    segs: list = field(default_factory=list)
    payload: bytes | None = None
    queue: int = 0
    flags: int = 0


@dataclass
class CaseResult:
    case_id: int
    status: int = 0
    flags: int = 0
    elapsed_us: int = 0
    tx_sent: int = 0
    tx_not_sent: int = 0
    tx_freed: int = 0
    rx_count: int = 0
    ops: list = field(default_factory=list)
    anomalies: list = field(default_factory=list)
    xstats: list = field(default_factory=list)
    cov: list = field(default_factory=list)
    rx: list = field(default_factory=list)
    worker: str = ""


@dataclass
class Event:
    code: int
    epoch: int = 0
    case_id: int = 0
    text: str = ""
    worker: str = ""


@dataclass
class BatchOutcome:
    results: list = field(default_factory=list)
    done: bool = True
    events: list = field(default_factory=list)


def snap_of(payload: bytes, meta: MbufMeta | None = None, *, tag_case: int = 0,
            tag_seq: int = 0, tag_off: int | None = None, headroom: int = 128,
            buf_len: int = 2048, capture: bool = True, segs: list | None = None) -> RxSnap:
    """A single-segment RX snapshot of ``payload`` with consistent metadata."""
    base = replace(meta or MbufMeta(), pkt_len=len(payload), data_len=len(payload),
                   nb_segs=1, refcnt=1, port=0, data_off=headroom, buf_len=buf_len)
    seg_list = segs if segs is not None else [RxSeg(headroom, len(payload), buf_len)]
    return RxSnap(meta=base, tag_case=tag_case, tag_seq=tag_seq, tag_off=tag_off,
                  payload_len=len(payload), payload_hash=P.fnv1a32(payload),
                  segs=seg_list, payload=payload if capture else None)


def tx_result(case_id: int, sent: int, worker: str = "A", **kw) -> CaseResult:
    return CaseResult(case_id=case_id, tx_sent=sent, tx_freed=sent, worker=worker, **kw)


def rx_result(case_id: int, snaps: list, worker: str = "B", **kw) -> CaseResult:
    return CaseResult(case_id=case_id, rx_count=len(snaps), rx=list(snaps),
                      worker=worker, **kw)

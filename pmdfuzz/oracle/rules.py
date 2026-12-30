"""From agent anomalies to findings, and what a receiver should report.

``classify`` turns one anomaly reported by a worker into a :class:`Finding`
with a stable signature, so that the same bug seen in a thousand cases is
stored once. Severity is the console's judgement, not the agent's: a
rejected packet is uninteresting when the case asked for it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .. import proto as P
from ..abi import Abi
from ..model import Pkt, PortCaps, PortCfg
from ..model.offload import check_tx
from . import wire as W

if TYPE_CHECKING:  # pragma: no cover - typing only
    from pmdfuzz.agent.client import Anomaly, CaseResult

SEVERITIES = ("info", "warn", "error", "crit")
_RANK = {name: i for i, name in enumerate(SEVERITIES)}

#: prefix of the FZ_ANOM_INTERNAL texts the mock harness uses for send-queue checks
WQE_PREFIX = "wqe-check:"

_MAC = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")
_HEX = re.compile(r"0x[0-9a-fA-F]+")
# decimal numbers and two-digit byte values alike: a value that changes
# from run to run must not change the signature, whatever its notation
_NUM = re.compile(r"\b(?:[0-9a-fA-F]{2}|\d+)\b")


def normalize(text: str) -> str:
    """Collapse the parts of a message that differ from run to run.

    MAC addresses, hex numbers, byte values and decimal numbers all become
    the same placeholder and whitespace is collapsed.
    """
    t = _MAC.sub("<mac>", str(text))
    t = _HEX.sub("<hex>", t)
    t = _NUM.sub("<n>", t)
    return " ".join(t.split())[:200]


@dataclass
class Finding:
    """One thing worth a human's attention."""

    kind: str
    severity: str
    title: str
    detail: str
    signature: str
    case_id: int = 0
    worker: str = ""
    evidence: dict = field(default_factory=dict)

    @property
    def is_problem(self) -> bool:
        return _RANK[self.severity] >= _RANK["warn"]

    def to_dict(self) -> dict:
        return {
            "kind": self.kind, "severity": self.severity, "title": self.title,
            "detail": self.detail, "signature": self.signature,
            "case_id": self.case_id, "worker": self.worker,
            "evidence": dict(self.evidence),
        }


def max_severity(findings) -> str | None:
    best = None
    for f in findings:
        if best is None or _RANK[f.severity] > _RANK[best]:
            best = f.severity
    return best


# anomaly code -> (kind, severity, title)
_TABLE = {
    P.AnomalyCode.MBUF_LEAK: ("mbuf_leak", "error", "mbufs were not returned to the pool"),
    P.AnomalyCode.POOL_AUDIT: ("pool_corruption", "crit", "mempool audit failed"),
    P.AnomalyCode.SANITY_TX: ("mbuf_sanity_tx", "info", "TX mbuf failed the sanity check"),
    P.AnomalyCode.SANITY_RX: ("mbuf_sanity_rx", "error", "RX mbuf failed the sanity check"),
    P.AnomalyCode.CANARY: ("buffer_overrun", "crit", "bytes outside the mbuf data were modified"),
    P.AnomalyCode.STRUCT_MODIFIED: ("mbuf_modified", "error", "the PMD changed mbuf fields it must not"),
    P.AnomalyCode.QUEUE_OFF: ("queue_off", "warn", "a queue was reported off"),
    P.AnomalyCode.LINK_DOWN: ("link_down", "error", "the link went down"),
    P.AnomalyCode.DEV_REMOVED: ("device_removed", "crit", "the device was removed"),
    P.AnomalyCode.TX_TIMEOUT: ("tx_timeout", "error", "the PMD did not give the mbufs back"),
    P.AnomalyCode.TX_REJECT: ("tx_reject", "warn", "the PMD refused a packet"),
    P.AnomalyCode.OP_ERROR: ("op_error", "warn", "an operation failed"),
    P.AnomalyCode.INTERNAL: ("agent_internal", "warn", "the agent itself failed"),
}


def case_is_invalid(case, caps: PortCaps | None = None) -> bool:
    """True when the case breaks the offload contract or forces mbuf fields."""
    for pkt in case.pkts:
        if any(v.severity == "error" for v in check_tx(pkt, case.cfg, caps)):
            return True
        if pkt.meta.overrides:
            return True
        if any(seg.data_len is not None and seg.data_len != len(seg.payload)
               for seg in pkt.segs):
            return True
    return False


def classify(anomaly: "Anomaly", result: "CaseResult", worker: str,
             case=None, caps: PortCaps | None = None) -> Finding | None:
    """Turn one anomaly into a finding, or None when it is not worth one.

    ``case`` is optional context: with it, rejections and sanity failures of
    a deliberately invalid case are reported as informational instead of as
    problems.
    """
    code = P.AnomalyCode(anomaly.code) if anomaly.code in P.AnomalyCode._value2member_map_ \
        else None
    if code is None or code in (P.AnomalyCode.NONE, P.AnomalyCode.BUILD_REJECTED):
        return None
    case_id = getattr(result, "case_id", 0)
    text = getattr(anomaly, "text", "") or ""
    severity = None
    if code == P.AnomalyCode.INTERNAL and text.startswith(WQE_PREFIX):
        # the mock harness checked the fake send queue against the mbufs:
        # a statement about the driver, not about the agent
        kind, severity, title = "wqe", "error", "the send queue does not match the mbufs"
    elif code == P.AnomalyCode.XSTAT:
        kind, severity, title = _classify_xstat(text, result)
    elif code == P.AnomalyCode.PMD_LOG:
        kind, title = "pmd_log", "the PMD logged a message"
        severity = "warn" if P.Severity(anomaly.severity) >= P.Severity.ERROR else "info"
    else:
        kind, severity, title = _TABLE.get(code, ("anomaly", "warn", "unknown anomaly"))
    if case is not None and code in (P.AnomalyCode.TX_REJECT, P.AnomalyCode.SANITY_TX,
                                     P.AnomalyCode.OP_ERROR, P.AnomalyCode.XSTAT) \
            and case_is_invalid(case, caps):
        severity = "info"
    if P.Severity(anomaly.severity) == P.Severity.CRIT and _RANK[severity] < _RANK["crit"]:
        severity = "crit"
    signature = f"{kind}:{int(code)}:{normalize(text)}"
    return Finding(kind=kind, severity=severity, title=title, detail=text,
                   signature=signature, case_id=case_id, worker=worker,
                   evidence={"code": int(code), "agent_severity": int(anomaly.severity)})


def _classify_xstat(text: str, result) -> tuple[str, str, str]:
    deltas = list(getattr(result, "xstats", None) or ())
    if any(delta < 0 for _name, delta in deltas):
        return "counter_regression", "error", "an xstats counter went backwards"
    lowered = text.lower()
    if any(word in lowered for word in ("error", "drop", "miss", "null", "busy", "fail")):
        return "error_counter", "warn", "an error counter moved"
    return "xstat_change", "info", "an xstats counter moved"


def findings_for_result(result: "CaseResult", worker: str, case=None,
                        caps: PortCaps | None = None) -> list[Finding]:
    """Classify every anomaly of a result, one finding per distinct signature."""
    out: list[Finding] = []
    seen: set[str] = set()
    for anomaly in getattr(result, "anomalies", None) or ():
        finding = classify(anomaly, result, worker, case, caps)
        if finding is not None and finding.signature not in seen:
            seen.add(finding.signature)
            out.append(finding)
    return out


def crash_finding(kind: str, case, worker: str, text: str) -> Finding:
    """Finding for a worker crash ("crash") or hang ("hang")."""
    return Finding(kind=kind, severity="crit",
                   title="the worker crashed" if kind == "crash" else "the worker hung",
                   detail=text, signature=f"{kind}:{worker}:{normalize(text)[:80]}",
                   case_id=getattr(case, "case_id", 0), worker=worker,
                   evidence={"kind": kind})


def expected_rx_meta(pkt: Pkt, cfg: PortCfg, caps: PortCaps | None = None) -> dict:
    """What the receiving side should report for ``pkt`` on a port with ``cfg``.

    Keys: ``modelled`` (False when the wire could not be predicted),
    ``pkt_len`` (after VLAN strip), ``strip`` (tags the port removes),
    ``vlan_tci`` (TCI of the stripped tag, or None), ``ol_flags_must``
    (flags that must be set), ``ol_flags_may`` (flags that may be set), and
    the header lengths of the frame as the receiver sees it.
    """
    abi = caps.abi if caps is not None else Abi()
    out = {"modelled": False, "pkt_len": None, "strip": 0, "vlan_tci": None,
           "ol_flags_must": 0, "ol_flags_may": 0, "l2_len": None,
           "l3_len": None, "l4_len": None, "frames": None}
    prediction = W.predict_wire_ex(pkt, cfg, caps)
    if prediction is None or not prediction.frames:
        return out
    frame = prediction.frames[0]
    out["modelled"] = True
    out["frames"] = len(prediction.frames)
    rx = abi.rx_offload
    mrx = abi.mbuf_rx
    tags = W.count_tags(frame.data)
    strip = min(W.rx_strip_count(cfg, abi), tags)
    out["strip"] = strip
    if strip:
        out["vlan_tci"] = (frame.data[14] << 8) | frame.data[15]
        out["ol_flags_must"] |= mrx["RX_VLAN"] | mrx["RX_VLAN_STRIPPED"]
    data = W.strip_tags(frame.data, strip)
    out["pkt_len"] = len(data)
    parsed = W.parse_packet(data)
    if parsed is not None:
        inner, outer = parsed
        out["l2_len"], out["l3_len"], out["l4_len"] = inner.l2_len, inner.l3.length, inner.l4_len
        seen = outer if outer is not None and outer.l3 is not None else inner
        if seen.l3 is not None:
            if seen.l3.kind == "ipv4" and (cfg.rx_offloads & rx.get("IPV4_CKSUM", 0)):
                out["ol_flags_may"] |= mrx["RX_IP_CKSUM_GOOD"]
            proto = seen.l4_proto
            if (proto == 6 and cfg.rx_offloads & rx.get("TCP_CKSUM", 0)) or \
                    (proto == 17 and cfg.rx_offloads & rx.get("UDP_CKSUM", 0)) or \
                    (proto == 132 and cfg.rx_offloads & rx.get("SCTP_CKSUM", 0)):
                out["ol_flags_may"] |= mrx["RX_L4_CKSUM_GOOD"]
    if cfg.rss_hf and (cfg.rx_offloads & rx.get("RSS_HASH", 0)):
        out["ol_flags_may"] |= mrx["RX_RSS_HASH"]
    return out

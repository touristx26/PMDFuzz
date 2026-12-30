"""Compare what was sent with what each receiver saw.

``compare_tx_rx`` is the black-box oracle of the dual-port mode. For every
receiver it checks

- how many frames arrived against how many the accepted packets should
  produce (one per packet, several for TSO),
- each frame's bytes against the wire prediction, with the tag bytes and the
  fields the hardware is free to fill masked out, and after removing the
  VLAN tags the receiving port is configured to strip,
- the mbuf metadata of every received packet for internal consistency and
  against the receiving port's capabilities.

A difference that is the expected consequence of a case that breaks the
offload contract on purpose is reported with severity "info".
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .. import proto as P
from ..abi import Abi
from ..model import PortCaps
from . import wire as W
from .rules import Finding, case_is_invalid

if TYPE_CHECKING:  # pragma: no cover - typing only
    from pmdfuzz.agent.client import CaseResult, RxSnap

_L4_CKSUM_OFFLOADS = ("TCP_CKSUM", "UDP_CKSUM", "SCTP_CKSUM")

# RX mbuf flag -> port RX offloads, any one of which justifies the flag
_RX_FLAG_NEEDS = {
    "RX_VLAN": ("VLAN_STRIP",), "RX_VLAN_STRIPPED": ("VLAN_STRIP",),
    "RX_QINQ": ("QINQ_STRIP",), "RX_QINQ_STRIPPED": ("QINQ_STRIP",),
    "RX_IP_CKSUM_GOOD": ("IPV4_CKSUM",), "RX_IP_CKSUM_BAD": ("IPV4_CKSUM",),
    "RX_IP_CKSUM_NONE": ("IPV4_CKSUM",),
    "RX_L4_CKSUM_GOOD": _L4_CKSUM_OFFLOADS, "RX_L4_CKSUM_BAD": _L4_CKSUM_OFFLOADS,
    "RX_L4_CKSUM_NONE": _L4_CKSUM_OFFLOADS,
    "RX_OUTER_IP_CKSUM_BAD": ("OUTER_IPV4_CKSUM",),
    "RX_OUTER_L4_CKSUM_GOOD": ("OUTER_UDP_CKSUM",),
    "RX_OUTER_L4_CKSUM_BAD": ("OUTER_UDP_CKSUM",),
    "RX_OUTER_L4_CKSUM_INVALID": ("OUTER_UDP_CKSUM",),
    "RX_RSS_HASH": ("RSS_HASH",), "RX_LRO": ("TCP_LRO",),
    "RX_IEEE1588_PTP": ("TIMESTAMP",), "RX_IEEE1588_TMST": ("TIMESTAMP",),
    "RX_SEC_OFFLOAD": ("SECURITY",), "RX_SEC_OFFLOAD_FAILED": ("SECURITY",),
}


def _finding(kind: str, severity: str, title: str, detail: str, case, worker: str,
             signature: str, **evidence) -> Finding:
    return Finding(kind=kind, severity=severity, title=title, detail=detail,
                   signature=f"{kind}:{worker}:{signature}",
                   case_id=getattr(case, "case_id", 0), worker=worker,
                   evidence=evidence)


def _mask(data: bytes, ranges) -> bytes:
    if not ranges:
        return data
    out = bytearray(data)
    for off, length in ranges:
        for i in range(max(off, 0), min(off + length, len(out))):
            out[i] = 0
    return bytes(out)


def _send_order(case) -> list:
    """Packet index of every mbuf the case transmits, in send order."""
    order: list = []
    for _ in range(max(case.tx.cycles, 1)):
        for i, pkt in enumerate(case.pkts):
            order.extend([i] * pkt.copies)
    return order


def _expected_frames(case, tx, caps: PortCaps | None):
    """Wire frames the accepted packets should produce, in order.

    Returns ``(frames, None)`` or ``(None, reason)`` when the wire cannot be
    predicted for some packet.
    """
    if any(pkt.clone_count > 1 for pkt in case.pkts):
        return None, "clone_count > 1: the number of frames is not predictable"
    predictions = [W.predict_wire_ex(pkt, case.cfg, caps) for pkt in case.pkts]
    order = _send_order(case)
    sent = len(order) if tx is None else min(int(getattr(tx, "tx_sent", 0)), len(order))
    frames: list = []
    for idx in order[:sent]:
        if predictions[idx] is None:
            return None, f"packet {idx}: the wire is not predictable for this mbuf"
        frames.extend(predictions[idx].frames)
    return frames, None


def _check_meta(case, worker: str, snap: "RxSnap", rcfg, abi: Abi,
                problems: dict, check_flags: bool = True) -> None:
    """Consistency of one RX mbuf's metadata; at most one finding per kind.

    ``check_flags`` also compares the offload flags with the port's RX
    offloads; an injected receive has no port behind it, so it is skipped.
    """
    meta = snap.meta
    segs = list(getattr(snap, "segs", ()) or ())
    total = sum(int(s.data_len) for s in segs)
    if int(meta.pkt_len) != total:
        problems.setdefault("pkt_len", (
            "error", "RX mbuf pkt_len does not match its segments",
            f"pkt_len {meta.pkt_len} but the segments hold {total} bytes"))
    if int(meta.nb_segs) != len(segs):
        problems.setdefault("nb_segs", (
            "error", "RX mbuf nb_segs does not match its chain",
            f"nb_segs {meta.nb_segs} but the chain has {len(segs)} segments"))
    for s in segs:
        if int(s.data_off) + int(s.data_len) > int(s.buf_len):
            problems.setdefault("oob", (
                "error", "RX segment reaches past its buffer",
                f"data_off {s.data_off} + data_len {s.data_len} > buf_len {s.buf_len}"))
            break
    flags = int(meta.ol_flags)
    if flags and check_flags:
        rx = abi.rx_offload
        for name in abi.names("mbuf_rx", flags):
            needs = _RX_FLAG_NEEDS.get(name)
            if needs and not any(rcfg.rx_offloads & rx.get(n, 0) for n in needs):
                problems.setdefault("flag:" + name, (
                    "warn", "RX mbuf carries a flag the port has no offload for",
                    f"{name} is set but none of {'/'.join(needs)} is enabled"))


def _frames_equal(got: bytes, got_tag, exp: dict) -> bool:
    """Do a received frame and an expected frame agree once masked?

    The tag bytes are masked on both sides, wherever each side thinks the
    tag is, so a tag that moved or went missing shows up as a tag problem
    rather than as a payload difference.
    """
    compare_len = min(len(got), len(exp["data"]))
    a = got[:compare_len]
    if got_tag is not None:
        a = _mask(a, ((got_tag, P.TAG_LEN),))
    if exp["tag"] is not None and exp["tag"] != got_tag:
        a = _mask(a, ((exp["tag"], P.TAG_LEN),))
    b = _mask(exp["data"][:compare_len],
              ((exp["tag"], P.TAG_LEN),) if exp["tag"] is not None else ())
    return _mask(a, exp["dont_care"]) == _mask(b, exp["dont_care"])


def _first_difference(got: bytes, got_tag, exp: dict):
    """(offset, expected byte, received byte) of the first difference, or None."""
    a = got[:len(exp["data"])]
    if got_tag is not None:
        a = _mask(a, ((got_tag, P.TAG_LEN),))
    if exp["tag"] is not None and exp["tag"] != got_tag:
        a = _mask(a, ((exp["tag"], P.TAG_LEN),))
    b = _mask(exp["data"], ((exp["tag"], P.TAG_LEN),) if exp["tag"] is not None else ())
    a, b = _mask(a, exp["dont_care"]), _mask(b, exp["dont_care"])
    for off in range(min(len(a), len(b))):
        if a[off] != b[off]:
            return off, b[off], a[off]
    return None


def _compare_frames(case, worker: str, result: "CaseResult", frames: list,
                    strip: int, severity: str, abi: Abi, out: list) -> None:
    """Match received frames against expected ones, tolerating reordering.

    A frame of the right length whose bytes differ is paired with the
    expected frame it most likely is (the first unused one of that length)
    and reported as a payload difference; only frames that match nothing at
    all are "unexpected".
    """
    expected = []
    for f in frames:
        removed = min(strip, W.count_tags(f.data))
        expected.append({
            "data": W.strip_tags(f.data, strip),
            "tag": None if f.tag_off is None else f.tag_off - 4 * removed,
            "dont_care": tuple((max(off - 4 * removed, 0), n) for off, n in f.dont_care),
            "wire_tags": W.count_tags(f.data),
            "wire_len": len(f.data),
            "stripped": removed,
            "used": False,
        })
    unexpected = 0
    bad: list = []
    not_stripped = 0
    flag_missing = 0
    for index, snap in enumerate(result.rx):
        got = getattr(snap, "payload", None)
        got_len = int(snap.payload_len)
        got_tag = getattr(snap, "tag_off", None)
        got_hash = int(getattr(snap, "payload_hash", 0))
        raw_tags = 0
        if got is not None:
            raw_tags = W.count_tags(got)
            removed = min(strip, raw_tags)
            got = W.strip_tags(got, strip)
            if got_tag is not None:
                got_tag -= 4 * removed
        matched = None
        same_len = None
        for j, exp in enumerate(expected):
            if exp["used"]:
                continue
            # a port that strips delivers the frame without its tags
            if got_len not in (len(exp["data"]), exp["wire_len"]):
                # the MAC pads short frames to the minimum size
                if not (exp["wire_len"] < W.MIN_FRAME and got_len == W.MIN_FRAME):
                    continue
            if got is None:
                # only the length and, without a tag or free fields, the hash
                if exp["tag"] is not None or got_tag is not None or exp["dont_care"]:
                    matched = j
                    break
                if got_hash == P.fnv1a32(exp["data"]):
                    matched = j
                    break
                continue
            if _frames_equal(got, got_tag, exp):
                matched = j
                if (got_tag is not None) != (exp["tag"] is not None):
                    out.append(_finding(
                        "rx_tag_presence", "warn", "the tag is not where it was expected",
                        f"frame {index}: tag {'found' if got_tag is not None else 'missing'}, "
                        f"expected {'present' if exp['tag'] is not None else 'absent'}",
                        case, worker, "tag"))
                break
            if same_len is None and got_len in (len(exp["data"]), exp["wire_len"]):
                diff = _first_difference(got, got_tag, exp)
                if diff is not None:
                    same_len = (j, diff)
        if matched is None and same_len is not None:
            matched = same_len[0]
            bad.append((index,) + same_len[1])
        if matched is not None:
            exp = expected[matched]
            exp["used"] = True
            if strip and raw_tags > exp["wire_tags"] - exp["stripped"]:
                not_stripped += 1        # nothing was stripped, so no flag is due
            elif exp["stripped"] and not (int(snap.meta.ol_flags) & abi.mbuf_rx["RX_VLAN_STRIPPED"]):
                flag_missing += 1
        else:
            unexpected += 1
    missing = [exp for exp in expected if not exp["used"]]
    if missing:
        out.append(_finding(
            "rx_missing_frame", severity, "frames the sender put on the wire did not arrive",
            f"{len(missing)} of {len(expected)} frame(s) missing: "
            + ", ".join(f"{len(e['data'])} bytes" + (" with tag" if e["tag"] is not None else "")
                        for e in missing[:8]),
            case, worker, "missing", missing=len(missing), expected=len(expected)))
    if unexpected:
        out.append(_finding(
            "rx_unexpected_frame", severity, "the receiver saw frames that were not sent",
            f"{unexpected} frame(s) did not match any expected frame",
            case, worker, "unexpected", unexpected=unexpected))
    if bad:
        index, off, want, got_byte = bad[0]
        out.append(_finding(
            "rx_payload_mismatch", severity, "a received frame differs from the prediction",
            f"frame {index} first differs at offset {off}: expected {want:02x}, got {got_byte:02x}"
            + (f" ({len(bad)} frames differ)" if len(bad) > 1 else ""),
            case, worker, f"off{off}", frame=index, offset=off, frames=len(bad)))
    if not_stripped:
        out.append(_finding(
            "rx_vlan_not_stripped", "warn", "the port did not strip the VLAN tag",
            f"{not_stripped} frame(s) still carry a tag although strip is enabled",
            case, worker, "vlan", frames=not_stripped))
    if flag_missing:
        out.append(_finding(
            "rx_vlan_flag_missing", "warn", "the stripped VLAN is not reported in the mbuf",
            f"{flag_missing} frame(s) without RTE_MBUF_F_RX_VLAN_STRIPPED",
            case, worker, "vlanflag", frames=flag_missing))


def compare_tx_rx(case, tx: "CaseResult | None", rx: dict, caps: dict) -> list:
    """Findings from comparing one sent case with what each receiver saw.

    ``tx`` is the sender's result, ``rx`` maps receiver name to its result,
    ``caps`` maps port name to :class:`PortCaps`.
    """
    out: list = []
    if not rx and tx is not None and getattr(tx, "rx", None):
        rx = {getattr(tx, "worker", "") or "tx": tx}     # loopback: one result holds both
    tx_caps = caps.get(getattr(tx, "worker", "")) if tx is not None else None
    if tx_caps is not None and tx_caps.flags & P.WF_MOCK:
        return out                         # no wire behind a mock port
    invalid = case_is_invalid(case, tx_caps)
    frames, why = _expected_frames(case, tx, tx_caps)
    for port, result in (rx or {}).items():
        if result is None:
            continue
        rcap = caps.get(port)
        abi = rcap.abi if rcap is not None else Abi()
        rcfg = case.cfg
        problems: dict = {}
        for snap in getattr(result, "rx", None) or ():
            _check_meta(case, port, snap, rcfg, abi, problems)
        for key, (severity, title, detail) in problems.items():
            out.append(_finding("rx_meta_" + key.split(":")[0], severity, title, detail,
                                case, port, key))
        if frames is None:
            out.append(_finding("rx_unmodelled", "info", "the wire was not predicted",
                                why or "", case, port, "unmodelled"))
            continue
        if rcfg.rx_offloads & abi.rx_offload.get("TCP_LRO", 0):
            out.append(_finding("rx_lro_unmodelled", "info",
                                "LRO is on: received frames cannot be predicted",
                                "the port may coalesce segments", case, port, "lro"))
            continue
        strip = W.rx_strip_count(rcfg, abi)
        severity = "info" if invalid else "warn"
        _compare_frames(case, port, result, frames, strip, severity, abi, out)
    return out


def _injected_views(case, form: str | None, buf_len: int, scattered: bool,
                    rss_enabled: bool, rx_csum_en):
    """What the receive function should derive from each completed entry.

    Uses the completion-entry model of :mod:`pmdfuzz.mock.cqe`; returns None
    when the model or the entry form is unknown, and skips entries that do
    not decode or are not marked completed.
    """
    if not form:
        return None
    try:
        from pmdfuzz.mock import cqe as model
    except ImportError:
        return None
    if rx_csum_en is None:
        rx_csum_en = getattr(model, "DEFAULT_RX_CSUM_OFFLOAD", 0xFFF)
    views = []
    for hw in getattr(case, "hw", ()) or ():
        if int(hw.kind) != int(P.HwKind.CQE):
            continue
        try:
            entry = model.unpack(hw.data, form)
            view = model.pmd_view(entry, buf_len=buf_len, scattered=scattered,
                                  rss_enabled=rss_enabled, rx_csum_en=rx_csum_en)
        except Exception:                   # noqa: BLE001 - a broken entry has no meaning
            continue
        if view.get("done") is False:
            continue
        views.append(view)
    return views


def check_inject(case, result: "CaseResult", caps: PortCaps | None = None,
                 form: str | None = None, buf_len: int = 2048, scattered: bool = False,
                 rss_enabled: bool = True, rx_csum_en=None) -> list:
    """Plausibility of the mbufs an injected receive produced (mock backend).

    Every snapshot goes through the same metadata checks as a real receive.
    When the completion entries can be decoded (``form`` names their layout)
    the mbufs are also compared with what the receive function is supposed
    to derive from each entry: packet length, segment count, offload flags,
    VLAN and packet type.

    ``buf_len`` is what the receive function may put into one buffer (the
    data room size minus the headroom); the segment count depends on it, so
    an inexact value shows up as a warning about segments, not as an error.
    """
    out: list = []
    worker = getattr(result, "worker", "") or "mock"
    abi = caps.abi if caps is not None else Abi()
    snaps = list(getattr(result, "rx", None) or ())
    problems: dict = {}
    for snap in snaps:
        _check_meta(case, worker, snap, case.cfg, abi, problems, check_flags=False)
    for key, (severity, title, detail) in problems.items():
        out.append(_finding("rx_meta_" + key.split(":")[0], severity, title, detail,
                            case, worker, key))
    views = _injected_views(case, form, buf_len, scattered, rss_enabled, rx_csum_en)
    if views is None:
        return out
    if len(views) != len(snaps):
        out.append(_finding(
            "inject_count", "warn", "the number of mbufs does not match the entries",
            f"{len(snaps)} mbuf(s) for {len(views)} completed entr"
            + ("y" if len(views) == 1 else "ies"), case, worker, "count",
            mbufs=len(snaps), entries=len(views)))
    ptype_of = None
    try:
        from pmdfuzz.mock import cqe as model
        ptype_of = model.expected_ptype
    except ImportError:
        pass
    for i, (view, snap) in enumerate(zip(views, snaps)):
        meta = snap.meta
        if int(meta.pkt_len) != int(view["pkt_len"]):
            out.append(_finding(
                "inject_pkt_len", "error", "the mbuf length does not match the entry",
                f"packet {i}: entry says {view['pkt_len']}, mbuf says {meta.pkt_len}",
                case, worker, "pktlen", packet=i))
        if int(meta.nb_segs) != int(view["nb_segs"]) or len(snap.segs) != int(view["nb_segs"]):
            out.append(_finding(
                "inject_nb_segs", "warn", "the mbuf chain does not match the entry",
                f"packet {i}: expected {view['nb_segs']} segment(s), got "
                f"nb_segs {meta.nb_segs} and {len(snap.segs)} segment(s)",
                case, worker, "nbsegs", packet=i))
        if int(meta.ol_flags) != int(view["ol_flags"]):
            out.append(_finding(
                "inject_ol_flags", "warn", "the offload flags do not match the entry",
                f"packet {i}: expected {int(view['ol_flags']):#x}, got {int(meta.ol_flags):#x}",
                case, worker, "olflags", packet=i))
        if view["vlan_flags"] and int(meta.vlan_tci) != int(view["vlan_tci"]):
            out.append(_finding(
                "inject_vlan", "warn", "the VLAN tag does not match the entry",
                f"packet {i}: entry says {int(view['vlan_tci']):#x}, mbuf says "
                f"{int(meta.vlan_tci):#x}", case, worker, "vlan", packet=i))
        if ptype_of is not None and int(meta.packet_type) != int(
                ptype_of(view["ptype_index"], view["form"])):
            out.append(_finding(
                "inject_ptype", "warn", "the packet type does not match the entry",
                f"packet {i}: index {int(view['ptype_index']):#x} should give "
                f"{int(ptype_of(view['ptype_index'], view['form'])):#x}, mbuf says "
                f"{int(meta.packet_type):#x}", case, worker, "ptype", packet=i))
    return out


def _normalized(result: "CaseResult") -> list:
    """(length, hash) of every frame, with all VLAN tags removed."""
    out = []
    for snap in getattr(result, "rx", None) or ():
        payload = getattr(snap, "payload", None)
        if payload is None:
            out.append((int(snap.payload_len), int(getattr(snap, "payload_hash", 0))))
        else:
            data = W.strip_tags(payload, 2)
            out.append((len(data), P.fnv1a32(data)))
    return out


def compare_rx_pair(case, a: "CaseResult", b: "CaseResult") -> list:
    """Do two receivers that saw the same case agree with each other?"""
    out: list = []
    if a is None or b is None:
        return out
    fa, fb = _normalized(a), _normalized(b)
    wa, wb = getattr(a, "worker", "a"), getattr(b, "worker", "b")
    if len(fa) != len(fb):
        out.append(_finding("rx_disagreement", "warn",
                            "two receivers saw a different number of frames",
                            f"{wa} saw {len(fa)}, {wb} saw {len(fb)}", case, wa,
                            "count", other=wb))
        return out
    for i, (x, y) in enumerate(zip(fa, fb)):
        if x != y:
            out.append(_finding("rx_disagreement", "warn", "two receivers saw different bytes",
                                f"frame {i}: {wa} {x[0]} bytes, {wb} {y[0]} bytes", case, wa,
                                f"frame{i}", other=wb))
            break
    return out

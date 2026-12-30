"""Sender / receiver comparison."""

from __future__ import annotations

import struct
from dataclasses import replace

from pmdfuzz import proto as P
from pmdfuzz.abi import Abi
from pmdfuzz.model import Case, MbufMeta, Pkt, PortCfg, Seg, TxSpec
from pmdfuzz.oracle import compare_rx_pair, compare_tx_rx
from pmdfuzz.oracle import wire as W
from test_oracle_stubs import RxSeg, rx_result, snap_of, tx_result
from test_oracle_wire import eth, flags, ipv4, port, tcp, tcp_meta

ABI = Abi()
TAG_KEY = 0x0123456789ABCDEF
MRX = ABI.mbuf_rx


def tagged(frame: bytes, case_id: int, seq: int, tag_off: int | None) -> bytes:
    """A frame as the worker sends it: the tag patched at ``tag_off``."""
    if tag_off is None:
        return frame
    return frame[:tag_off] + P.encode_tag(TAG_KEY, case_id, seq) + frame[tag_off + P.TAG_LEN:]


def simple_case(case_id: int = 1, payload: bytes = b"A" * 40, cfg: PortCfg | None = None,
                segs: int = 1, **meta_kw) -> Case:
    l4 = tcp(payload)
    data = eth() + ipv4(6, len(l4)) + l4
    meta = tcp_meta(**meta_kw)
    if segs == 1:
        parts = (Seg(data),)
    else:
        parts = (Seg(data[:60]), Seg(data[60:]))
    return Case(case_id=case_id, cfg=cfg or PortCfg(), name="simple",
                pkts=(Pkt(segs=parts, meta=meta, tag_off=54),))


def wire(case: Case) -> list:
    pred = W.predict_wire_ex(case.pkts[0], case.cfg)
    assert pred is not None
    return pred.frames


def run(case: Case, snaps: list, tx=None, caps: dict | None = None) -> list:
    tx = tx if tx is not None else tx_result(case.case_id, case.n_copies, worker="A")
    rx = {"B": rx_result(case.case_id, snaps, worker="B")}
    return compare_tx_rx(case, tx, rx, caps or {})


def kinds(findings) -> list:
    return sorted(f.kind for f in findings)


def snap(frame: bytes, case_id: int = 1, seq: int = 0, tag_off: int | None = 54, **kw):
    return snap_of(frame, tag_case=case_id if tag_off is not None else 0,
                   tag_seq=seq, tag_off=tag_off, **kw)


# ---- matching --------------------------------------------------------------

def test_matching_frame_gives_no_findings():
    case = simple_case()
    frames = wire(case)
    findings = run(case, [snap(tagged(frames[0].data, 1, 0, 54))])
    assert findings == []


def test_tag_bytes_are_not_compared():
    case = simple_case()
    frame = wire(case)[0].data
    other = frame[:54] + b"\xff" * P.TAG_LEN + frame[54 + P.TAG_LEN:]
    assert run(case, [snap(other)]) == []
    # the frame the sender actually put on the wire has a real tag there
    assert run(case, [snap(tagged(frame, 1, 0, 54))]) == []


def test_payload_mismatch_points_at_the_first_difference():
    case = simple_case()
    frame = bytearray(tagged(wire(case)[0].data, 1, 0, 54))
    frame[70] ^= 0xFF
    findings = run(case, [snap(bytes(frame))])
    assert kinds(findings) == ["rx_payload_mismatch"]
    f = findings[0]
    assert f.worker == "B" and f.case_id == 1 and f.severity == "warn"
    assert f.evidence["offset"] == 70 and "offset 70" in f.detail


def test_length_mismatch_is_reported_as_missing_and_unexpected():
    case = simple_case()
    frame = tagged(wire(case)[0].data, 1, 0, 54)
    findings = run(case, [snap(frame[:-10])])
    assert kinds(findings) == ["rx_missing_frame", "rx_unexpected_frame"]


def test_missing_and_unexpected_frames():
    case = simple_case()
    frame = tagged(wire(case)[0].data, 1, 0, 54)
    assert kinds(run(case, [])) == ["rx_missing_frame"]
    assert kinds(run(case, [snap(frame), snap(frame)])) == ["rx_unexpected_frame"]


def test_tag_presence_is_checked():
    case = simple_case()
    frame = tagged(wire(case)[0].data, 1, 0, 54)
    findings = run(case, [snap(frame, tag_off=None)])
    assert kinds(findings) == ["rx_tag_presence"]


def test_short_frame_padded_by_the_mac_is_accepted():
    l4 = tcp(b"")                                   # 54 bytes on the wire, no room for a tag
    data = eth() + ipv4(6, len(l4)) + l4
    case = Case(case_id=1, pkts=(Pkt(segs=(Seg(data),), meta=tcp_meta()),))
    frame = wire(case)[0].data
    assert len(frame) == 54
    padded = frame + b"\x00" * (W.MIN_FRAME - len(frame))
    assert run(case, [snap(padded, tag_off=None)]) == []
    # a pad byte that is not zero is still padding
    assert run(case, [snap(frame + b"\xa5" * (W.MIN_FRAME - len(frame)), tag_off=None)]) == []
    # but more than the minimum is not
    assert kinds(run(case, [snap(frame + b"\x00" * 20, tag_off=None)])) == [
        "rx_missing_frame", "rx_unexpected_frame"]


def test_frames_are_matched_by_content_even_when_reordered():
    case = simple_case()
    case = replace(case, tx=TxSpec(cycles=1))
    case = replace(case, pkts=(case.pkts[0].with_(repeat=2),))
    frames = wire(case)
    a = tagged(frames[0].data, 1, 0, 54)
    b = tagged(frames[0].data, 1, 1, 54)
    assert run(case, [snap(b, seq=1), snap(a, seq=0)]) == []


def test_hash_is_used_when_the_payload_was_not_captured():
    case = simple_case()                            # no tag: the hash can be compared
    case = replace(case, pkts=(case.pkts[0].with_(tag_off=None),))
    frame = wire(case)[0].data
    good = snap(frame, tag_off=None, capture=False)
    assert run(case, [good]) == []
    bad = replace(good, payload_hash=1234)
    assert kinds(run(case, [bad])) == ["rx_missing_frame", "rx_unexpected_frame"]
    # with a tag in the frame only the length can be checked
    tagged_case = simple_case()
    any_hash = snap(tagged(wire(tagged_case)[0].data, 1, 0, 54), capture=False)
    assert run(tagged_case, [replace(any_hash, payload_hash=1)]) == []


# ---- TSO -------------------------------------------------------------------

def tso_case(case_id: int = 1, payload: bytes = b"A" * 100, segsz: int = 40) -> Case:
    l4 = tcp(payload)
    data = eth() + ipv4(6, len(l4)) + l4
    meta = tcp_meta(ol_flags=flags("TX_IPV4", "TX_IP_CKSUM", "TX_TCP_CKSUM", "TX_TCP_SEG"),
                    tso_segsz=segsz)
    return Case(case_id=case_id, cfg=port("IPV4_CKSUM", "TCP_CKSUM", "TCP_TSO"),
                pkts=(Pkt(segs=(Seg(data),), meta=meta, tag_off=54),))


def test_tso_segments_are_matched_in_order():
    case = tso_case()
    frames = wire(case)
    assert len(frames) == 3
    snaps = [snap(tagged(frames[0].data, 1, 0, 54), tag_off=54),
             snap(frames[1].data, tag_off=None),
             snap(frames[2].data, tag_off=None)]
    assert run(case, snaps) == []


def test_tso_missing_segment():
    case = tso_case()
    frames = wire(case)
    snaps = [snap(tagged(frames[0].data, 1, 0, 54)),
             snap(frames[1].data, tag_off=None)]
    findings = run(case, snaps)
    assert kinds(findings) == ["rx_missing_frame"]
    assert findings[0].evidence["missing"] == 1


def test_tso_free_fields_are_not_compared():
    case = tso_case()
    frames = wire(case)
    changed = bytearray(frames[1].data)
    changed[18:20] = b"\xbe\xef"                     # IP id
    changed[47] = 0x18                              # PSH set on a middle segment
    snaps = [snap(tagged(frames[0].data, 1, 0, 54)),
             snap(bytes(changed), tag_off=None),
             snap(frames[2].data, tag_off=None)]
    assert run(case, snaps) == []


# ---- VLAN ------------------------------------------------------------------

def vlan_case(rx_strip: bool) -> Case:
    case = simple_case(cfg=PortCfg(tx_offloads=ABI.mask("tx_offload", ["VLAN_INSERT"]),
                                   rx_offloads=ABI.mask("rx_offload", ["VLAN_STRIP"])
                                   if rx_strip else 0),
                       ol_flags=flags("TX_VLAN"), vlan_tci=0x2064)
    return case


def test_vlan_tag_stays_when_the_port_does_not_strip():
    case = vlan_case(False)
    frame = wire(case)[0].data
    assert frame[12:16] == struct.pack(">HH", 0x8100, 0x2064)
    assert run(case, [snap(tagged(frame, 1, 0, 58), tag_off=58)]) == []


def test_vlan_tag_is_removed_when_the_port_strips():
    case = vlan_case(True)
    frame = wire(case)[0].data
    stripped = W.strip_tags(frame, 1)
    s = snap(tagged(stripped, 1, 0, 54), tag_off=54,
             meta=MbufMeta(ol_flags=MRX["RX_VLAN"] | MRX["RX_VLAN_STRIPPED"], vlan_tci=0x2064))
    assert run(case, [s]) == []


def test_stripped_vlan_must_be_reported_in_the_mbuf():
    case = vlan_case(True)
    frame = W.strip_tags(wire(case)[0].data, 1)
    findings = run(case, [snap(tagged(frame, 1, 0, 54))])
    assert kinds(findings) == ["rx_vlan_flag_missing"]


def test_port_that_does_not_strip_is_reported():
    case = vlan_case(True)
    frame = wire(case)[0].data                  # still carries the tag
    findings = run(case, [snap(tagged(frame, 1, 0, 58), tag_off=58)])
    assert kinds(findings) == ["rx_vlan_not_stripped"]


def test_rx_flag_without_the_port_offload():
    case = simple_case()
    frame = tagged(wire(case)[0].data, 1, 0, 54)
    s = snap(frame, meta=MbufMeta(ol_flags=MRX["RX_LRO"]))
    findings = run(case, [s])
    assert kinds(findings) == ["rx_meta_flag"]
    assert findings[0].severity == "warn"
    # with the offload enabled the flag is fine
    case = simple_case(cfg=PortCfg(rx_offloads=ABI.mask("rx_offload", ["TCP_LRO"])))
    s = snap(frame, meta=MbufMeta(ol_flags=MRX["RX_LRO"]))
    findings = run(case, [s])
    assert kinds(findings) == ["rx_lro_unmodelled"]


# ---- mbuf metadata ---------------------------------------------------------

def test_pkt_len_must_equal_the_segments():
    case = simple_case()
    frame = tagged(wire(case)[0].data, 1, 0, 54)
    s = snap(frame)
    s.meta = replace(s.meta, pkt_len=s.meta.pkt_len + 4)
    findings = run(case, [s])
    assert kinds(findings) == ["rx_meta_pkt_len"] and findings[0].severity == "error"


def test_nb_segs_must_equal_the_chain():
    case = simple_case()
    frame = tagged(wire(case)[0].data, 1, 0, 54)
    s = snap(frame)
    s.meta = replace(s.meta, nb_segs=2)
    assert kinds(run(case, [s])) == ["rx_meta_nb_segs"]


def test_segment_must_fit_in_its_buffer():
    case = simple_case()
    frame = tagged(wire(case)[0].data, 1, 0, 54)
    s = snap(frame, segs=[RxSeg(2000, len(frame), 2048)])
    assert kinds(run(case, [s])) == ["rx_meta_oob"]


def test_metadata_problems_are_reported_once_per_receiver():
    case = simple_case()
    case = replace(case, pkts=(case.pkts[0].with_(repeat=3),))    # three frames expected
    frame = tagged(wire(case)[0].data, 1, 0, 54)
    snaps = []
    for _ in range(3):
        s = snap(frame)
        s.meta = replace(s.meta, pkt_len=1, nb_segs=7)
        snaps.append(s)
    assert kinds(run(case, snaps)) == ["rx_meta_nb_segs", "rx_meta_pkt_len"]
    # a duplicate of a frame that was already seen is an extra frame
    assert kinds(run(case, snaps + [snap(frame)])) == [
        "rx_meta_nb_segs", "rx_meta_pkt_len", "rx_unexpected_frame"]


# ---- what is not compared --------------------------------------------------

def test_unpredictable_wire_is_only_informational():
    case = simple_case(ol_flags=flags("TX_IPV4", "TX_IP_CKSUM"))     # port lacks IPV4_CKSUM
    findings = run(case, [snap(b"\x00" * 60)])
    assert kinds(findings) == ["rx_unmodelled"] and findings[0].severity == "info"


def test_deliberate_contract_violation_downgrades_differences():
    # two segments without MULTI_SEGS on the port: the wire is still predictable
    case = simple_case(segs=2)
    frame = bytearray(tagged(wire(case)[0].data, 1, 0, 54))
    frame[70] ^= 0xFF
    findings = run(case, [snap(bytes(frame))])
    assert kinds(findings) == ["rx_payload_mismatch"]
    assert findings[0].severity == "info"


def test_lro_port_is_not_compared():
    case = simple_case(cfg=PortCfg(rx_offloads=ABI.mask("rx_offload", ["TCP_LRO"])))
    frame = tagged(wire(case)[0].data, 1, 0, 54)
    assert kinds(run(case, [snap(frame)])) == ["rx_lro_unmodelled"]


def test_only_accepted_packets_are_expected():
    case = simple_case()
    case = replace(case, pkts=(case.pkts[0].with_(repeat=3),))
    frame = tagged(wire(case)[0].data, 1, 0, 54)
    # the PMD accepted two of the three copies
    tx = tx_result(case.case_id, 2, worker="A", tx_not_sent=1)
    assert run(case, [snap(frame, seq=0), snap(frame, seq=1)], tx=tx) == []
    assert kinds(run(case, [snap(frame, seq=0)], tx=tx)) == ["rx_missing_frame"]


def test_loopback_uses_the_sender_result_as_receiver():
    case = simple_case()
    frame = bytearray(tagged(wire(case)[0].data, 1, 0, 54))
    frame[70] ^= 0xFF
    tx = tx_result(case.case_id, 1, worker="A", rx=[snap(bytes(frame))], rx_count=1)
    findings = compare_tx_rx(case, tx, {}, {})
    assert kinds(findings) == ["rx_payload_mismatch"] and findings[0].worker == "A"


def test_receiver_without_result_is_skipped():
    case = simple_case()
    tx = tx_result(case.case_id, 1, worker="A")
    assert compare_tx_rx(case, tx, {"B": None}, {}) == []


# ---- receiver against receiver ---------------------------------------------

def test_receivers_that_agree():
    case = simple_case()
    frame = tagged(wire(case)[0].data, 1, 0, 54)
    a = rx_result(1, [snap(frame)], worker="B")
    b = rx_result(1, [snap(frame)], worker="C")
    assert compare_rx_pair(case, a, b) == []


def test_receivers_that_disagree():
    case = simple_case()
    frame = bytearray(tagged(wire(case)[0].data, 1, 0, 54))
    a = rx_result(1, [snap(bytes(frame))], worker="B")
    frame[70] ^= 0xFF
    b = rx_result(1, [snap(bytes(frame))], worker="C")
    findings = compare_rx_pair(case, a, b)
    assert kinds(findings) == ["rx_disagreement"]
    assert findings[0].worker == "B" and findings[0].evidence["other"] == "C"


def test_receivers_with_different_frame_counts():
    case = simple_case()
    frame = tagged(wire(case)[0].data, 1, 0, 54)
    a = rx_result(1, [snap(frame), snap(frame)], worker="B")
    b = rx_result(1, [snap(frame)], worker="C")
    assert kinds(compare_rx_pair(case, a, b)) == ["rx_disagreement"]
    assert compare_rx_pair(case, a, None) == []

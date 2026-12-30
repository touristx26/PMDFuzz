"""RX mbuf shapes."""

from __future__ import annotations

from dataclasses import replace

from pmdfuzz.abi import Abi
from pmdfuzz.feedback import ShapeTracker, shape_of
from pmdfuzz.model import MbufMeta
from test_oracle_stubs import RxSeg, snap_of

ABI = Abi()
MRX = ABI.mbuf_rx


def test_shape_of_a_plain_frame():
    snap = snap_of(b"\x00" * 100, meta=MbufMeta(l2_len=14, l3_len=20, l4_len=20))
    shape = shape_of(snap, ABI)
    flags, segs, l2, l3, l4, pkt_len, vlan = shape
    assert flags == ()
    assert (segs, l2, l3, l4, pkt_len, vlan) == (0, 1, 1, 3, 3, False)
    # a frame without declared lengths is its own shape
    assert shape_of(snap_of(b"\x00" * 100), ABI)[2] == 0


def test_shape_separates_flags_and_lengths():
    a = snap_of(b"\x00" * 100)
    b = snap_of(b"\x00" * 100, meta=MbufMeta(ol_flags=MRX["RX_L4_CKSUM_GOOD"]))
    c = snap_of(b"\x00" * 100, meta=MbufMeta(ol_flags=MRX["RX_VLAN"], vlan_tci=100))
    d = snap_of(b"\x00" * 2000)
    shapes = {shape_of(s, ABI) for s in (a, b, c, d)}
    assert len(shapes) == 4
    assert shape_of(b, ABI)[0] == ("RX_L4_CKSUM_GOOD",)
    assert shape_of(c, ABI)[-1] is True


def test_shape_uses_the_segment_list_when_there_is_one():
    snap = snap_of(b"\x00" * 3000, segs=[RxSeg(128, 1500, 2048), RxSeg(128, 1500, 2048)])
    assert shape_of(snap, ABI)[1] == 1          # 2..4 segments
    many = snap_of(b"\x00" * 100, segs=[RxSeg(128, 10, 2048)] * 20)
    assert shape_of(many, ABI)[1] == 3          # 17..37 segments


def test_shape_falls_back_to_nb_segs():
    snap = snap_of(b"\x00" * 100, segs=[])
    snap.meta = replace(snap.meta, nb_segs=40)
    assert shape_of(snap, ABI)[1] == 4          # 38 or more


def test_tracker_reports_each_shape_once():
    tracker = ShapeTracker(ABI)
    a = snap_of(b"\x00" * 100)
    b = snap_of(b"\x00" * 100, meta=MbufMeta(ol_flags=MRX["RX_RSS_HASH"]))
    assert tracker.observe(a) is True
    assert tracker.observe(a) is False
    assert tracker.observe(b) is True
    assert len(tracker) == 2
    assert tracker.count(shape_of(a, ABI)) == 2
    assert tracker.count(shape_of(b, ABI)) == 1
    assert tracker.count(()) == 0
    assert set(tracker.shapes()) == {shape_of(a, ABI), shape_of(b, ABI)}


def test_tracker_works_without_an_abi():
    tracker = ShapeTracker()
    assert tracker.observe(snap_of(b"\x00" * 60)) is True

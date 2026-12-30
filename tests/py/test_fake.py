"""The fake agent itself: wire images, receive windows, delivery knobs."""

from __future__ import annotations

import contextlib
import struct

import pytest

from pmdfuzz import proto as P
from pmdfuzz.abi import dpdk_24_11 as abi24
from pmdfuzz.agent.client import OpenRequest, WorkerClient
from pmdfuzz.agent.fake import (FakeHost, default_cov, find_tag, parse_lengths,
                                wire_frames)
from pmdfuzz.model import Case, MbufMeta, Pkt, PortCfg, Seg, Truth, TxSpec, make_op

KEY = 0xFEEDFACECAFEBEEF
TX = abi24.MBUF_F_TX
RX = abi24.MBUF_F_RX
RX_OFF = abi24.ETH_RX_OFFLOAD


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _udp_frame(payload: bytes) -> bytes:
    udp_len = 8 + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len, 1, 0, 64, 17, 0,
                     b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
    ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
    return (b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
            + ip + struct.pack("!HHHH", 1000, 2000, udp_len, 0) + payload)


def _udp_pkt(payload: bytes = b"payload............", **kw) -> Pkt:
    return Pkt(segs=(Seg(_udp_frame(payload)),),
               meta=MbufMeta(l2_len=14, l3_len=20, l4_len=8), tag_off=42,
               truth=Truth(l2_len=14, l3_len=20, l4_len=8, eth_type=0x0800,
                           ip_proto=17, payload_off=42), **kw)


def _case(case_id: int, *pkts: Pkt, **kw) -> Case:
    return Case(case_id=case_id, pkts=tuple(pkts) or (_udp_pkt(),),
                flags=P.CASE_F_CAPTURE_FULL, **kw)


def _tcp_frame(payload: bytes, ipv6: bool = False) -> bytes:
    eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01"
    tcp = struct.pack("!HHIIBBHHH", 1000, 2000, 100, 0, 0x50, 0x02, 65535, 0, 0)
    if ipv6:
        ip = struct.pack("!IHBB", 0x60000000, len(tcp) + len(payload), 6, 64)
        ip += b"\x20\x01" + b"\x00" * 14 + b"\x20\x01" + b"\x00" * 14
        return eth + b"\x86\xdd" + ip + tcp + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(payload), 0x1234,
                     0, 64, 6, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
    ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
    return eth + b"\x08\x00" + ip + tcp + payload


@contextlib.contextmanager
def _pair(ports=("A0", "B0"), wire_groups=None, **knobs):
    host = FakeHost(list(ports), wire_groups=wire_groups, seed=3, **knobs)
    host.start()
    a = WorkerClient(host.addr, host.port, OpenRequest(port_bdf=ports[0]), ports[0],
                     timeout=5.0)
    b = WorkerClient(host.addr, host.port, OpenRequest(port_bdf=ports[1]), ports[1],
                     timeout=5.0)
    a.connect()
    b.connect()
    a.hello(KEY)
    b.hello(KEY)
    try:
        yield host, a, b
    finally:
        a.close()
        b.close()
        host.stop()


def _send_get(sender: WorkerClient, receiver: WorkerClient, case: Case, expect: int = 1,
              timeout_us: int = 300000):
    """Arm the receiver first, then send; return (tx result, rx result)."""
    receiver.send_batch([case.for_role(P.Role.RX, expect_pkts=expect,
                                       timeout_us=timeout_us)])
    sender.send_batch([case])
    tx = sender.collect_batch(1, 5.0).results[0]
    rx = receiver.collect_batch(1, 5.0).results[0]
    return tx, rx


# ---- pure helpers -----------------------------------------------------------

def test_wire_frames_patch_the_tag():
    data = bytes(range(64))
    out = wire_frames(Pkt(segs=(Seg(data),), tag_off=20), 77, 3, KEY)
    assert len(out) == 1 and len(out[0]) == 64
    assert out[0][:20] == data[:20] and out[0][36:] == data[36:]
    assert find_tag(out[0], KEY) == (20, 77, 3)
    assert find_tag(out[0], KEY ^ 1) is None


def test_wire_frames_without_a_tag():
    data = bytes(range(64))
    assert wire_frames(Pkt(segs=(Seg(data),)), 1, 0, KEY) == [data]
    assert wire_frames(Pkt(segs=(Seg(data),), tag_off=60), 1, 0, KEY) == [data]


def test_wire_frames_insert_vlan_and_qinq():
    data = b"\xaa" * 12 + b"\x08\x00" + b"\x00" * 40
    vlan = Pkt(segs=(Seg(data),),
               meta=MbufMeta(ol_flags=TX["TX_VLAN"], vlan_tci=0x0123))
    out = wire_frames(vlan, 1, 0, KEY)[0]
    assert out[12:16] == struct.pack("!HH", 0x8100, 0x0123)
    assert out[16:18] == b"\x08\x00" and len(out) == len(data) + 4
    qinq = Pkt(segs=(Seg(data),),
               meta=MbufMeta(ol_flags=TX["TX_VLAN"] | TX["TX_QINQ"], vlan_tci=0x0123,
                             vlan_tci_outer=0x0456))
    out = wire_frames(qinq, 1, 0, KEY)[0]
    assert out[12:20] == struct.pack("!HHHH", 0x88A8, 0x0456, 0x8100, 0x0123)
    assert len(out) == len(data) + 8


def _tso_pkt(payload: bytes, ipv6: bool = False) -> Pkt:
    frame = _tcp_frame(payload, ipv6)
    flags = TX["TX_TCP_SEG"] | TX["TX_TCP_CKSUM"] | TX["TX_IP_CKSUM"]
    flags |= TX["TX_IPV6"] if ipv6 else TX["TX_IPV4"]
    return Pkt(segs=(Seg(frame),),
               meta=MbufMeta(ol_flags=flags, l2_len=14, l3_len=40 if ipv6 else 20,
                             l4_len=20, tso_segsz=1460))


def test_wire_frames_tso_ipv4():
    payload = bytes(i % 251 for i in range(3000))
    frames = wire_frames(_tso_pkt(payload), 5, 0, KEY)
    assert [len(f) for f in frames] == [1514, 1514, 134]
    assert b"".join(f[54:] for f in frames) == payload
    for i, frame in enumerate(frames):
        assert int.from_bytes(frame[16:18], "big") == 20 + 20 + len(frame) - 54
        assert int.from_bytes(frame[18:20], "big") == 0x1234 + i
        assert int.from_bytes(frame[38:42], "big") == 100 + i * 1460
    assert frames[0][47] & 0x08 and not frames[0][47] & 0x01
    assert frames[2][47] & 0x09 == 0x09


def test_wire_frames_tso_ipv6():
    payload = b"\x5a" * 2000
    frames = wire_frames(_tso_pkt(payload, ipv6=True), 5, 0, KEY)
    assert [len(f) for f in frames] == [14 + 40 + 20 + 1460, 14 + 40 + 20 + 540]
    assert int.from_bytes(frames[0][18:20], "big") == 20 + 1460
    assert int.from_bytes(frames[1][18:20], "big") == 20 + 540
    assert frames[1][14 + 40 + 13] & 0x01


def test_parse_lengths():
    frame = _udp_frame(b"x" * 10)
    assert parse_lengths(frame) == (14, 20, 8, 0x0800, 17)
    tagged = frame[:12] + struct.pack("!HH", 0x8100, 5) + frame[12:]
    assert parse_lengths(tagged) == (18, 20, 8, 0x0800, 17)
    v6 = _tcp_frame(b"", ipv6=True)
    assert parse_lengths(v6) == (14, 40, 20, 0x86DD, 6)
    assert parse_lengths(b"\x00" * 5) == (5, 0, 0, 0, 0)
    assert parse_lengths(b"\x00" * 14) == (14, 0, 0, 0, 0)


def test_default_cov_depends_on_the_case():
    a = default_cov(_case(1))
    b = default_cov(_case(1))
    c = default_cov(Case(case_id=1, pkts=(_udp_pkt(b"different bytes..."),)))
    assert a == b and a != c
    assert default_cov(Case(case_id=1, role=P.Role.RX))[-1] != a[-1]


# ---- through the protocol ---------------------------------------------------

def test_tagged_frame_arrives_with_metadata():
    with _pair() as (_host, a, b):
        case = _case(1)
        tx, rx = _send_get(a, b, case)
        assert tx.tx_sent == 1 and rx.rx_count == 1
        snap = rx.rx[0]
        assert snap.payload == wire_frames(case.pkts[0], 1, 0, KEY)[0]
        assert snap.meta.ol_flags == 0           # the receiving port has no offloads
        assert snap.meta.port == 1 and snap.meta.refcnt == 1
        assert snap.queue == 0


def test_untagged_frame_is_reported_unmatched():
    with _pair() as (_host, a, b):
        pkt = Pkt(segs=(Seg(_udp_frame(b"no tag here........")),),
                  meta=MbufMeta(l2_len=14, l3_len=20, l4_len=8))
        _tx, rx = _send_get(a, b, _case(2, pkt), timeout_us=100000)
        assert rx.rx_count == 1
        snap = rx.rx[0]
        assert not snap.tagged and snap.tag_case == 0
        assert not (snap.flags & P.RX_F_TAG_OK)


def test_repeat_and_cycles_multiply_packets():
    with _pair() as (_host, a, b):
        case = _case(3, _udp_pkt().with_(repeat=3), tx=TxSpec(cycles=2))
        tx, rx = _send_get(a, b, case, expect=6)
        assert tx.tx_sent == 6 and tx.tx_freed == 6 and rx.rx_count == 6
        assert all(s.tag_case == 3 for s in rx.rx)


def test_loss_duplication_and_reordering():
    pkts = tuple(_udp_pkt(b"pkt-%03d............" % i) for i in range(200))
    case = Case(case_id=500, pkts=pkts, flags=P.CASE_F_CAPTURE_FULL)
    window = Case(case_id=501, role=P.Role.RX, tag_lo=500, tag_hi=500,
                  timeout_us=500000, flags=P.CASE_F_CAPTURE_FULL)
    with _pair(loss=0.5) as (_host, a, b):
        b.send_batch([window])
        a.send_batch([case])
        a.collect_batch(1, 5.0)
        seqs = [s.tag_seq for s in b.collect_batch(1, 5.0).results[0].rx]
        assert 60 <= len(seqs) <= 140
        assert len(set(seqs)) == len(seqs)
    with _pair(dup=1.0) as (_host, a, b):
        b.send_batch([window])
        a.send_batch([case])
        a.collect_batch(1, 5.0)
        seqs = [s.tag_seq for s in b.collect_batch(1, 5.0).results[0].rx]
        assert len(seqs) == 400 and sorted(set(seqs)) == list(range(200))
    with _pair(reorder=1.0) as (_host, a, b):
        b.send_batch([window])
        a.send_batch([case])
        a.collect_batch(1, 5.0)
        seqs = [s.tag_seq for s in b.collect_batch(1, 5.0).results[0].rx]
        assert len(seqs) == 200 and seqs != sorted(seqs)
        assert sorted(seqs) == list(range(200))


def test_frames_are_dropped_without_a_window():
    with _pair(arm_grace=0.0) as (host, a, b):
        case = _case(4)
        a.send_batch([case])
        assert a.collect_batch(1, 5.0).results[0].tx_sent == 1
        b.send_batch([case.for_role(P.Role.RX, expect_pkts=1, timeout_us=50000)])
        rx = b.collect_batch(1, 5.0).results[0]
        assert rx.rx_count == 0 and host.ports["B0"].dropped == 1


def test_arm_grace_delivers_to_a_late_window():
    with _pair(arm_grace=0.5) as (_host, a, b):
        case = _case(5)
        a.send_batch([case])
        a.collect_batch(1, 5.0)
        b.send_batch([case.for_role(P.Role.RX, expect_pkts=1, timeout_us=100000)])
        assert b.collect_batch(1, 5.0).results[0].rx_count == 1


def test_anomaly_callable():
    with _pair(anomaly=lambda case, worker: int(P.AnomalyCode.MBUF_LEAK)
               if case.case_id == 2 else None) as (_host, a, _b):
        a.send_batch([_case(1), _case(2)])
        first, second = a.collect_batch(2, 5.0).results
        assert not first.has_anomaly
        assert second.status == P.Status.ANOMALY
        assert second.anomalies[0].code == P.AnomalyCode.MBUF_LEAK


def test_custom_coverage_callable():
    with _pair(cov=lambda case: [case.case_id % 64]) as (_host, a, _b):
        a.send_batch([_case(1), _case(2), _case(3)])
        results = a.collect_batch(3, 5.0).results
        assert [r.cov for r in results] == [[1], [2], [3]]


def test_loop_group_delivers_to_the_sender():
    host = FakeHost(["A0"], seed=1)
    host.start()
    a = WorkerClient(host.addr, host.port, OpenRequest(port_bdf="A0"), "A0", timeout=5.0)
    try:
        a.connect()
        a.hello(KEY)
        a.send_batch([_case(6).for_role(P.Role.TX_RX, expect_pkts=1, timeout_us=200000)])
        result = a.collect_batch(1, 5.0).results[0]
        assert result.tx_sent == 1 and result.rx_count == 1
        assert result.rx[0].tag_case == 6
    finally:
        a.close()
        host.stop()


def test_wire_groups_are_isolated():
    with _pair(wire_groups=[["A0"], ["B0"]]) as (_host, a, b):
        _tx, rx = _send_get(a, b, _case(7), timeout_us=50000)
        assert rx.rx_count == 0


def test_echo_can_swap_mac_addresses():
    with _pair() as (_host, a, b):
        case = _case(8).with_(flags=P.CASE_F_CAPTURE_FULL | P.CASE_F_ECHO_SWAP_MAC)
        b.send_batch([case.for_role(P.Role.ECHO, expect_pkts=1, timeout_us=200000)])
        a.send_batch([case.for_role(P.Role.TX_RX, expect_pkts=1, timeout_us=200000)])
        out_a = a.collect_batch(1, 5.0).results[0]
        out_b = b.collect_batch(1, 5.0).results[0]
        assert out_b.rx_count == 1 and out_b.tx_sent == 1
        assert out_a.rx_count == 1
        original = wire_frames(case.pkts[0], 8, 0, KEY)[0]
        echoed = out_a.rx[0].payload
        assert echoed[:6] == original[6:12] and echoed[6:12] == original[:6]
        assert echoed[12:] == original[12:]


def test_receive_offloads_shape_the_snapshot():
    with _pair() as (host, a, b):
        rx_offloads = (RX_OFF["VLAN_STRIP"] | RX_OFF["IPV4_CKSUM"] | RX_OFF["UDP_CKSUM"]
                       | RX_OFF["RSS_HASH"])
        pkt = _udp_pkt().with_(meta=MbufMeta(
            ol_flags=TX["TX_VLAN"], vlan_tci=0x0123, l2_len=14, l3_len=20, l4_len=8))
        # every case carries the port configuration it wants, for both ends
        case = _case(9, pkt).with_(cfg=PortCfg(rx_offloads=rx_offloads))
        _tx, rx = _send_get(a, b, case)
        snap = rx.rx[0]
        flags = snap.meta.ol_flags
        assert flags & RX["RX_VLAN"] and flags & RX["RX_VLAN_STRIPPED"]
        assert flags & RX["RX_IP_CKSUM_GOOD"] and flags & RX["RX_L4_CKSUM_GOOD"]
        assert flags & RX["RX_RSS_HASH"] and snap.meta.rss != 0
        assert snap.meta.vlan_tci == 0x0123
        sent = wire_frames(case.pkts[0], 9, 0, KEY)[0]
        assert snap.payload == sent[:12] + sent[16:]      # the inserted tag was stripped
        assert snap.tag_off == 42


def test_large_frame_becomes_several_segments():
    with _pair() as (_host, a, b):
        pkt = _udp_pkt(b"x" * 4000)
        _tx, rx = _send_get(a, b, _case(10, pkt))
        snap = rx.rx[0]
        assert snap.meta.nb_segs == 3 and len(snap.segs) == 3
        assert [s.data_len for s in snap.segs] == [1920, 1920, snap.payload_len - 3840]
        assert snap.meta.data_len == 1920
        assert sum(s.data_len for s in snap.segs) == snap.meta.pkt_len == snap.payload_len


def test_reconfigured_flag_follows_config_changes():
    with _pair() as (_host, a, _b):
        a.send_batch([_case(11), _case(12), _case(13).with_(cfg=PortCfg(mtu=9000))])
        first, second, third = a.collect_batch(3, 5.0).results
        assert first.flags & P.RES_F_RECONFIGURED
        assert not second.flags & P.RES_F_RECONFIGURED
        assert third.flags & P.RES_F_RECONFIGURED


def test_op_results():
    with _pair() as (_host, a, _b):
        ops = (make_op("FLOW_CREATE", b"\x00" * 16), make_op("MTU_SET", 100),
               make_op("READ_CLOCK"), make_op("NOP"))
        a.send_batch([Case(case_id=14, ops=ops)])
        result = a.collect_batch(1, 5.0).results[0]
        assert [o.opcode for o in result.ops] == [P.Opcode.FLOW_CREATE, P.Opcode.MTU_SET,
                                                   P.Opcode.READ_CLOCK, P.Opcode.NOP]
        assert result.ops[0].status == 0 and len(result.ops[0].data) == 8
        assert result.ops[1].status == 22
        assert result.ops[2].status == 0 and len(result.ops[2].data) == 8
        assert result.ops[3].data == b""


def test_builder_rejects_a_tag_that_does_not_fit():
    with _pair() as (host, a, b):
        pkt = Pkt(segs=(Seg(_udp_frame(b"short")),),
                  meta=MbufMeta(l2_len=14, l3_len=20, l4_len=8), tag_off=60)
        tx, rx = _send_get(a, b, _case(15, pkt), timeout_us=50000)
        assert tx.status == P.Status.BUILDER_REJECTED and tx.tx_sent == 0
        assert tx.anomalies[0].code == P.AnomalyCode.BUILD_REJECTED
        assert rx.rx_count == 0
        assert host.errors == []


def test_unknown_wire_group_port():
    with pytest.raises(ValueError):
        FakeHost(["A0"], wire_groups=[["A0", "nope"]])
    with pytest.raises(ValueError):
        FakeHost([])


def test_connection_threads_record_no_errors():
    with _pair() as (host, a, b):
        _send_get(a, b, _case(16))
    assert host.errors == []

"""Tests for the foundation: protocol codec, case model, offload rules.

The header-sync tests parse proto/fuzzproto.h so that a change on either side
of the wire format fails here instead of on a test host.
"""

from __future__ import annotations

import json
import os
import re

import pytest

from pmdfuzz import proto as P, wire
from pmdfuzz.abi import Abi
from pmdfuzz.model import (Case, DynField, HwDesc, MbufMeta, Op, Pkt, PortCfg, Seg,
                           Truth, TxSpec, check_tx, make_op, offload, serialize)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HEADER = os.path.join(ROOT, "proto", "fuzzproto.h")


@pytest.fixture(scope="module")
def header_text() -> str:
    with open(HEADER, encoding="utf-8") as fh:
        return fh.read()


def _header_enums(text: str) -> dict:
    out = {}
    for m in re.finditer(r"enum\s+(\w+)\s*\{(.*?)\};", text, re.S):
        body = re.sub(r"/\*.*?\*/", "", m.group(2), flags=re.S)
        body = re.sub(r"//[^\n]*", "", body)
        value = 0
        for item in body.split(","):
            item = item.strip()
            if not item:
                continue
            if "=" in item:
                name, raw = item.split("=", 1)
                value = int(raw.strip(), 0)
            else:
                name = item
            out.setdefault(m.group(1), {})[name.strip()] = value
            value += 1
    return out


# ---- header sync ------------------------------------------------------------

def test_struct_sizes_match_header(header_text):
    want = {m.group(1): int(m.group(2))
            for m in re.finditer(r"FZ_ASSERT_SIZE\((\w+),\s*(\d+)\)", header_text)}
    assert want, "no FZ_ASSERT_SIZE lines found in the header"
    assert set(P.STRUCTS) == set(want)
    for name, size in want.items():
        assert P.STRUCTS[name].size == size, f"{name}: header {size}, python {P.STRUCTS[name].size}"


def test_enum_values_match_header(header_text):
    enums = _header_enums(header_text)
    mapping = {
        "fz_msg_type": P.MsgType, "fz_role": P.Role, "fz_topology": P.Topology,
        "fz_seg_kind": P.SegKind, "fz_hw_kind": P.HwKind, "fz_status": P.Status,
        "fz_anomaly_code": P.AnomalyCode, "fz_severity": P.Severity,
        "fz_event_code": P.EventCode, "fz_opcode": P.Opcode,
        "fz_recover_level": P.RecoverLevel,
    }
    for enum_name, cls in mapping.items():
        for c_name, value in enums[enum_name].items():
            short = c_name.split("_", 2)[2]
            assert hasattr(cls, short), f"{enum_name}.{c_name} missing in python"
            assert int(getattr(cls, short)) == value, f"{enum_name}.{c_name}"


def test_defines_match_header(header_text):
    checked = 0
    for m in re.finditer(r"#define\s+FZ_([A-Z0-9_]+)\s+(0x[0-9A-Fa-f]+|\d+)u?\b", header_text):
        name, value = m.group(1), int(m.group(2), 0)
        if hasattr(P, name):
            assert getattr(P, name) == value, name
            checked += 1
    assert checked > 30


def test_flag_bits_match_header(header_text):
    """The FZ_*_F_* bit defines are mirrored in python without the FZ_ prefix."""
    for m in re.finditer(r"#define\s+FZ_((?:OPEN|HELLO|BUILD|WF|CFG|ADV|CASE|TX|PKT|RES|RX|HW)_F_[A-Z0-9_]+)\s+(0x[0-9A-Fa-f]+|\d+)u?\b",
                         header_text):
        name, value = m.group(1), int(m.group(2), 0)
        assert getattr(P, name) == value, name


# ---- message round trips ----------------------------------------------------

def test_frame_round_trip():
    blob = P.pack_frame(P.MsgType.PING, 7) + P.pack_frame(P.MsgType.HOST_INFO, 0, b"{}")
    assert list(P.iter_frames(blob)) == [(P.MsgType.PING, 7, b""), (P.MsgType.HOST_INFO, 0, b"{}")]
    with pytest.raises(P.ProtoError):
        list(P.iter_frames(blob[:-1]))
    with pytest.raises(P.ProtoError):
        P.unpack_frame_header(b"\x00" * 16)


def test_open_hello_recover_round_trip():
    req = P.decode_open_req(P.encode_open_req(
        flags=3, watchdog_ms=30000, lcore=2, mempool_mbufs=8192,
        port_bdf="0000:3b:00.0", build_id="asan", eal_extra="model=sp620"))
    assert (req.flags, req.watchdog_ms, req.lcore, req.port_bdf, req.build_id,
            req.eal_extra) == (3, 30000, 2, "0000:3b:00.0", "asan", "model=sp620")
    ack = P.decode_open_ack(P.encode_open_ack(0, 7, 3, 1234, "ok"))
    assert (ack.status, ack.session_id, ack.epoch, ack.worker_pid, ack.message) == (0, 7, 3, 1234, "ok")
    assert P.decode_hello(P.encode_hello(1, 0x1234)) == (1, 0x1234)
    assert P.decode_recover_req(P.encode_recover_req("0000:3b:00.0", 2, 5)) == ("0000:3b:00.0", 2, 5)
    assert P.decode_recover_ack(P.encode_recover_ack(0, 2, "flr done")) == (0, 2, "flr done")


def test_pci_list_round_trip():
    dev = P.PciDev(bdf=b"0000:3b:00.0", vendor_id=0x19E5, device_id=0x0222,
                   subsystem_vendor_id=0, subsystem_device_id=0, numa_node=0,
                   is_huawei=1, dpdk_bound=1, has_netdev=0, driver=b"vfio-pci",
                   netdev=b"", mac=bytes(6), link_up=1, pad0=0, speed_mbps=25000,
                   iommu_group=b"42", reserved=bytes(8))
    (back,) = P.decode_pci_list(P.encode_pci_list([dev]))
    assert (back.bdf, back.driver, back.vendor_id, back.iommu_group) == \
        ("0000:3b:00.0", "vfio-pci", 0x19E5, "42")
    with pytest.raises(P.ProtoError):
        P.decode_pci_list(b"\x00" * 10)


def test_configure_ack_round_trip():
    cfg = wire.cfg_to_wire(PortCfg(mtu=9000, tx_offloads=0x1234))
    ack, xstats = P.decode_configure_ack(P.encode_configure_ack(
        0, 0, 1, 0, cfg, "ok", ["rx_q0_errors", "tx_q0_errors"]))
    assert (ack.status, ack.reconfigured, ack.message) == (0, 1, "ok")
    assert (ack.applied.mtu, ack.applied.tx_offloads) == (9000, 0x1234)
    assert xstats == ["rx_q0_errors", "tx_q0_errors"]


def test_event_and_batch_done():
    ev, text = P.decode_event(P.encode_event(P.EventCode.WORKER_CRASH, 2, 99, "signal=11"))
    assert (ev.code, ev.epoch, ev.case_id, text) == (P.EventCode.WORKER_CRASH, 2, 99, "signal=11")
    done = P.decode_batch_done(P.encode_batch_done(5, 2, 100))
    assert (done.n_cases, done.n_anomalies, done.first_case_id) == (5, 2, 100)


def test_tag_and_hash():
    raw = P.encode_tag(0x0123456789ABCDEF, 4242, 7)
    assert P.decode_tag(raw, 0x0123456789ABCDEF) == (4242, 7)
    assert P.decode_tag(raw, 0x1111111111111111) is None
    assert P.fnv1a32(b"") == 0x811C9DC5
    assert P.fnv1a32(b"a") == 0xE40C292C


def test_result_round_trip():
    hdr = P.CaseResultWire(1, P.Status.OK, 0, 10, 1, 0, 1, 0, 1, 1, 1, 1, 1, 0, 0, 0)
    ops = [(P.OpResultWire(P.Opcode.MTU_SET, 0, 2), b"\x01\x02")]
    anoms = [(P.AnomalyWire(P.AnomalyCode.CANARY, P.Severity.ERROR, 3), b"abc")]
    snap = P.RxSnapWire(wire.meta_to_wire(MbufMeta(ol_flags=1 << 55)), 1, 2, 3, 4, 5, 1, 6, 0, 0, (0, 0))
    rx = [(snap, [P.RxSegWire(128, 4, 2048, 0)], b"wxyz")]
    blob = P.encode_case_result(hdr, ops, anoms, [P.XstatDeltaWire(2, 0, -1)], [9], rx)
    out = P.decode_case_result(blob)
    assert out["hdr"] == hdr
    assert out["ops"][0][1] == b"\x01\x02"
    assert out["anomalies"][0][1] == "abc"
    assert out["xstats"][0].delta == -1 and out["cov"] == [9]
    assert out["rx"][0][2] == b"wxyz" and out["rx"][0][1][0].data_off == 128


# ---- case model ---------------------------------------------------------------

def _tso_case() -> Case:
    abi = Abi()
    flags = abi.mask("mbuf_tx", ["TX_IPV4", "TX_IP_CKSUM", "TX_TCP_CKSUM", "TX_TCP_SEG"])
    meta = MbufMeta(ol_flags=flags, l2_len=14, l3_len=20, l4_len=20, tso_segsz=1460,
                    pkt_len=4000, nb_segs=9, dynfields=(DynField(88, 8, 0x1234),))
    pkt = Pkt(segs=(Seg(b"\x00" * 54), Seg(b"\xaa" * 1500, data_off=64), Seg(b"\xbb" * 1500)),
              meta=meta, tag_off=54, repeat=2,
              truth=Truth(l2_len=14, l3_len=20, l4_len=20, eth_type=0x0800, ip_proto=6,
                          payload_off=54))
    return Case(
        case_id=1234,
        cfg=PortCfg(tx_offloads=abi.mask("tx_offload", ["IPV4_CKSUM", "TCP_CKSUM", "TCP_TSO", "MULTI_SEGS"])),
        pkts=(pkt,), ops=(make_op("MTU_SET", 1500),), hw=(HwDesc(data=b"\x01" * 64),),
        tx=TxSpec(queue=1, cycles=3), name="tso", provenance={"seed": 1})


def test_wire_round_trip():
    case = _tso_case()
    back = wire.decode_batch(wire.encode_batch([case]))[0]
    # truth, name and provenance are console-side and stay off the wire
    expect = case.with_(name="", pkts=tuple(p.with_(truth=None) for p in case.pkts))
    assert back == expect


def test_json_round_trip(tmp_path):
    case = _tso_case()
    text = serialize.dumps(case)
    assert serialize.loads(text) == case
    path = tmp_path / "case.json"
    serialize.save(path, case)
    assert serialize.load(path) == case
    d = json.loads(text)
    assert d["pkts"][0]["mbuf"]["ol_flags"] == ["TX_TCP_SEG", "TX_TCP_CKSUM", "TX_IP_CKSUM", "TX_IPV4"]
    assert d["port"]["tx_offloads"] == ["IPV4_CKSUM", "TCP_CKSUM", "TCP_TSO", "MULTI_SEGS"]


def test_json_round_trip_keeps_unnamed_bits():
    base = _tso_case()
    case = base.with_(
        flags=0x100, hw_flags=0x4, tx=base.tx.with_(flags=0x8),
        cfg=base.cfg.with_(flags=0x4), tag_lo=5, tag_hi=None,
        pkts=tuple(p.with_(flags=0x80,
                           meta=p.meta.with_(ol_flags=p.meta.ol_flags | (1 << 63)))
                   for p in base.pkts))
    back = serialize.loads(serialize.dumps(case))
    assert back == case
    assert back.pkts[0].flags == 0x80 and back.flags == 0x100
    assert back.tag_lo == 5 and back.tag_hi is None
    assert back.pkts[0].meta.ol_flags & (1 << 63)


def test_wire_rejects_oversized_case():
    case = _tso_case().with_(pkts=tuple(_tso_case().pkts[0] for _ in range(P.MAX_PKTS + 1)))
    with pytest.raises(P.ProtoError):
        wire.encode_batch([case])


def test_for_role():
    case = _tso_case()
    rx = case.for_role(P.Role.RX, expect_pkts=4, timeout_us=500)
    assert rx.role == P.Role.RX and rx.pkts == () and rx.tag_lo == rx.tag_hi == case.case_id
    assert rx.expect_pkts == 4 and rx.timeout_us == 500
    inject = case.for_role(P.Role.INJECT)
    assert inject.pkts == () and len(inject.hw) == 1
    tx = case.for_role(P.Role.TX)
    assert tx.pkts == case.pkts and tx.tag_lo is None


# ---- offload rules ----------------------------------------------------------

def test_valid_tso_has_no_error_violations():
    case = _tso_case()
    v = check_tx(case.pkts[0], case.cfg)
    assert [x.code for x in v if x.severity == "error"] == []
    assert {x.code for x in v} == {"override_pkt_len", "override_nb_segs"}


def test_missing_port_offload_is_reported_per_rule():
    case = _tso_case()
    v = check_tx(case.pkts[0], case.cfg.with_(tx_offloads=0))
    codes = [x.code for x in v if x.severity == "error"]
    assert codes.count("port_offload_off") == 3      # IPV4_CKSUM, TCP_CKSUM, TCP_TSO
    assert "multi_seg_without_offload" in codes


def test_flag_contradictions():
    abi = Abi()
    cfg = PortCfg(tx_offloads=abi.mask("tx_offload", ["IPV4_CKSUM", "TCP_CKSUM", "TCP_TSO"]))
    truth = Truth(l2_len=14, l3_len=20, l4_len=20, eth_type=0x0800, ip_proto=6)
    pkt = Pkt(segs=(Seg(b"\x00" * 64),), truth=truth,
              meta=MbufMeta(ol_flags=abi.mask("mbuf_tx", ["TX_IPV4", "TX_IPV6", "TX_IP_CKSUM",
                                                          "TX_TCP_SEG", "TX_UDP_CKSUM"]),
                            l2_len=14, l3_len=20, l4_len=20))
    codes = {x.code for x in check_tx(pkt, cfg)}
    assert {"both_ip_versions", "tso_without_l4_cksum", "wrong_l4"} <= codes


def test_truth_mismatch_and_prep():
    abi = Abi()
    flags = abi.mask("mbuf_tx", ["TX_IPV4", "TX_IP_CKSUM"])
    cfg = PortCfg(tx_offloads=abi.mask("tx_offload", ["IPV4_CKSUM"]))
    pkt = Pkt(segs=(Seg(b"\x00" * 40),), meta=MbufMeta(ol_flags=flags, l2_len=18, l3_len=20),
              truth=Truth(l2_len=14, l3_len=20, eth_type=0x0800))
    assert {x.code for x in check_tx(pkt, cfg)} == {"l2_len_mismatch"}
    assert offload.prep_for(flags, abi) == {"zero_ip_cksum"}
    assert offload.port_offloads_for(flags, abi) == {"IPV4_CKSUM"}


def test_abi_names_and_masks():
    abi = Abi()
    assert abi.names("mbuf_tx", 0xD << 45) == ["TX_TUNNEL_IP"]
    assert abi.names("mbuf_tx", 3 << 52) == ["TX_UDP_CKSUM"]
    assert abi.names("mbuf_tx", 1 << 55) == ["TX_IPV4"]
    assert abi.names("tx_offload", 1 << 63) == ["bit63"]
    assert abi.mask("tx_offload", ["TCP_TSO", "MULTI_SEGS"]) == (1 << 5) | (1 << 15)
    with pytest.raises(KeyError):
        abi.mask("mbuf_tx", ["TX_NOPE"])


def test_abi_from_flag_table_overrides_static_values():
    abi = Abi.from_flag_table({"RTE_MBUF_F_TX_IPV4": 1 << 40,
                               "RTE_ETH_TX_OFFLOAD_TCP_TSO": 1 << 9,
                               "RTE_ETH_RX_OFFLOAD_SCATTER": 1 << 13,
                               "RTE_ETH_RSS_IPV4": 1 << 2,
                               "RTE_MBUF_F_RX_LRO": 1 << 16},
                              version="25.11")
    assert abi.source == "hello" and abi.version == "25.11"
    assert abi.mbuf_tx["TX_IPV4"] == 1 << 40
    assert abi.tx_offload["TCP_TSO"] == 1 << 9
    assert abi.rx_offload["SCATTER"] == 1 << 13
    assert abi.rss["IPV4"] == 1 << 2 and abi.mbuf_rx["RX_LRO"] == 1 << 16
    assert abi.mbuf_tx["TX_TCP_SEG"] == 1 << 50      # not reported: static value kept

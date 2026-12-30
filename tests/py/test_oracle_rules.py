"""Anomaly classification and the metadata a receiver should report."""

from __future__ import annotations

import struct
from dataclasses import replace

from pmdfuzz import proto as P
from pmdfuzz.abi import Abi
from pmdfuzz.model import Case, MbufMeta, Pkt, PortCfg, Seg
from pmdfuzz.oracle import (Finding, case_is_invalid, classify, crash_finding,
                            expected_rx_meta, findings_for_result, max_severity)
from pmdfuzz.oracle import rules
from test_oracle_stubs import Anomaly, CaseResult
from test_oracle_wire import eth, flags, ipv4, pkt, port, tcp, tcp_meta

A = P.AnomalyCode
S = P.Severity
ABI = Abi()
MRX = ABI.mbuf_rx

TABLE = {
    A.MBUF_LEAK: ("mbuf_leak", "error"),
    A.POOL_AUDIT: ("pool_corruption", "crit"),
    A.SANITY_TX: ("mbuf_sanity_tx", "info"),
    A.SANITY_RX: ("mbuf_sanity_rx", "error"),
    A.CANARY: ("buffer_overrun", "crit"),
    A.STRUCT_MODIFIED: ("mbuf_modified", "error"),
    A.QUEUE_OFF: ("queue_off", "warn"),
    A.LINK_DOWN: ("link_down", "error"),
    A.DEV_REMOVED: ("device_removed", "crit"),
    A.TX_TIMEOUT: ("tx_timeout", "error"),
    A.TX_REJECT: ("tx_reject", "warn"),
    A.OP_ERROR: ("op_error", "warn"),
    A.INTERNAL: ("agent_internal", "warn"),
}


def result(**kw) -> CaseResult:
    return CaseResult(case_id=7, worker="A", **kw)


def simple_case(**meta_kw) -> Case:
    l4 = tcp(b"A" * 40)
    data = eth() + ipv4(6, len(l4)) + l4
    return Case(case_id=7, pkts=(pkt(data, tcp_meta(**meta_kw), tag_off=54),))


# ---- classification --------------------------------------------------------

def test_every_anomaly_code_maps_to_a_finding():
    for code, (kind, severity) in TABLE.items():
        finding = classify(Anomaly(int(code), int(S.WARN), "something happened"),
                           result(), "A")
        assert finding is not None
        assert (finding.kind, finding.severity) == (kind, severity), code
        assert finding.case_id == 7 and finding.worker == "A"
        assert finding.evidence["code"] == int(code)


def test_codes_without_a_finding():
    assert classify(Anomaly(int(A.NONE), 0, ""), result(), "A") is None
    assert classify(Anomaly(int(A.BUILD_REJECTED), 0, "no tag room"), result(), "A") is None
    assert classify(Anomaly(99, 0, "from the future"), result(), "A") is None


def test_critical_agent_severity_wins():
    finding = classify(Anomaly(int(A.TX_REJECT), int(S.CRIT), "queue full"), result(), "A")
    assert finding is not None and finding.severity == "crit"


def test_xstat_with_a_counter_going_backwards():
    res = result(xstats=[("rx_q0_packets", -3)])
    finding = classify(Anomaly(int(A.XSTAT), int(S.WARN), "rx_q0_packets delta=-3"), res, "A")
    assert finding is not None
    assert (finding.kind, finding.severity) == ("counter_regression", "error")


def test_xstat_error_counter_vs_plain_counter():
    err = classify(Anomaly(int(A.XSTAT), int(S.WARN), "tx_q0_offload_errors delta=2"),
                   result(xstats=[("tx_q0_offload_errors", 2)]), "A")
    plain = classify(Anomaly(int(A.XSTAT), int(S.INFO), "rx_q0_packets delta=2"),
                     result(xstats=[("rx_q0_packets", 2)]), "A")
    assert err is not None and (err.kind, err.severity) == ("error_counter", "warn")
    assert plain is not None and (plain.kind, plain.severity) == ("xstat_change", "info")


def test_pmd_log_severity_follows_the_agent():
    err = classify(Anomaly(int(A.PMD_LOG), int(S.ERROR), "hinic3: bad l3_len"), result(), "A")
    warn = classify(Anomaly(int(A.PMD_LOG), int(S.WARN), "hinic3: retry"), result(), "A")
    assert err is not None and err.severity == "warn" and err.kind == "pmd_log"
    assert warn is not None and warn.severity == "info"


def test_signature_ignores_values_that_change_between_runs():
    a = classify(Anomaly(int(A.CANARY), int(S.ERROR),
                         "tailroom canary at 2040: expected a5 found 00"), result(), "A")
    b = classify(Anomaly(int(A.CANARY), int(S.ERROR),
                         "tailroom canary at 1088: expected a5 found 7f"), result(), "B")
    c = classify(Anomaly(int(A.CANARY), int(S.ERROR),
                         "headroom canary at 2040: expected a5 found 00"), result(), "A")
    assert a is not None and b is not None and c is not None
    assert a.signature == b.signature
    assert a.signature != c.signature
    assert "0x" not in a.signature and "2040" not in a.signature


def test_rejection_of_a_deliberately_invalid_case_is_informational():
    bad = simple_case(pkt_len=9999)                      # forced mbuf field
    good = simple_case()
    res = result(anomalies=[Anomaly(int(A.TX_REJECT), int(S.WARN), "offered 1 accepted 0")])
    assert classify(res.anomalies[0], res, "A", bad).severity == "info"
    assert classify(res.anomalies[0], res, "A", good).severity == "warn"
    assert classify(res.anomalies[0], res, "A").severity == "warn"      # no context


def test_findings_for_result_deduplicates_by_signature():
    res = result(anomalies=[
        Anomaly(int(A.CANARY), int(S.ERROR), "tailroom canary at 2040"),
        Anomaly(int(A.CANARY), int(S.ERROR), "tailroom canary at 1088"),
        Anomaly(int(A.MBUF_LEAK), int(S.ERROR), "3 mbufs leaked"),
    ])
    findings = findings_for_result(res, "A")
    assert [f.kind for f in findings] == ["buffer_overrun", "mbuf_leak"]
    assert findings_for_result(result(), "A") == []


def test_case_is_invalid():
    assert not case_is_invalid(simple_case())
    assert case_is_invalid(simple_case(pkt_len=9999))
    assert case_is_invalid(simple_case(nb_segs=4))
    # an offload the port does not have enabled
    assert case_is_invalid(simple_case(ol_flags=flags("TX_IPV4", "TX_IP_CKSUM")))
    # a multi-segment chain without MULTI_SEGS
    l4 = tcp(b"A" * 40)
    data = eth() + ipv4(6, len(l4)) + l4
    two = Case(case_id=1, pkts=(Pkt(segs=(Seg(data[:60]), Seg(data[60:])),
                                   meta=tcp_meta()),))
    assert case_is_invalid(two)
    assert not case_is_invalid(two.with_(cfg=PortCfg(
        tx_offloads=ABI.mask("tx_offload", ["MULTI_SEGS"]))))


def test_crash_and_hang_findings():
    case = simple_case()
    crash = crash_finding("crash", case, "A", "signal 11")
    hang = crash_finding("hang", case, "A", "no progress for 30000 ms")
    assert crash.severity == "crit" and crash.kind == "crash" and crash.case_id == 7
    assert "crashed" in crash.title and "hung" in hang.title
    assert crash.signature.startswith("crash:A:") and hang.signature.startswith("hang:A:")
    assert crash.signature != hang.signature


def test_finding_helpers():
    f = Finding(kind="x", severity="warn", title="t", detail="d", signature="s",
                case_id=1, worker="A", evidence={"a": 1})
    assert f.is_problem
    assert not replace(f, severity="info").is_problem
    assert f.to_dict()["evidence"] == {"a": 1}
    assert max_severity([]) is None
    assert max_severity([replace(f, severity="info"), f]) == "warn"
    assert rules.SEVERITIES == ("info", "warn", "error", "crit")


# ---- expected RX metadata --------------------------------------------------

def test_expected_rx_meta_for_a_plain_packet():
    case = simple_case()
    meta = expected_rx_meta(case.pkts[0], case.cfg)
    assert meta["modelled"] and meta["frames"] == 1
    assert meta["pkt_len"] == len(case.pkts[0].data)
    assert meta["strip"] == 0 and meta["vlan_tci"] is None
    assert meta["ol_flags_must"] == 0 and meta["ol_flags_may"] == 0
    assert (meta["l2_len"], meta["l3_len"], meta["l4_len"]) == (14, 20, 20)


def test_expected_rx_meta_with_vlan_strip():
    cfg = PortCfg(tx_offloads=ABI.mask("tx_offload", ["VLAN_INSERT"]),
                  rx_offloads=ABI.mask("rx_offload", ["VLAN_STRIP"]))
    case = simple_case(ol_flags=flags("TX_VLAN"), vlan_tci=0x2064)
    meta = expected_rx_meta(case.pkts[0], cfg)
    assert meta["strip"] == 1 and meta["vlan_tci"] == 0x2064
    assert meta["pkt_len"] == len(case.pkts[0].data)       # tag removed
    assert meta["ol_flags_must"] == MRX["RX_VLAN"] | MRX["RX_VLAN_STRIPPED"]


def test_expected_rx_meta_checksum_and_rss_flags():
    cfg = PortCfg(rx_offloads=ABI.mask("rx_offload", ["IPV4_CKSUM", "TCP_CKSUM", "RSS_HASH"]),
                  rss_hf=ABI.rss["IPV4"])
    meta = expected_rx_meta(simple_case().pkts[0], cfg)
    assert meta["ol_flags_may"] == (MRX["RX_IP_CKSUM_GOOD"] | MRX["RX_L4_CKSUM_GOOD"]
                                    | MRX["RX_RSS_HASH"])
    # RSS hash without the offload bit is not reported
    meta = expected_rx_meta(simple_case().pkts[0], PortCfg(rss_hf=ABI.rss["IPV4"]))
    assert meta["ol_flags_may"] == 0


def test_expected_rx_meta_for_tso_counts_frames():
    cfg = port("IPV4_CKSUM", "TCP_CKSUM", "TCP_TSO")
    case = simple_case(ol_flags=flags("TX_IPV4", "TX_IP_CKSUM", "TX_TCP_CKSUM", "TX_TCP_SEG"),
                       tso_segsz=20)
    meta = expected_rx_meta(case.pkts[0], cfg)
    assert meta["frames"] == 2 and meta["pkt_len"] == 54 + 20


def test_expected_rx_meta_when_the_wire_is_unpredictable():
    case = simple_case(ol_flags=flags("TX_IPV4", "TX_IP_CKSUM"))
    meta = expected_rx_meta(case.pkts[0], PortCfg())
    assert not meta["modelled"] and meta["pkt_len"] is None and meta["frames"] is None

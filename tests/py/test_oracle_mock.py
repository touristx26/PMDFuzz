"""Mock backend: no wire, injected receives, send-queue findings."""

from __future__ import annotations

from dataclasses import replace

from pmdfuzz import proto as P
from pmdfuzz.model import Case, MbufMeta, PortCaps
from pmdfuzz.mock import cqe as C
from pmdfuzz.mock import gen as G
from pmdfuzz.oracle import classify, compare_tx_rx
from pmdfuzz.oracle.diff import check_inject
from pmdfuzz.triage import analyze_outcome
from test_oracle_stubs import Anomaly, CaseResult, RxSeg, RxSnap, rx_result, tx_result
from test_sched_stubs import tcp_case

FORM = C.FORM_SEPARATE
BUF_LEN = 2048            # data room size of the receive mempool
HEADROOM = 128
USABLE = BUF_LEN - HEADROOM   # what the receive function may put into one buffer


def mock_caps(**kw) -> PortCaps:
    return PortCaps(pmd_name="net_hinic3", bdf="M", flags=P.WF_MOCK | P.WF_HAS_INJECT, **kw)


def inject_case(hw, case_id: int = 1) -> Case:
    return Case(case_id=case_id, role=P.Role.INJECT, hw=tuple(hw), name="inject")


def view_of(hw, **kw) -> dict:
    """What the receive function derives from a completion entry."""
    kw.setdefault("buf_len", USABLE)
    return C.pmd_view(C.unpack(hw.data, FORM), **kw)


def snap_from_view(view: dict, form: str = FORM, pkt_len: int | None = None):
    """The snapshot the receive function should produce for ``view``."""
    length = int(view["pkt_len"] if pkt_len is None else pkt_len)
    limit = int(view["rx_buf_len"])
    segs = []
    left = length
    for _ in range(max(int(view["nb_segs"]), 1)):
        seg_len = max(0, min(limit, left))
        segs.append(RxSeg(HEADROOM + int(view["data_off_adjust"]), seg_len, BUF_LEN))
        left -= seg_len
    meta = MbufMeta(pkt_len=length, data_len=segs[0].data_len, nb_segs=len(segs),
                    refcnt=1, port=0, data_off=segs[0].data_off, buf_len=BUF_LEN,
                    ol_flags=int(view["ol_flags"]), vlan_tci=int(view["vlan_tci"]),
                    packet_type=int(C.expected_ptype(view["ptype_index"], form)),
                    tso_segsz=int(view["tso_segsz"]))
    payload = b"\xa5" * length
    return RxSnap(meta=meta, tag_case=0, tag_seq=0, tag_off=None, rx_ns=0,
                  payload_len=length, payload_hash=P.fnv1a32(payload), segs=segs,
                  payload=payload, queue=0, flags=0)


def result_for(case: Case, hw, worker: str = "M", view_kw: dict | None = None,
               **tamper) -> CaseResult:
    """A mock worker's result for an injected receive.

    ``tamper`` alters the mbuf: ``pkt_len`` changes the packet and its
    segment together, the other names are mbuf fields.
    """
    snaps = []
    for entry in hw:
        if entry.kind != P.HwKind.CQE:
            continue
        view = view_of(entry, **(view_kw or {}))
        if view.get("done") is False:
            continue
        snap = snap_from_view(view, pkt_len=tamper.pop("pkt_len", None))
        if tamper:
            snap.meta = replace(snap.meta, **tamper)
        snaps.append(snap)
    return rx_result(case.case_id, snaps, worker=worker)


# ---- send-queue findings ---------------------------------------------------

def test_wqe_check_anomaly_is_a_finding_about_the_driver():
    anomaly = Anomaly(int(P.AnomalyCode.INTERNAL), int(P.Severity.ERROR),
                      "wqe-check: sge 2 length 1500 exceeds data_len 1000")
    finding = classify(anomaly, CaseResult(case_id=5, worker="M"), "M")
    assert finding is not None
    assert (finding.kind, finding.severity) == ("wqe", "error")
    assert finding.signature.startswith("wqe:")
    assert "send queue" in finding.title
    assert "exceeds data_len" in finding.detail


def test_other_internal_anomalies_stay_agent_internal():
    anomaly = Anomaly(int(P.AnomalyCode.INTERNAL), int(P.Severity.WARN), "out of memory")
    finding = classify(anomaly, CaseResult(case_id=5, worker="M"), "M")
    assert finding is not None and finding.kind == "agent_internal"


# ---- no wire ---------------------------------------------------------------

def test_compare_tx_rx_does_not_apply_to_a_mock_sender():
    case = tcp_case(1)
    tx = tx_result(1, 1, worker="M")
    rx = {"B": rx_result(1, [], worker="B")}          # nothing arrived
    assert compare_tx_rx(case, tx, rx, {"M": mock_caps()}) == []
    assert compare_tx_rx(case, tx, rx, {"M": PortCaps(pmd_name="net_hinic3")}) != []


# ---- injected receives -----------------------------------------------------

def test_mbuf_matching_the_entry_has_no_findings():
    hw = [G.valid(FORM, pkt_len=64)]
    case = inject_case(hw)
    assert check_inject(case, result_for(case, hw), mock_caps(), form=FORM, buf_len=USABLE) == []


def test_compact_form_matches_too():
    hw = [G.valid(C.FORM_COMPACT, pkt_len=512)]
    case = inject_case(hw)
    view = C.pmd_view(C.unpack(hw[0].data, C.FORM_COMPACT), buf_len=USABLE)
    result = rx_result(case.case_id, [snap_from_view(view, C.FORM_COMPACT)], worker="M")
    assert check_inject(case, result, mock_caps(), form=C.FORM_COMPACT, buf_len=USABLE) == []


def test_length_must_match_the_entry():
    hw = [G.valid(FORM, pkt_len=64)]
    case = inject_case(hw)
    result = result_for(case, hw, pkt_len=65)          # mbuf and segment agree, the entry does not
    findings = check_inject(case, result, mock_caps(), form=FORM, buf_len=USABLE)
    assert [f.kind for f in findings] == ["inject_pkt_len"]
    assert findings[0].severity == "error" and findings[0].evidence["packet"] == 0


def test_segment_count_must_match_the_entry():
    hw = [G.valid(FORM, pkt_len=5000)]
    case = inject_case(hw)
    result = result_for(case, hw, view_kw={"scattered": True})
    assert len(result.rx[0].segs) == 3
    assert check_inject(case, result, mock_caps(), form=FORM, buf_len=USABLE, scattered=True) == []
    # the receive function chained nothing although the packet needs three buffers
    findings = check_inject(case, result, mock_caps(), form=FORM, buf_len=USABLE, scattered=False)
    assert [f.kind for f in findings] == ["inject_nb_segs"]
    assert findings[0].severity == "warn"


def test_flags_vlan_and_packet_type_must_match_the_entry():
    hw = [G.valid(FORM, pkt_len=64, vlan_en=True, vlan_tci=0x2064)]
    case = inject_case(hw)
    result = result_for(case, hw, ol_flags=0, vlan_tci=1, packet_type=0)
    kinds = sorted(f.kind for f in check_inject(case, result, mock_caps(), form=FORM, buf_len=USABLE))
    assert kinds == ["inject_ol_flags", "inject_ptype", "inject_vlan"]


def test_number_of_mbufs_must_match_the_entries():
    hw = [G.valid(FORM, pkt_len=64), G.valid(FORM, pkt_len=128)]
    case = inject_case(hw)
    result = result_for(case, hw)
    assert check_inject(case, result, mock_caps(), form=FORM, buf_len=USABLE) == []
    findings = check_inject(case, result_for(case, hw[:1]), mock_caps(), form=FORM, buf_len=USABLE)
    assert [f.kind for f in findings] == ["inject_count"]
    assert findings[0].evidence == {"mbufs": 1, "entries": 2}


def test_entry_that_is_not_done_expects_no_mbuf():
    hw = G.not_done(FORM, 2)
    case = inject_case(hw)
    assert check_inject(case, rx_result(1, [], worker="M"), mock_caps(), form=FORM, buf_len=USABLE) == []
    stray = snap_from_view(view_of(G.valid(FORM, pkt_len=64)))
    findings = check_inject(case, rx_result(1, [stray], worker="M"), mock_caps(), form=FORM, buf_len=USABLE)
    assert [f.kind for f in findings] == ["inject_count"]


def test_fill_descriptors_are_not_entries():
    hw = [G.fill(64), G.valid(FORM, pkt_len=64)]
    case = inject_case(hw)
    result = result_for(case, hw)
    assert len(result.rx) == 1                          # only the completion entry counts
    assert check_inject(case, result, mock_caps(), form=FORM, buf_len=USABLE) == []
    findings = check_inject(case, rx_result(1, [], worker="M"), mock_caps(), form=FORM, buf_len=USABLE)
    assert [f.kind for f in findings] == ["inject_count"]


def test_unknown_form_checks_only_the_mbuf_metadata():
    hw = [G.valid(FORM, pkt_len=64)]
    case = inject_case(hw)
    result = result_for(case, hw, nb_segs=4)
    findings = check_inject(case, result, mock_caps(), form=None, buf_len=USABLE)
    assert [f.kind for f in findings] == ["rx_meta_nb_segs"]


def test_injected_flags_are_not_judged_against_port_offloads():
    hw = [G.valid(FORM, pkt_len=64)]
    case = inject_case(hw)                              # the port config has no RX offloads
    assert check_inject(case, result_for(case, hw), mock_caps(), form=FORM, buf_len=USABLE) == []


def test_analyze_outcome_uses_the_inject_checks_for_a_mock_port():
    hw = [G.valid(FORM, pkt_len=64)]
    case = inject_case(hw)

    class Outcome:
        pass

    outcome = Outcome()
    outcome.case = case
    outcome.tx = result_for(case, hw, pkt_len=100)
    outcome.rx = {}
    findings = analyze_outcome(outcome, {"M": mock_caps()}, forms={"M": FORM})
    assert [f.kind for f in findings] == ["inject_pkt_len"]
    # without the form only the generic metadata rules apply
    assert analyze_outcome(outcome, {"M": mock_caps()}) == []

"""Anomaly signatures."""

from __future__ import annotations

from pmdfuzz import proto as P
from pmdfuzz.feedback import AnomalyTracker, normalize_text
from pmdfuzz.feedback.anomaly import signature
from test_oracle_stubs import Anomaly


def test_normalize_replaces_values_that_change_between_runs():
    text = "tailroom canary at 2040: expected a5 found 00 (mac 00:11:22:33:44:55, ptr 0x7fff)"
    out = normalize_text(text)
    assert "2040" not in out and "a5" not in out and "00:11:22" not in out and "7fff" not in out
    assert "tailroom canary at" in out
    assert normalize_text("a   b\n c") == "a b c"


def test_normalize_is_stable_across_equal_bugs():
    a = "tx_q0 offload_errors delta=17 on queue 3"
    b = "tx_q0 offload_errors delta=4 on queue 0"
    assert normalize_text(a) == normalize_text(b)


def test_normalize_keeps_the_words_that_tell_bugs_apart():
    assert normalize_text("headroom canary") != normalize_text("tailroom canary")


def test_normalize_truncates_long_text():
    assert len(normalize_text("x" * 1000)) == 160


def test_signature_includes_the_code():
    assert signature(7, "canary at 10") == signature(7, "canary at 20")
    assert signature(7, "canary") != signature(8, "canary")
    assert signature(7, "canary").startswith("7:")


def test_tracker_reports_new_signatures_once():
    tracker = AnomalyTracker()
    first = Anomaly(int(P.AnomalyCode.CANARY), 2, "tailroom canary at 2040")
    again = Anomaly(int(P.AnomalyCode.CANARY), 2, "tailroom canary at 1088")
    other = Anomaly(int(P.AnomalyCode.MBUF_LEAK), 2, "3 mbufs leaked")
    assert tracker.observe([first, again, other]) == [
        signature(first.code, first.text), signature(other.code, other.text)]
    assert tracker.observe([first]) == []
    assert tracker.observe([other]) == []
    assert len(tracker) == 2
    assert tracker.count(signature(first.code, first.text)) == 3
    assert tracker.count("nope") == 0
    assert set(tracker.signatures()) == {signature(first.code, first.text),
                                         signature(other.code, other.text)}


def test_tracker_accepts_any_object_with_code_and_text():
    class Bare:
        code = 3
        text = "pool audit failed at 12"

    tracker = AnomalyTracker()
    assert len(tracker.observe([Bare()])) == 1

"""Every finding one executed case produced."""

from __future__ import annotations

from .. import proto as P
from ..oracle import compare_rx_pair, compare_tx_rx, findings_for_result
from ..oracle.diff import check_inject


def analyze_outcome(outcome, caps: dict | None = None, case=None,
                    forms: dict | None = None) -> list:
    """Anomalies of every result plus the sender/receiver differences.

    ``outcome`` is a ``pmdfuzz.sched.session.Outcome``; ``caps`` maps port
    name to ``PortCaps``; ``forms`` maps a mock port to the layout of its
    completion entries (taken from ``outcome.forms`` when not given).
    Findings come back deduplicated by signature, most severe first and in
    the order they were found within a severity.

    A mock port has no wire: its results are checked for anomalies, and an
    injected receive is checked against the entries that produced it.
    """
    case = case if case is not None else outcome.case
    caps = caps or {}
    if forms is None:
        forms = getattr(outcome, "forms", None)
    findings = []
    tx = getattr(outcome, "tx", None)
    worker = (getattr(tx, "worker", "") or "tx") if tx is not None else ""
    tx_caps = caps.get(worker)
    mock = tx_caps is not None and bool(tx_caps.flags & P.WF_MOCK)
    if tx is not None:
        findings += findings_for_result(tx, worker, case, tx_caps)
    rx = dict(getattr(outcome, "rx", None) or {})
    for port, result in rx.items():
        if result is not None:
            findings += findings_for_result(result, port, case, caps.get(port))
    if mock:
        if tx is not None and int(getattr(case, "role", 0)) == int(P.Role.INJECT):
            # the receive queue's buffer is the data room minus the headroom
            room = int(getattr(tx_caps, "data_room_size", 0) or 0)
            headroom = int(getattr(tx_caps, "headroom", 0) or 0)
            buf_len = room - headroom if room > headroom > 0 else 2048
            scattered = bool(case.cfg.rx_offloads
                             & tx_caps.abi.rx_offload.get("SCATTER", 0))
            findings += check_inject(case, tx, tx_caps, form=(forms or {}).get(worker),
                                     buf_len=buf_len, scattered=scattered)
    elif tx is not None and (rx or getattr(tx, "rx", None)):
        findings += compare_tx_rx(case, tx, rx, caps)
    receivers = [(name, result) for name, result in rx.items() if result is not None]
    for i in range(len(receivers)):
        for j in range(i + 1, len(receivers)):
            findings += compare_rx_pair(case, receivers[i][1], receivers[j][1])
    seen: set[str] = set()
    unique = []
    for f in findings:
        key = f"{f.worker}|{f.signature}"
        if key not in seen:
            seen.add(key)
            unique.append(f)
    order = {"crit": 0, "error": 1, "warn": 2, "info": 3}
    # stable: within one severity the findings stay in the order they were
    # found (sender anomalies, receiver anomalies, sender/receiver
    # differences, receiver/receiver differences)
    unique.sort(key=lambda f: order.get(f.severity, 9))
    return unique

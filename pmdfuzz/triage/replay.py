"""Replay a case in sync mode and decide whether it still shows the problem."""

from __future__ import annotations

from .analyze import analyze_outcome

_FAULT_KINDS = ("crash", "hang", "lost")


def _is_fault(exc: BaseException) -> bool:
    """True for a sched.session.WorkerFault (duck typed to avoid the import)."""
    return getattr(exc, "kind", None) in _FAULT_KINDS and hasattr(exc, "case_id")


def findings_of(outcome, kinds=None, caps: dict | None = None) -> list:
    """The findings of one outcome, optionally only those of the given kinds."""
    findings = analyze_outcome(outcome, caps)
    if kinds is not None:
        findings = [f for f in findings if f.kind in kinds]
    return findings


def reproduces(session, case, n: int = 2, kinds=None, caps: dict | None = None,
               predicate=None) -> bool:
    """Run ``case`` ``n`` times in sync mode; True when it shows the problem every time.

    "The problem" is, by default, any finding of severity warn or worse (an
    anomaly, a sender/receiver difference) or a worker crash or hang. Pass
    ``kinds`` to look only for certain finding kinds, or ``predicate(outcome)``
    for anything else. A crash or hang counts as reproduced only when
    ``kinds`` is None or contains its kind ("crash", "hang").
    """
    for _ in range(max(1, int(n))):
        try:
            outcome = session.run_sync(case)
        except Exception as exc:              # noqa: BLE001 - re-raised below if not a fault
            if not _is_fault(exc):
                raise
            if kinds is None or getattr(exc, "kind", None) in kinds:
                continue
            return False
        if predicate is not None:
            if not predicate(outcome):
                return False
            continue
        findings = findings_of(outcome, kinds, caps)
        if not any(f.is_problem for f in findings):
            return False
    return True


def confirm(session, case, n: int = 3, kinds=None, caps: dict | None = None) -> bool:
    """True when ``case`` reproduces its problem in all of ``n`` replays."""
    return reproduces(session, case, n=n, kinds=kinds, caps=caps)

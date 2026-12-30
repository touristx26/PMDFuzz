"""Run bookkeeping in SQLite: runs, cases, results, findings, coverage.

One database holds every run, so findings from different campaigns can be
compared. Cases are stored in the lossless form of ``pmdfuzz.store.caseio``.
The connection is shared across threads behind a lock; the campaign writes
from its own thread and the CLI reads from another.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import TYPE_CHECKING, Any

from ..model import Case
from . import caseio

if TYPE_CHECKING:                       # pragma: no cover - typing only
    from ..agent.client import CaseResult

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    config TEXT NOT NULL,
    started REAL NOT NULL,
    finished REAL,
    stats TEXT
);
CREATE TABLE IF NOT EXISTS cases (
    run_id INTEGER NOT NULL,
    case_id INTEGER NOT NULL,
    origin TEXT NOT NULL,
    name TEXT NOT NULL,
    json TEXT NOT NULL,
    PRIMARY KEY (run_id, case_id)
);
CREATE TABLE IF NOT EXISTS results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    case_id INTEGER NOT NULL,
    worker TEXT NOT NULL,
    status INTEGER NOT NULL,
    elapsed_us INTEGER NOT NULL,
    tx_sent INTEGER NOT NULL,
    rx_count INTEGER NOT NULL,
    anomaly_count INTEGER NOT NULL,
    cov_count INTEGER NOT NULL,
    anomalies TEXT NOT NULL,
    created REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS results_run ON results (run_id, case_id);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    signature TEXT NOT NULL,
    case_id INTEGER NOT NULL,
    worker TEXT NOT NULL,
    evidence TEXT NOT NULL,
    created REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS findings_run ON findings (run_id);
CREATE TABLE IF NOT EXISTS coverage (
    run_id INTEGER NOT NULL,
    edge INTEGER NOT NULL,
    hits INTEGER NOT NULL,
    PRIMARY KEY (run_id, edge)
);
"""


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str)


def finding_fields(finding) -> dict:
    """Normalize a finding (object or dict) to the columns of the table."""
    if isinstance(finding, dict):
        get = finding.get
    else:
        def get(key, default=None):
            return getattr(finding, key, default)
    evidence = get("evidence", {}) or {}
    return {
        "kind": str(get("kind", "") or ""),
        "severity": str(get("severity", "") or ""),
        "title": str(get("title", "") or ""),
        "detail": str(get("detail", "") or ""),
        "signature": str(get("signature", "") or ""),
        "case_id": int(get("case_id", 0) or 0),
        "worker": str(get("worker", "") or ""),
        "evidence": evidence if isinstance(evidence, dict) else {"value": evidence},
    }


class Store:
    def __init__(self, path):
        self.path = str(path)
        if self.path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.executescript(_SCHEMA)
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- runs -----------------------------------------------------------------

    def start_run(self, name: str, config: dict) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO runs (name, config, started) VALUES (?, ?, ?)",
                (name, _json(config or {}), time.time()))
            self._db.commit()
            return int(cur.lastrowid)

    def finish_run(self, run_id: int, stats: dict) -> None:
        with self._lock:
            self._db.execute("UPDATE runs SET finished = ?, stats = ? WHERE id = ?",
                             (time.time(), _json(stats or {}), run_id))
            self._db.commit()

    def runs(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM runs ORDER BY id").fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["config"] = json.loads(d["config"]) if d["config"] else {}
            d["stats"] = json.loads(d["stats"]) if d["stats"] else None
            out.append(d)
        return out

    # -- cases ----------------------------------------------------------------

    def add_case(self, run_id: int, case: Case, origin: str) -> None:
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO cases (run_id, case_id, origin, name, json) "
                "VALUES (?, ?, ?, ?, ?)",
                (run_id, case.case_id, origin, case.name, caseio.dumps(case)))
            self._db.commit()

    def case(self, run_id: int, case_id: int) -> Case | None:
        with self._lock:
            row = self._db.execute(
                "SELECT json FROM cases WHERE run_id = ? AND case_id = ?",
                (run_id, case_id)).fetchone()
        return caseio.loads(row["json"]) if row else None

    def cases(self, run_id: int) -> list[Case]:
        with self._lock:
            rows = self._db.execute(
                "SELECT json FROM cases WHERE run_id = ? ORDER BY case_id",
                (run_id,)).fetchall()
        return [caseio.loads(row["json"]) for row in rows]

    def case_rows(self, run_id: int) -> list[dict]:
        """(case_id, origin, name) without decoding the cases."""
        with self._lock:
            rows = self._db.execute(
                "SELECT case_id, origin, name FROM cases WHERE run_id = ? "
                "ORDER BY case_id", (run_id,)).fetchall()
        return [dict(row) for row in rows]

    # -- results --------------------------------------------------------------

    def add_result(self, run_id: int, result: "CaseResult") -> None:
        anomalies = [{"code": a.code, "severity": a.severity, "text": a.text}
                     for a in result.anomalies]
        with self._lock:
            self._db.execute(
                "INSERT INTO results (run_id, case_id, worker, status, elapsed_us, "
                "tx_sent, rx_count, anomaly_count, cov_count, anomalies, created) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (run_id, result.case_id, result.worker, int(result.status),
                 int(result.elapsed_us), int(result.tx_sent), int(result.rx_count),
                 len(anomalies), len(result.cov), _json(anomalies), time.time()))
            self._db.commit()

    def results(self, run_id: int, limit: int | None = None) -> list[dict]:
        sql = "SELECT * FROM results WHERE run_id = ? ORDER BY id"
        args: tuple = (run_id,)
        if limit is not None:
            sql += " LIMIT ?"
            args = (run_id, int(limit))
        with self._lock:
            rows = self._db.execute(sql, args).fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["anomalies"] = json.loads(d["anomalies"]) if d["anomalies"] else []
            out.append(d)
        return out

    # -- findings -------------------------------------------------------------

    def add_finding(self, run_id: int, finding) -> int:
        f = finding_fields(finding)
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO findings (run_id, kind, severity, title, detail, "
                "signature, case_id, worker, evidence, created) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (run_id, f["kind"], f["severity"], f["title"], f["detail"],
                 f["signature"], f["case_id"], f["worker"], _json(f["evidence"]),
                 time.time()))
            self._db.commit()
            return int(cur.lastrowid)

    def findings(self, run_id: int | None = None) -> list[dict]:
        sql = "SELECT * FROM findings"
        args: tuple = ()
        if run_id is not None:
            sql += " WHERE run_id = ?"
            args = (run_id,)
        sql += " ORDER BY id"
        with self._lock:
            rows = self._db.execute(sql, args).fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["evidence"] = json.loads(d["evidence"]) if d["evidence"] else {}
            out.append(d)
        return out

    # -- coverage -------------------------------------------------------------

    def add_coverage(self, run_id: int, ids) -> int:
        """Record that these edges were hit; returns how many were new."""
        new = 0
        with self._lock:
            for edge in ids:
                edge = int(edge)
                row = self._db.execute(
                    "SELECT hits FROM coverage WHERE run_id = ? AND edge = ?",
                    (run_id, edge)).fetchone()
                if row is None:
                    self._db.execute(
                        "INSERT INTO coverage (run_id, edge, hits) VALUES (?, ?, 1)",
                        (run_id, edge))
                    new += 1
                else:
                    self._db.execute(
                        "UPDATE coverage SET hits = hits + 1 WHERE run_id = ? AND edge = ?",
                        (run_id, edge))
            self._db.commit()
        return new

    def coverage(self, run_id: int) -> dict[int, int]:
        with self._lock:
            rows = self._db.execute(
                "SELECT edge, hits FROM coverage WHERE run_id = ? ORDER BY edge",
                (run_id,)).fetchall()
        return {int(row["edge"]): int(row["hits"]) for row in rows}

    # -- summary --------------------------------------------------------------

    def stats(self, run_id: int) -> dict:
        with self._lock:
            cases = self._db.execute(
                "SELECT COUNT(*) AS n FROM cases WHERE run_id = ?", (run_id,)).fetchone()["n"]
            agg = self._db.execute(
                "SELECT COUNT(*) AS n, COALESCE(SUM(anomaly_count), 0) AS anomalies, "
                "COALESCE(SUM(cov_count), 0) AS cov, COALESCE(AVG(elapsed_us), 0) AS avg_us, "
                "COALESCE(SUM(tx_sent), 0) AS tx, COALESCE(SUM(rx_count), 0) AS rx "
                "FROM results WHERE run_id = ?", (run_id,)).fetchone()
            finding_rows = self._db.execute(
                "SELECT kind, severity, COUNT(*) AS n FROM findings WHERE run_id = ? "
                "GROUP BY kind, severity", (run_id,)).fetchall()
            edges = self._db.execute(
                "SELECT COUNT(*) AS n FROM coverage WHERE run_id = ?", (run_id,)).fetchone()["n"]
        by_kind: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        total_findings = 0
        for row in finding_rows:
            by_kind[row["kind"]] = by_kind.get(row["kind"], 0) + row["n"]
            by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + row["n"]
            total_findings += row["n"]
        return {
            "run_id": run_id,
            "cases": cases,
            "results": agg["n"],
            "anomalies": agg["anomalies"],
            "coverage_ids_reported": agg["cov"],
            "coverage_edges": edges,
            "avg_elapsed_us": round(agg["avg_us"], 1),
            "tx_sent": agg["tx"],
            "rx_count": agg["rx"],
            "findings": total_findings,
            "findings_by_kind": by_kind,
            "findings_by_severity": by_severity,
        }

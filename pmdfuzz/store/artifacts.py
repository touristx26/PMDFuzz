"""On-disk layout of one run: ``runs/<run-id>/``.

::

    runs/<run-id>/run.json          what was run, when, with what
    runs/<run-id>/cov.bin           the run's coverage bitmap
    runs/<run-id>/cases/<id>.json   cases worth keeping (lossless form)
    runs/<run-id>/findings/*.json   one file per finding
    runs/<run-id>/logs/*            worker and console logs
"""

from __future__ import annotations

import json
import os
import re
import secrets
import time

from ..model import Case
from . import caseio
from .db import finding_fields

_UNSAFE = re.compile(r"[^A-Za-z0-9_.-]+")


def _safe(text: str, limit: int = 60) -> str:
    return (_UNSAFE.sub("_", str(text)).strip("_.") or "item")[:limit]


class RunDir:
    def __init__(self, root, run_id: str | None = None):
        self.root = os.path.abspath(str(root))
        self.run_id = run_id or (time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2))
        self.path = os.path.join(self.root, self.run_id)
        for sub in ("cases", "findings", "logs"):
            os.makedirs(os.path.join(self.path, sub), exist_ok=True)

    @staticmethod
    def list_runs(root) -> list[str]:
        root = os.path.abspath(str(root))
        if not os.path.isdir(root):
            return []
        return sorted(name for name in os.listdir(root)
                      if os.path.isdir(os.path.join(root, name)))

    # -- cases ----------------------------------------------------------------

    def write_case(self, case: Case, reason: str = "") -> str:
        path = os.path.join(self.path, "cases", f"{case.case_id}.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(caseio.dumps(case, indent=1))
        if reason:
            with open(os.path.join(self.path, "cases", f"{case.case_id}.reason"),
                      "w", encoding="utf-8") as fh:
                fh.write(reason)
        return path

    def read_case(self, case_id: int) -> Case:
        return caseio.load(os.path.join(self.path, "cases", f"{int(case_id)}.json"))

    # -- findings -------------------------------------------------------------

    def write_finding(self, finding) -> str:
        f = finding_fields(finding)
        directory = os.path.join(self.path, "findings")
        seq = len(os.listdir(directory)) + 1
        name = f"{seq:05d}-{_safe(f['signature'] or f['kind'])}.json"
        path = os.path.join(directory, name)
        record = {"seq": seq, "created": time.time(), **f}
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=1, sort_keys=True, default=str)
        return path

    def findings(self) -> list[dict]:
        directory = os.path.join(self.path, "findings")
        out = []
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".json"):
                continue
            try:
                with open(os.path.join(directory, name), encoding="utf-8") as fh:
                    record = json.load(fh)
            except (OSError, ValueError):
                continue
            if isinstance(record, dict):
                record.setdefault("file", name)
                out.append(record)
        return out

    # -- logs, coverage, metadata ---------------------------------------------

    def write_log(self, name: str, text: str) -> str:
        path = os.path.join(self.path, "logs", _safe(name, 120))
        with open(path, "a", encoding="utf-8", errors="replace") as fh:
            fh.write(text)
        return path

    def write_cov(self, bitmap: bytes) -> str:
        path = os.path.join(self.path, "cov.bin")
        with open(path, "wb") as fh:
            fh.write(bytes(bitmap))
        return path

    def read_cov(self) -> bytes:
        path = os.path.join(self.path, "cov.bin")
        if not os.path.exists(path):
            return b""
        with open(path, "rb") as fh:
            return fh.read()

    def write_run_meta(self, meta: dict) -> None:
        record = {"run_id": self.run_id, "path": self.path, **meta}
        with open(os.path.join(self.path, "run.json"), "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=1, sort_keys=True, default=str)

    def read_run_meta(self) -> dict:
        with open(os.path.join(self.path, "run.json"), encoding="utf-8") as fh:
            return json.load(fh)

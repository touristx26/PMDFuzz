"""Crash bundles: one directory per finding, with everything to reproduce it.

``crashes/<id>/case.json`` (lossless case), ``env.json`` (what the console
knew about the host and the worker), ``worker.log`` (the agent's output) and
``meta.json`` (kind, case id, time, free-form metadata).
"""

from __future__ import annotations

import json
import os
import re
import threading
import time

from ..model import Case
from . import caseio

_UNSAFE = re.compile(r"[^A-Za-z0-9_.-]+")


class CrashStore:
    def __init__(self, directory):
        self.directory = os.path.abspath(str(directory))
        os.makedirs(self.directory, exist_ok=True)
        self._lock = threading.Lock()

    def add(self, kind: str, case: Case, env: dict, log: str, meta: dict) -> str:
        """Write a bundle and return its id (the directory name)."""
        safe_kind = _UNSAFE.sub("_", str(kind)).strip("_") or "crash"
        stamp = time.strftime("%Y%m%d-%H%M%S")
        with self._lock:
            base = f"{safe_kind}-{case.case_id}-{stamp}"
            bundle_id, n = base, 1
            while os.path.exists(os.path.join(self.directory, bundle_id)):
                n += 1
                bundle_id = f"{base}-{n}"
            path = os.path.join(self.directory, bundle_id)
            os.makedirs(path)
        record = {"kind": str(kind), "case_id": case.case_id,
                  "case_name": case.name, "created": time.time()}
        record.update(meta or {})
        with open(os.path.join(path, "case.json"), "w", encoding="utf-8") as fh:
            fh.write(caseio.dumps(case, indent=1))
        with open(os.path.join(path, "env.json"), "w", encoding="utf-8") as fh:
            json.dump(env or {}, fh, indent=1, sort_keys=True, default=str)
        with open(os.path.join(path, "worker.log"), "w", encoding="utf-8",
                  errors="replace") as fh:
            fh.write(log or "")
        with open(os.path.join(path, "meta.json"), "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=1, sort_keys=True, default=str)
        return bundle_id

    def list(self) -> list[dict]:
        """Metadata of every bundle, oldest first."""
        out = []
        for name in sorted(os.listdir(self.directory)):
            path = os.path.join(self.directory, name)
            if not os.path.isdir(path):
                continue
            try:
                with open(os.path.join(path, "meta.json"), encoding="utf-8") as fh:
                    meta = json.load(fh)
            except (OSError, ValueError):
                continue
            if isinstance(meta, dict):
                meta = dict(meta)
                meta["id"] = name
                meta["path"] = path
                out.append(meta)
        out.sort(key=lambda m: (m.get("created", 0.0), m["id"]))
        return out

    def load(self, bundle_id: str) -> tuple[Case, dict]:
        """The case and the bundle metadata (with ``env`` and ``log`` added)."""
        path = os.path.join(self.directory, str(bundle_id))
        with open(os.path.join(path, "meta.json"), encoding="utf-8") as fh:
            meta = json.load(fh)
        case = caseio.load(os.path.join(path, "case.json"))
        try:
            with open(os.path.join(path, "env.json"), encoding="utf-8") as fh:
                meta["env"] = json.load(fh)
        except (OSError, ValueError):
            meta["env"] = {}
        try:
            with open(os.path.join(path, "worker.log"), encoding="utf-8",
                      errors="replace") as fh:
                meta["log"] = fh.read()
        except OSError:
            meta["log"] = ""
        meta["id"] = str(bundle_id)
        meta["path"] = path
        return case, meta

"""Commands: ``corpus``, ``crashes``, ``findings``, ``cov``."""

from __future__ import annotations

import argparse
import os
import sys
import time

from .. import proto as P
from . import caseio
from .corpus import Corpus
from .crashes import CrashStore
from .db import Store

_SQLITE_MAGIC = b"SQLite format 3\x00"
BUCKET_EDGES = 4096


def _stamp(value) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(value)))
    except (TypeError, ValueError):
        return "-"


def _corpus(argv) -> int:
    ap = argparse.ArgumentParser(prog="pmdfuzz corpus",
                                 description="Show what a corpus directory holds.")
    ap.add_argument("directory")
    ap.add_argument("--limit", type=int, default=20, help="entries to list")
    args = ap.parse_args(argv)
    corpus = Corpus(args.directory)
    stats = corpus.stats()
    print(f"{stats['cases']} cases in {corpus.path}")
    for reason, count in sorted(stats["by_reason"].items()):
        print(f"  {reason or '(no reason)'}: {count}")
    for entry in corpus.entries()[:args.limit]:
        print(f"  {entry['case_id']:>20}  {_stamp(entry['added'])}  {entry['reason']}")
    return 0


def _crashes(argv) -> int:
    ap = argparse.ArgumentParser(prog="pmdfuzz crashes",
                                 description="List crash bundles, or show one.")
    ap.add_argument("directory")
    ap.add_argument("--show", metavar="ID", help="show this bundle")
    ap.add_argument("--case", action="store_true", help="with --show: print the case")
    ap.add_argument("--log", action="store_true", help="with --show: print the worker log")
    args = ap.parse_args(argv)
    store = CrashStore(args.directory)
    if not args.show:
        bundles = store.list()
        print(f"{len(bundles)} bundles in {store.directory}")
        for bundle in bundles:
            print(f"  {bundle['id']}  kind={bundle.get('kind', '-')} "
                  f"case={bundle.get('case_id', '-')} {_stamp(bundle.get('created'))}")
        return 0
    try:
        case, meta = store.load(args.show)
    except (OSError, ValueError, KeyError) as exc:
        print(f"crashes: cannot load {args.show}: {exc}", file=sys.stderr)
        return 2
    print(f"{meta['id']}: kind {meta.get('kind', '-')}, case {meta.get('case_id', '-')}, "
          f"{_stamp(meta.get('created'))}")
    print("env:")
    for key, value in sorted((meta.get("env") or {}).items()):
        print(f"  {key}: {value}")
    if args.case:
        print(caseio.dumps(case, indent=1))
    if args.log:
        print(meta.get("log", ""))
    return 0


def _findings(argv) -> int:
    ap = argparse.ArgumentParser(prog="pmdfuzz findings",
                                 description="List the findings recorded in a run database.")
    ap.add_argument("database")
    ap.add_argument("--run", type=int, help="only this run id")
    ap.add_argument("--severity", help="only this severity")
    ap.add_argument("--limit", type=int, default=50)
    args = ap.parse_args(argv)
    if not os.path.isfile(args.database):
        print(f"findings: no such database: {args.database}", file=sys.stderr)
        return 2
    try:
        with Store(args.database) as store:
            runs = store.runs()
            rows = store.findings(args.run)
    except Exception as exc:            # sqlite3.Error and friends
        print(f"findings: {exc}", file=sys.stderr)
        return 2
    if args.severity:
        rows = [r for r in rows if r["severity"] == args.severity]
    print(f"{len(rows)} findings; runs: "
          + ", ".join(f"{r['id']}:{r['name']}" for r in runs))
    for row in rows[:args.limit]:
        print(f"  [{row['severity']:<8}] run {row['run_id']} case {row['case_id']} "
              f"{row['worker']}: {row['kind']} - {row['title']}")
    return 0


def _bitmap_stats(data: bytes) -> tuple[int, list[int]]:
    edges = sum(bin(byte).count("1") for byte in data)
    step = BUCKET_EDGES // 8
    buckets = [sum(bin(byte).count("1") for byte in data[i:i + step])
               for i in range(0, len(data), step)]
    return edges, buckets


def _print_bitmap(label: str, data: bytes) -> None:
    edges, buckets = _bitmap_stats(data)
    total = len(data) * 8
    print(f"{label}: {edges} of {total} edges set "
          f"({100.0 * edges / total:.2f}%) in {len(data)} bytes")
    for i, count in enumerate(buckets):
        bar = "#" * int(round(40 * count / BUCKET_EDGES))
        print(f"  {i * BUCKET_EDGES:>8}-{i * BUCKET_EDGES + BUCKET_EDGES - 1:<8} "
              f"{count:>5} {bar}")


def _cov(argv) -> int:
    ap = argparse.ArgumentParser(
        prog="pmdfuzz cov",
        description="Coverage statistics for a run directory (cov.bin), a run "
                    "database, or a raw bitmap file.")
    ap.add_argument("path")
    ap.add_argument("--run", type=int, help="with a database: the run id (default: the last)")
    ap.add_argument("--no-histogram", action="store_true")
    args = ap.parse_args(argv)
    path = args.path
    try:
        if os.path.isdir(path):
            cov_path = os.path.join(path, "cov.bin")
            if not os.path.exists(cov_path):
                print(f"cov: no cov.bin in {path}", file=sys.stderr)
                return 2
            with open(cov_path, "rb") as fh:
                data = fh.read()
            _print_bitmap(cov_path, data)
            return 0
        with open(path, "rb") as fh:
            head = fh.read(16)
            fh.seek(0)
            data = fh.read()
    except OSError as exc:
        print(f"cov: {exc}", file=sys.stderr)
        return 2
    if head == _SQLITE_MAGIC:
        with Store(path) as store:
            runs = store.runs()
            if not runs:
                print("cov: the database has no runs", file=sys.stderr)
                return 2
            run_id = args.run if args.run is not None else runs[-1]["id"]
            coverage = store.coverage(run_id)
        # an edge id is the index of a byte in the worker's coverage map
        total = P.COV_MAP_SIZE
        print(f"run {run_id}: {len(coverage)} distinct edges, "
              f"{sum(coverage.values())} hits")
        if not args.no_histogram and coverage:
            buckets = [0] * (total // BUCKET_EDGES)
            for edge in coverage:
                if 0 <= edge < total:
                    buckets[edge // BUCKET_EDGES] += 1
            for i, count in enumerate(buckets):
                bar = "#" * int(round(40 * count / BUCKET_EDGES))
                print(f"  {i * BUCKET_EDGES:>8}-{i * BUCKET_EDGES + BUCKET_EDGES - 1:<8} "
                      f"{count:>5} {bar}")
        return 0
    _print_bitmap(path, data)
    return 0


def main(command: str, argv: list[str]) -> int:
    handlers = {"corpus": _corpus, "crashes": _crashes, "findings": _findings,
                "cov": _cov}
    try:
        return handlers[command](argv)
    except KeyboardInterrupt:
        return 130

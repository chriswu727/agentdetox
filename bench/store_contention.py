"""Time simultaneous snapshot writers in a temporary store, without agent or model calls.

Run with python -m bench.store_contention. To test another checkout, set PYTHONPATH
to its src directory. Each writer verifies the imported source before joining the barrier.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import multiprocessing
import os
import platform
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path

from bench.hook_revision_compare import source_hash


def content(path: Path, version: int) -> bytes:
    return f"{path.name} version {version}\n".encode()


def writer(base: Path, source: Path, path: Path, barrier, writes: int, hold_ms: float) -> None:
    os.environ.update(AGENTDETOX_USER_HOME=str(base / "home"), AGENTDETOX_HOME=str(base / "store"))
    os.environ.pop("CLAUDE_CONFIG_DIR", None)
    from agentdetox import integrity
    from agentdetox.context import classify

    if not Path(integrity.__file__).samefile(source / "agentdetox" / "integrity.py"):
        barrier.abort()
        raise RuntimeError("Writers imported a different checkout. Check PYTHONPATH.")
    target = classify(path, project=base / "project")
    if not target or target.kind != "memory":
        barrier.abort()
        raise RuntimeError("Writer is outside protected memory")

    lock = integrity.store_lock
    waits: list[float] = []
    holds: list[float] = []

    @contextlib.contextmanager
    def measured(*args, **kwargs):
        if integrity._lock_depth:
            with lock(*args, **kwargs):
                yield
            return
        start = time.perf_counter()
        entered = None
        try:
            with lock(*args, **kwargs):
                entered = time.perf_counter()
                if hold_ms:
                    time.sleep(hold_ms / 1000)
                yield
        finally:
            end = time.perf_counter()
            waits.append(round(((entered or end) - start) * 1000, 3))
            if entered is not None:
                holds.append(round((end - entered) * 1000, 3))

    integrity.store_lock = measured
    barrier.wait()
    result = dict(wait_ms=waits, hold_ms=holds, completed=0)
    try:
        for version in range(writes):
            path.write_bytes(content(path, version))
            integrity.snapshot([target], roots=[])
            result["completed"] = version + 1
    except (integrity.StoreError, OSError, sqlite3.Error) as exc:
        result["error"] = type(exc).__name__
    (base / path.stem).write_text(json.dumps(result), encoding="utf-8")


def verify(store: Path, paths: list[Path], writes: int) -> dict:
    checkpoints = {}
    try:
        with contextlib.closing(sqlite3.connect((store / "state.sqlite3").as_uri() + "?mode=ro", uri=True)) as db:
            integrity = db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            for name, data in db.execute("SELECT path, checkpoint FROM files"):
                checkpoints[Path(name)] = json.loads(data)["sha256"]
    except (sqlite3.Error, ValueError, KeyError, TypeError):
        integrity = False
    missing_objects = missing_checkpoints = 0
    for path in paths:
        for version in range(writes):
            data = content(path, version)
            digest = hashlib.sha256(data).hexdigest()
            obj = store / "objects" / digest
            missing_objects += not obj.is_file() or obj.read_bytes() != data
        missing_checkpoints += checkpoints.get(path) != digest
    return dict(sqlite_ok=integrity, missing_or_wrong_objects=missing_objects,
                missing_or_wrong_checkpoints=missing_checkpoints)


def run(base: Path, source: Path, writers: int, writes: int, hold_ms: float) -> dict:
    (base / "project").mkdir()
    memory = base / "home" / ".claude" / "projects" / "-proj" / "memory"
    memory.mkdir(parents=True)
    paths = [memory / f"note{i}.md" for i in range(writers)]
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(writers + 1, timeout=60)
    workers = [ctx.Process(target=writer, args=(base, source, path, barrier, writes, hold_ms)) for path in paths]
    start = None
    try:
        for proc in workers:
            proc.start()
        barrier.wait()
        start = time.perf_counter()
        deadline = start + 60 + writers * writes * hold_ms / 1000
        for proc in workers:
            proc.join(max(0, deadline - time.perf_counter()))
    except threading.BrokenBarrierError:
        pass  # Report the failed workers, even if none reached the first write.
    finally:
        for proc in workers:
            if proc.is_alive():
                proc.kill()
            if proc.pid:
                proc.join()
    elapsed = round((time.perf_counter() - start) * 1000, 3) if start is not None else None
    results = []
    for path, proc in zip(paths, workers):
        result = base / path.stem
        if proc.exitcode or not result.is_file():
            results.append(dict(error=f"Worker exited with code {proc.exitcode}"))
        else:
            results.append(json.loads(result.read_text(encoding="utf-8")))
    waits = sorted(t for record in results for t in record.get("wait_ms", []))
    checks = verify(base / "store", paths, writes)
    ok = (all(r.get("completed") == writes == len(r.get("hold_ms", [])) and "error" not in r for r in results)
          and len(waits) == writers * writes and checks["sqlite_ok"]
          and not checks["missing_or_wrong_objects"] and not checks["missing_or_wrong_checkpoints"])
    return dict(ok=ok, **checks, elapsed_ms=elapsed,
                wait_p95_ms=waits[math.ceil(len(waits) * .95) - 1] if waits else None,
                wait_max_ms=max(waits, default=None), results=results)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--writers", type=int, default=8)
    parser.add_argument("--writes", type=int, default=5, help="Snapshots per writer")
    parser.add_argument("--hold-ms", type=float, default=0, help="Synthetic delay inside each acquired lock")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if min(args.writers, args.writes) < 1 or not 0 <= args.hold_ms < math.inf:
        parser.error("Expected positive writer and write counts and a finite, nonnegative delay")
    override = os.environ.get("PYTHONPATH", "").split(os.pathsep)[0]
    source = Path(override or Path(__file__).resolve().parents[1] / "src").resolve()
    if not (source / "agentdetox" / "integrity.py").is_file():
        parser.error("Set PYTHONPATH to the checkout's src directory")
    with tempfile.TemporaryDirectory(prefix="AgentDetox writers ") as tmp:
        report = run(Path(tmp).resolve(), source, args.writers, args.writes, args.hold_ms)
    report.update(source_sha256=source_hash(source), platform=platform.platform(), python=platform.python_version(),
                  writers=args.writers, writes_each=args.writes, synthetic_hold_ms=args.hold_ms)
    data = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(data, encoding="utf-8")
    print(data, end="")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

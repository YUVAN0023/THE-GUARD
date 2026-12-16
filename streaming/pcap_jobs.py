"""In-memory bounded offline PCAP inspection job registry.

Jobs are intentionally ephemeral and never persist PCAP bytes. One process,
two concurrently running jobs maximum. Progress reflects actual parsed bytes.
Not a distributed task queue and not intended for public deployment.
"""
from __future__ import annotations

import threading
import time
import uuid
from copy import deepcopy

from streaming.pcap_inspector import inspect_classic_pcap

_registry: dict[str, dict] = {}
_lock = threading.Lock()
_slots = threading.BoundedSemaphore(2)
MAX_JOBS = 8
EXPIRY_SECONDS = 1800


def _sweep(now: float):
    # Caller holds _lock. Expire only completed/failed jobs, never live work.
    for ident, job in list(_registry.items()):
        if job["status"] in ("completed", "failed") and now - job["updated_monotonic"] >= EXPIRY_SECONDS:
            del _registry[ident]


def create_job(payload: bytes) -> dict:
    if not _slots.acquire(blocking=False):
        raise RuntimeError("Offline inspector is busy (maximum 2 concurrent jobs)")
    try:
        now = time.monotonic()
        ident = str(uuid.uuid4())
        record = {
            "job_id": ident,
            "status": "queued",
            "bytes_total": len(payload),
            "bytes_processed": 0,
            "packets_seen": 0,
            "flows_seen": 0,
            "progress_percent": 0,
            "result": None,
            "error": None,
            "updated_monotonic": now,
        }
        with _lock:
            _sweep(now)
            if len(_registry) >= MAX_JOBS:
                # Retain active work; evict only the oldest completed/failed
                # summary so repeated local inspections remain usable.
                finished = [
                    (key, val["updated_monotonic"])
                    for key, val in _registry.items()
                    if val["status"] in ("completed", "failed")
                ]
                if not finished:
                    raise RuntimeError("Too many active capture jobs")
                oldest = min(finished, key=lambda pair: pair[1])[0]
                del _registry[oldest]
            _registry[ident] = record
        worker = threading.Thread(target=_run, args=(ident, payload), daemon=True, name="guard-pcap-offline")
        worker.start()
        return public_job(ident)
    except BaseException:
        with _lock:
            _registry.pop(locals().get("ident", ""), None)
        _slots.release()
        raise


def _run(job_id: str, payload: bytes) -> None:
    try:
        with _lock:
            _registry[job_id]["status"] = "running"
            _registry[job_id]["updated_monotonic"] = time.monotonic()

        def progress(bytes_processed: int, packets_seen: int, flows_seen: int) -> None:
            with _lock:
                record = _registry[job_id]
                record["bytes_processed"] = bytes_processed
                record["packets_seen"] = packets_seen
                record["flows_seen"] = flows_seen
                record["progress_percent"] = min(100, int(100 * bytes_processed / len(payload)))
                record["updated_monotonic"] = time.monotonic()

        result = inspect_classic_pcap(payload, on_progress=progress)
        with _lock:
            record = _registry[job_id]
            record["status"] = "completed"
            record["progress_percent"] = 100
            record["bytes_processed"] = len(payload)
            record["result"] = result
            record["updated_monotonic"] = time.monotonic()
    except Exception as exc:
        with _lock:
            record = _registry[job_id]
            record["status"] = "failed"
            record["error"] = str(exc)[:280]  # only parser error, not file contents
            record["updated_monotonic"] = time.monotonic()
    finally:
        _slots.release()


def public_job(ident: str) -> dict | None:
    with _lock:
        _sweep(time.monotonic())
        record = _registry.get(ident)
        if record is None:
            return None
        return deepcopy({key: value for key, value in record.items() if key != "updated_monotonic"})

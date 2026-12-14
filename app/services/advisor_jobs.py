"""Run the local language model in a background thread so the web request returns immediately.

On a CPU-only laptop a small model needs one to several minutes; a browser request must not wait for that. The job state
is kept in memory (single API process, like the login rate limiter); the result is stored in the `advisories` table.
"""
from __future__ import annotations

import threading
import time

from app.database import SessionLocal
from app.models import PipelineRun
from app.services import advisor

_LOCK = threading.Lock()
_JOBS: dict[int, dict] = {}


def state(run_id: int) -> dict:
    with _LOCK:
        j = dict(_JOBS.get(run_id) or {"state": "idle"})
    if j.get("state") == "running":
        j["seconds"] = int(time.time() - j["started"])
    return j


def _progress(run_id: int):
    def cb(step: int, total: int, label: str) -> None:
        with _LOCK:
            j = _JOBS.get(run_id)
            if j and j.get("state") == "running":
                j.update(step=step, total=total, label=label)
    return cb


def run_now(run_id: int) -> None:
    """The job body (also called directly by tests)."""
    try:
        with SessionLocal() as db:
            run = db.get(PipelineRun, run_id)
            adv = advisor.ensure_advisory(db, run, use_llm=True, force=True, progress=_progress(run_id))
            db.commit()
            result = {"state": "done", "provider": adv.provider, "error": adv.error or ""}
    except Exception as exc:  # noqa: BLE001 - never let a thread die silently
        result = {"state": "error", "provider": "", "error": f"{exc.__class__.__name__}"}
    with _LOCK:
        _JOBS[run_id] = {**result, "finished": time.time()}


def start(run_id: int) -> bool:
    """False if a job for this run is already running."""
    with _LOCK:
        if (_JOBS.get(run_id) or {}).get("state") == "running":
            return False
        _JOBS[run_id] = {"state": "running", "started": time.time(), "step": 0, "total": 0, "label": ""}
    threading.Thread(target=run_now, args=(run_id,), daemon=True, name=f"advisor-{run_id}").start()
    return True

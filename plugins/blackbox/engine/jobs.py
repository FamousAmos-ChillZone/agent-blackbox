"""The engine's long calls (a graph sync, an agent rescan): each runs on a daemon thread of its own and is asked
again by its id (``jobs.get``) until it is done.

Usage::

    job = JOBS.start("threats.sync", work)   # work() -> None when it succeeded, else an error code (errors.CODES)
    JOBS.get(job.id)                          # -> models.Job (running, done or failed), None for an unknown id

WHY a daemon thread (``spawn_context_thread``, so the profile scope follows) and not a ThreadPoolExecutor: a sync can wait on the network for an hour, and
``concurrent.futures`` joins its workers at interpreter exit, so one stuck job would hold the engine's exit
(LES-PENDING-e2d16b). A job that raises is ``failed`` with ``internal``, never left ``running``. The book keeps the
newest :data:`MAX_JOBS`; an older finished job reads as unknown (404), a running one is never dropped.
"""

from __future__ import annotations

import dataclasses
import logging
import secrets
import threading
import time
from typing import Callable, Optional

from . import models

logger = logging.getLogger(__name__)
#: The most jobs remembered.
MAX_JOBS = 64
Work = Callable[[], Optional[str]]


class JobBook:
    """The jobs one engine process started (module doc)."""

    def __init__(self) -> None:
        self._jobs: dict[str, models.Job] = {}
        self._lock = threading.Lock()

    def start(self, kind: str, work: Work, *, one_at_a_time: bool = False) -> models.Job:
        """Start *work* as a job of *kind*; with *one_at_a_time*, a job of that kind still running is answered instead
        (R2: a second sync asked while one runs is the same sync, not a new watcher)."""
        job = models.Job(id="job_" + secrets.token_hex(8), kind=kind, state="running", started_at=time.time())
        with self._lock:
            running = next((each for each in reversed(self._jobs.values())
                            if one_at_a_time and each.kind == kind and each.state == "running"), None)
            if running is not None:
                return running
            self._jobs[job.id] = job
            self._forget_old()
        # WHY spawn_context_thread: a job reads the config and credentials under the caller's profile scope
        # (ContextVars do not cross a bare Thread); it is still a daemon thread of its own (module doc).
        from agent.memory_provider import spawn_context_thread
        spawn_context_thread(self._run, name=f"blackbox-job-{kind}", daemon=True, args=(job.id, work)).start()
        return job

    def get(self, job_id: str) -> Optional[models.Job]:
        with self._lock:
            return self._jobs.get(job_id)

    def _run(self, job_id: str, work: Work) -> None:
        try:
            error = work()
        except Exception:   # health: allow BLE001 -- a broken job reads failed, never running for ever
            logger.exception("blackbox: engine job %s failed", job_id)
            error = "internal"
        with self._lock:
            self._jobs[job_id] = dataclasses.replace(self._jobs[job_id], state="failed" if error else "done",
                                                     finished_at=time.time(), error_code=error)

    def _forget_old(self) -> None:
        finished = [job_id for job_id, job in self._jobs.items() if job.state != "running"]
        while len(self._jobs) > MAX_JOBS and finished:
            del self._jobs[finished.pop(0)]


__all__ = ["MAX_JOBS", "JobBook", "Work"]

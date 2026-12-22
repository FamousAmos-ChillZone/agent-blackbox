"""One owned DKG snapshot job, with explicit configured-core or independent RPC trust.

--wait waits for fresh inventory coverage; usable rules and full coverage remain
separate facts. The detection backend and community protections are independent of transport.

A NEW job starts only for a reason (BB-120): the first download is not complete, verified assets
changed in the local store, the node's asset list lost assets, or the last job left assets
uncommitted; never on a bare timer over a node that holds the whole graph. Not while the store
answers slowly (a job is heavy work for it), and not again soon after a job failed: the next waits
:data:`BACKOFF_FIRST_SECONDS`, doubling per failure in a row up to :data:`BACKOFF_MAX_SECONDS`,
unless a person runs the sync in a terminal. A job already running is always observed. A failed
job's own reason from the node ("Snapshot recovery incomplete: N/M committed") is kept in the
sync state, where status and health read it.
"""
from __future__ import annotations

import http.client
import json
import sys
import time
from copy import deepcopy
from ..kernel import constants, heavy_job
from ..kernel.bounded_files import atomic_write, read_json_object
from ..kernel.config import load_blackbox_config, reads_graph_directly
from ..kernel.store import StoreClient, current_store_url
from ..kernel.dkg_client import DkgClient, DkgError
from ..kernel.local_http import request
from .. import ruleset
from . import state

PATH = "/api/context-graph/snapshot-sync"
POLL_SECONDS = 2.0
#: What the heavy-job mark says while a snapshot job recovers the store (kernel.heavy_job, BB-120).
SNAPSHOT_JOB = "a DKG snapshot job"
#: Past ``--timeout`` the wait goes on while the job still moves (its reply or the usable rules
#: change), ending after this long without a change or at :data:`CEILING_SECONDS` (FIX-0603:
#: a 4-CPU machine's first sync outlasted a fixed hour while still loading, and was cut off).
STALL_SECONDS = 600.0
#: While ``--wait`` watches a job, its state is printed when it changes and at least this often
#: (BB-120: a 20-minute watch printed nothing).
HEARTBEAT_SECONDS = 60.0
CEILING_SECONDS = 6 * 3600.0
#: After a failed job the next one waits this long, doubling per failure in a row up to the
#: most (BB-120: a job failing every 20 minutes kept a busy store busy). Kept in BACKOFF_NAME.
BACKOFF_FIRST_SECONDS = 20 * 60.0
BACKOFF_MAX_SECONDS = 4 * 3600.0
BACKOFF_NAME = "snapshot-job-backoff.json"
#: A cheap store read slower than this means the store is busy or recovering: no new job then.
BUSY_READ_SECONDS = 2.0
#: The longest node reason kept in the sync state.
NODE_REASON_CHARS = 200


class SnapshotSyncClient(DkgClient):
    """Bounded local operator transport, separate from the detection read client."""
    def __init__(self, cfg):
        super().__init__(url=ruleset.local_graph_url(cfg.dkg_url), dkg_home=cfg.dkg_home)

    def request(self, method, path, body=None, timeout=15):
        if (method, path) not in {("GET", PATH), ("POST", PATH)}:
            raise DkgError("SNAPSHOT_ROUTE_REFUSED")
        data, headers = self.encoded(method, path, body)
        try:
            code, raw = request(self.url, method, path, data, headers,
                                deadline=time.monotonic() + (timeout or 15), max_bytes=65536)
            if code >= 300:
                raise DkgError("DKG_UPGRADE_REQUIRED" if code == 404 else "SNAPSHOT_REQUEST_REFUSED", status_code=code)
            reply = json.loads(raw)
            if not isinstance(reply, dict):
                raise ValueError
            return reply
        except (ValueError, OSError, http.client.HTTPException) as exc:
            raise DkgError("SNAPSHOT_UNAVAILABLE") from exc


def sync(args):
    cfg = load_blackbox_config()
    return run(SnapshotSyncClient(cfg), cfg, args)


class _Progress:
    """Owned observation state; sampled rules and full coverage stay distinct."""
    def __init__(self, cfg):
        self.cfg, self.job_id, self.usable, self.cursor = cfg, None, None, {}
        self.readiness_state, self.readiness_error, self.coverage = "pending", "", {}
        self.next_compile = 0.0

    def record(self, status, phase, *, error="", result=None):
        result = self.coverage if result is None else result
        state.write(status, context_graph_id=self.cfg.context_graph_id, phase=phase,
                    chain_evidence_mode=self.cfg.snapshot_sync.mode, job_id=self.job_id,
                    public_entries=self.usable, count_kind=state.count_kind(reads_graph_directly(self.cfg)),
                    detection_ready=self.readiness_state == "ready", graph_complete=result.get("current") is True,
                    readiness_state=self.readiness_state, readiness_error=self.readiness_error,
                    complete=result.get("current") is True,
                    assets=result.get("assets"), committed=result.get("committed"),
                    snapshot_digest=result.get("snapshotDigest"), error=error)


def _matches_requested_scope(request, payload):
    # New daemons echo their resolved transport even when the caller omitted it.
    # Only this known selection is additive; all authority fields remain exact.
    if not isinstance(request, dict):
        return False
    if request == payload:
        return True
    return ("transport" not in payload and request.get("transport") in ("exact", "bulk")
            and request == {**payload, "transport": request["transport"]})


class _NotStarted(Exception):
    """No new snapshot job is started; the message says why (module doc)."""


def _why_not_start(cfg) -> str:
    """Why no NEW job is started now ("" = start one): no reason for one, a busy store, or a back-off."""
    scope = getattr(ruleset.peek(cfg), "verified_scope", None)
    if not _reason_for_job(cfg, scope):
        return "the node holds every verified asset Blackbox knows of, and none changed"
    busy = _store_busy(cfg, scope)
    if busy:
        return f"the node's store is busy or recovering ({busy}); the next sync tries again"
    # WHY a terminal goes ahead: the person asked for this sync now; the dashboard's automatic
    # sync runs with no terminal (stdin closed), and it is the loop the back-off is for.
    return "" if sys.stdin.isatty() else _backoff()


def _reason_for_job(cfg, scope) -> str:
    """Why the node needs a snapshot job ("" = it does not)."""
    if ruleset.live.first_load.still_loading(cfg.context_graph_id):
        return "the first download is not complete"
    if scope is None or not getattr(scope, "ready", False):
        return "no verified scope yet"
    changed = ruleset.live.content_changed(scope.asset_facts, scope.changed_assets)
    if changed:
        return f"{len(changed)} verified asset(s) changed in the local store"
    if scope.listing_problem:
        return "the node's verified asset list lost assets"
    last = state.read_for_graph(cfg.context_graph_id)
    if isinstance(last.get("assets"), int) and isinstance(last.get("committed"), int) and last["committed"] < last["assets"]:
        return f"the last job committed {last['committed']} of {last['assets']} assets"
    return ""


def _store_busy(cfg, scope) -> str:
    """Why the store reads as busy ("" = it answered at once, or there is nothing to ask). One
    EXISTS read of one verified asset, a shape the read front relays."""
    graphs = sorted(getattr(scope, "assertion_graphs", None) or ())
    if not graphs or not getattr(scope, "store_url", ""):
        return ""
    started = time.monotonic()
    answer = StoreClient(current_store_url(scope.store_url)).select(
        ruleset.live.asset_presence_query(graphs[:1]), timeout=2 * BUSY_READ_SECONDS)
    took = time.monotonic() - started
    if not answer.known:
        return f"a read did not answer: {answer.reason}"
    return f"a read took {took:.1f} s" if took > BUSY_READ_SECONDS else ""


def _backoff() -> str:
    """Why the last failed job holds a new one back ("" = it does not)."""
    record = read_json_object(constants.blackbox_home() / BACKOFF_NAME) or {}
    failures, failed_at = int(record.get("failures") or 0), float(record.get("failed_at") or 0.0)
    if failures < 1:
        return ""
    until = failed_at + min(BACKOFF_MAX_SECONDS, BACKOFF_FIRST_SECONDS * 2 ** (failures - 1))
    if time.time() >= until:
        return ""
    return (f"the last DKG snapshot job failed at {_utc(failed_at)} ({record.get('reason') or 'no reason given'}); "
            f"the next try is after {_utc(until)} (run `blackbox sync --wait` in a terminal to try now)")


def _note_job(failed_reason: str = "") -> None:
    """Record a job's outcome for :func:`_backoff`: a failure counts one more in a row, a success clears."""
    path = constants.blackbox_home() / BACKOFF_NAME
    record = read_json_object(path) or {}
    if not failed_reason and not record:
        return
    new = ({"failures": int(record.get("failures") or 0) + 1, "failed_at": time.time(), "reason": failed_reason}
           if failed_reason else {})
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(path, json.dumps(new))


def _utc(at: float) -> str:
    return time.strftime("%H:%M UTC", time.gmtime(at))


def _node_reason(job) -> str:
    """The node's own words for a failed job (one line, bounded), or ""."""
    result = job.get("result") if isinstance(job.get("result"), dict) else {}
    said = job.get("error") or result.get("error")
    return " ".join(said.split())[:NODE_REASON_CHARS] if isinstance(said, str) else ""


def _start(client, payload, why_not=lambda: ""):
    # Check capability before starting a transfer. Never silently fall back.
    job = client.request("GET", PATH)
    if payload.get("sourcePolicy"):
        capabilities = job.get("capabilities")
        if not isinstance(capabilities, dict) or not isinstance(capabilities.get("sourcePolicies"), list):
            raise DkgError("DKG_UPGRADE_REQUIRED")
        if payload["sourcePolicy"] not in capabilities["sourcePolicies"]:
            raise DkgError("DKG_UPGRADE_REQUIRED")
    if job.get("state") not in {"idle", "running", "complete", "failed"}:
        raise DkgError("SNAPSHOT_RESPONSE_INVALID")
    if job["state"] == "running":
        if not _matches_requested_scope(job.get("request"), payload):
            raise DkgError("ANOTHER_SNAPSHOT_JOB_IS_RUNNING")
    else:
        why = why_not()
        if why:
            raise _NotStarted(why)
        job = client.request("POST", PATH, payload)
        if not _matches_requested_scope(job.get("request"), payload):
            raise DkgError("SNAPSHOT_JOB_CHANGED")
    if not isinstance(job.get("id"), str) or not job["id"]:
        raise DkgError("SNAPSHOT_RESPONSE_INVALID")
    return job


def _registered_sources_valid(result, payload):
    if not payload.get("sourcePolicy"):
        return True
    peers = result.get("selectedCorePeerIds")
    if (result.get("sourcePolicy") != payload["sourcePolicy"] or not isinstance(peers, list)
            or not 1 <= len(peers) <= 4
            or any(not isinstance(p, str) or not p or len(p) > 256 for p in peers)
            or len(set(peers)) != len(peers)):
        return False
    return (payload["mode"] != "core-cache" or
            all(result.get(key) in peers for key in ("sourceCore", "coverageSourceCore")))


def _observe(job, payload, progress, args):
    if job.get("id") != progress.job_id or job.get("request") != payload:
        raise DkgError("SNAPSHOT_JOB_CHANGED")
    if job.get("state") == "failed":
        reason = _node_reason(job)
        raise DkgError(f"SNAPSHOT_RECOVERY_FAILED: {reason}" if reason else "SNAPSHOT_RECOVERY_FAILED")
    if job.get("state") not in {"running", "complete"}:
        raise DkgError("SNAPSHOT_RESPONSE_INVALID")
    if job["state"] == "complete":
        result = job.get("result")
        if (not isinstance(result, dict) or result.get("mode") != payload["mode"]
                or result.get("completeAsOfSnapshot") is not True
                or type(result.get("assets")) is not int or result["assets"] < 0
                or result.get("committed") != result["assets"]
                or not _registered_sources_valid(result, payload)):
            raise DkgError("SNAPSHOT_RESPONSE_INVALID")
        if not progress.coverage:
            # Completion needs a fresh sample, not whichever trailing page the
            # in-flight observer happened to reach, nor an earlier positive.
            progress.cursor.clear()
        progress.coverage = result
    try:
        _read_rules(progress, complete=bool(progress.coverage))
        progress.readiness_error = ""
        progress.readiness_state = ("ready" if progress.usable > 0 else
                                    "empty" if progress.cursor.get("exhausted", True) else "pending")
    except (DkgError, ruleset.RulesetRefreshUnavailable, ruleset.RulesetRefreshIncomplete) as exc:
        progress.usable = None
        progress.readiness_state = "unavailable"
        progress.readiness_error = getattr(exc, "code", "QUERY_UNAVAILABLE")
    if job["state"] != "complete":
        return None
    result = progress.coverage
    complete = result.get("current") is True
    if (complete and getattr(args, "require_rules", False) and getattr(args, "wait", False)
            and progress.readiness_state in {"unavailable", "pending"}):
        # Retry only local reads within the original observation deadline. The
        # owned network job remains complete; never start another transfer.
        return None
    progress.record("complete" if complete else "partial", "snapshot-coverage-checked", result=result)
    if complete:
        _note_job()
    print(f"Snapshot coverage: {result['committed']}/{result['assets']} assets; "
          f"current={complete}; usable rule sample={progress.usable if progress.usable is not None else 'unavailable'}.")
    return 0 if complete and (progress.readiness_state == "ready" or not getattr(args, "require_rules", False)) else 2


def _read_rules(progress, *, complete):
    cfg = progress.cfg
    if reads_graph_directly(cfg):
        progress.usable = ruleset.ready_sample(cfg, cursor=progress.cursor)
        if complete:
            ruleset.refresh_direct_community(cfg)
        return
    # Never issue a full export every two-second progress poll. At the coverage
    # barrier force a new generation, so a pre-completion cache is not proof.
    if not complete and time.monotonic() < progress.next_compile:
        return
    progress.next_compile = time.monotonic() + 30.0
    client = DkgClient.for_config(cfg)
    compiled = ruleset.refresh(cfg, client, wait_for_lock=False, force_query=complete)
    progress.usable = compiled.source_count("public")


class _Wait:
    """How long ``run`` keeps observing: the *budget* (``--timeout``), then on while the job still
    moves — a progress-aware wait, never a fixed cut-off for a transfer whose length depends on the
    machine (the lesson of the installer's DKG wait, FIX-0268)."""

    def __init__(self, budget: float):
        self.started = time.monotonic()
        self.budget = budget
        self.last_change = self.started
        self.last_seen: object = None

    def goes_on(self, job, progress) -> bool:
        now = time.monotonic()
        seen = (json.dumps({k: v for k, v in job.items() if k not in ("id", "request")}, sort_keys=True, default=str),
                progress.usable)
        if seen != self.last_seen:
            self.last_seen, self.last_change = seen, now
        if now - self.started >= max(self.budget, CEILING_SECONDS):
            return False
        return now - self.started < self.budget or now - self.last_change < STALL_SECONDS


class _Heartbeat:
    """Prints what a ``--wait`` waits for: when it changes, and at least every :data:`HEARTBEAT_SECONDS`."""

    def __init__(self, started: float):
        self.started, self.said, self.said_at = started, "", 0.0

    def say(self, what: str) -> None:
        now = time.monotonic()
        if what != self.said or now - self.said_at >= HEARTBEAT_SECONDS:
            print(f"Waiting: {what} ({int((now - self.started) // 60)} min so far).", flush=True)
            self.said, self.said_at = what, now


def _waiting_for(job, progress) -> str:
    """One line on the job being watched: its state, and once the graph is covered, the local rules."""
    what = f"the DKG snapshot job is {job.get('state') or 'starting'}"
    if progress.coverage:
        what += "; the graph is covered, the local rules are being made ready"
    return what + (f" ({progress.readiness_error})" if progress.readiness_error else "")


def _job_ended(outcome: int) -> int:
    """The snapshot job ended (or the node refused it): the store's timed readers run again (BB-120); *outcome*."""
    heavy_job.clear()
    return outcome


def run(client, cfg, args):
    settings = cfg.snapshot_sync
    if settings is None:
        raise ValueError("A snapshot sync requires configured core trust")
    payload = {"contextGraphId": cfg.context_graph_id, "onChainId": settings.on_chain_id,
               "trustedCorePeerIds": list(settings.trusted_core_peers), "mode": settings.mode}
    if settings.source_policy:
        payload["sourcePolicy"] = settings.source_policy
    wait = _Wait(max(1.0, float(getattr(args, "timeout", 3600) or 3600)))
    progress = _Progress(cfg)
    heartbeat = _Heartbeat(wait.started)
    try:
        job = _start(client, payload, lambda: _why_not_start(cfg))
        progress.job_id = job["id"]
        # Pin the validated descriptor, including any selected transport, for
        # every subsequent poll. Never normalize away a mid-job change.
        payload = deepcopy(job["request"])
        while wait.goes_on(job, progress):
            outcome = _observe(job, payload, progress, args)
            if outcome is not None:
                return _job_ended(outcome)
            heavy_job.write(SNAPSHOT_JOB)   # BB-120: the timed readers wait while the job loads the store
            progress.record("partial" if progress.coverage else "running",
                            "awaiting-local-rule-readiness" if progress.coverage else "recovering-core-snapshot",
                            error=progress.readiness_error)
            if not getattr(args, "wait", False):
                progress.record("partial", "snapshot-job-running")
                print("The DKG snapshot job is running. Run sync --wait to observe its coverage result.")
                return 0
            heartbeat.say(_waiting_for(job, progress))
            time.sleep(POLL_SECONDS)
            job = client.request("GET", PATH)
        progress.record("partial", "rule-readiness-timeout" if progress.coverage else "snapshot-observation-timeout",
                        error=progress.readiness_error or ("Local rule readiness was not established" if progress.coverage
                                                          else "The owned DKG job may still be running"))
        return 2
    except _NotStarted as why:
        # The record of the last job stays as it was: health keeps saying how that one ended.
        print(f"No DKG snapshot job started: {why}.")
        return 0
    except DkgError as exc:
        # Detailed peer/endpoint errors stay in the DKG log; the node's own reason for a failed job is kept.
        progress.record("failed", "snapshot-recovery-unavailable", error=str(exc))
        if str(exc).startswith("SNAPSHOT_RECOVERY_FAILED"):
            _note_job(str(exc).partition(": ")[2] or "SNAPSHOT_RECOVERY_FAILED")
        print(f"Snapshot sync unavailable: {exc}")
        return _job_ended(2)
    except KeyboardInterrupt:
        progress.record("partial", "snapshot-observation-cancelled", error="The owned DKG job may still be running")
        return 130

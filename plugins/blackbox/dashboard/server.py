"""Standalone Blackbox dashboard — a tiny FastAPI app bound to loopback.

Routes:

* ``GET /``                 → the single-page ``static/index.html``.
* ``GET /fonts/{name}``     → allowlisted, self-hosted brand fonts.
* ``GET /api/findings``     → findings.jsonl, newest-first, paged.
* ``GET /api/graph-status`` → curated threat counts + last sync + ruleset counts.
* ``GET /api/reports``      → recent outbound sightings from the community graph.
* ``GET /api/agents``       → distinct threat reporters + this node's own agent.
* ``GET /api/graph``        → threat entities from the VM, SWM, or WM view.

FastAPI/uvicorn come from the hermes ``[web]`` extra, imported lazily. Loopback only.
"""

from __future__ import annotations

import logging
import os
import socket
import subprocess
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any

from ..kernel import constants, sparql_text, threat_ids
from ..kernel.host_command import hermes_argv
from .. import attach, engine, sync
from . import (v1_routes, activity_routes, graph_status, page_routes, settings_routes, agent_coverage_routes, agent_hooks_routes, approval_routes, community_routes, direct_reads, docs_routes, frame_guard, graph_pages, guard_routes, lifecycle, model_connect_routes,
               notify_routes, playground_routes, protection_routes, security_routes, session_gate, shields_routes, sync_meter, sync_timing, verified_listing_routes)
from .assistant import runner as assistant_runner
from .graph_pages import _balanced_graph_entries, _graph_entries
from ..kernel.node_probe import NodeReadCache, RepeatGate
from .threat_detail_fields import DETAIL_FIELDS
from .safe_payloads import graph_tier_item, safe_text

logger = logging.getLogger(__name__)

_SLOW_NODE_READ_SEC = 10.0   # a cached node read slower than this is logged (KI-335)
_RULESET_EMPTY_RETRY_SEC = 10.0
_RULESET_MIN_RETRY_SEC = 5.0
# A complete VM refresh pages through every curated rule. On a large graph it
# can take several minutes and saturate Blazegraph, so never repeat it on the
# dashboard's short status-poll interval. Manual sync remains available.
_RULESET_HEAVY_REFRESH_MIN_SEC = 15 * 60.0
_BLACKBOX_PROFILE = constants.BLACKBOX_CHAT_PROFILE
_BLACKBOX_RUNTIME_HOST = "127.0.0.1"
_BLACKBOX_RUNTIME_PORT = 9121
_BLACKBOX_RESTART_DELAY_SEC = 2.0

#: The sub-packages that add their own routes and pages, each through ``register(app, swr)``.
_ROUTE_PACKAGES = (v1_routes, shields_routes, docs_routes, playground_routes, model_connect_routes, agent_coverage_routes, guard_routes, agent_hooks_routes, approval_routes, notify_routes, protection_routes, security_routes, verified_listing_routes)


def _blackbox_runtime_argv(port: int = _BLACKBOX_RUNTIME_PORT) -> list[str]:
    """Command for the dashboard-owned, profile-isolated Agent Blackbox backend."""
    return hermes_argv("--profile", _BLACKBOX_PROFILE, "serve", "--host", _BLACKBOX_RUNTIME_HOST,
                       "--port", str(int(port)), "--isolated")


def _blackbox_runtime_env() -> dict[str, str]:
    """Build a clean named-profile environment without changing the parent."""
    env = dict(os.environ)
    # The explicit --profile selector must win even when Blackbox itself was
    # launched from another Hermes profile.
    env.pop("HERMES_HOME", None)
    return env


def _port_is_listening(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=0.2):
            return True
    except OSError:
        return False


def _workspace_key(value: Any) -> str:
    """Normalize a local profile path for stable cross-log matching."""
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return os.path.normcase(os.path.realpath(os.path.expanduser(text)))
    except Exception:
        return os.path.normcase(text)


def _profile_activity_state(
    attach_rows: list[dict[str, Any]],
    audit_rows: list[dict[str, Any]],
    finding_rows: list[dict[str, Any]],
) -> dict[tuple[str, str], dict[str, Any]]:
    """Aggregate local activity and findings by framework *and* workspace.

    Older rows predate workspace attribution. They are assigned exactly once
    to the first (canonical/default) protected workspace for that framework,
    rather than copied onto every attached profile.
    """
    states: dict[tuple[str, str], dict[str, Any]] = {}
    canonical: dict[str, tuple[str, str]] = {}
    for row in attach_rows:
        if not row.get("target") or not attach.is_protected(row):
            continue
        framework = str(row.get("kind") or "").lower()
        workspace = _workspace_key(row.get("target"))
        if not framework or not workspace:
            continue
        key = (framework, workspace)
        states.setdefault(key, {"is_active": False, "findings": 0})
        canonical.setdefault(framework, key)

    legacy_active: set[str] = set()
    legacy_findings: dict[str, int] = {}

    def _identity(row: dict[str, Any]) -> tuple[str, str]:
        detail = row.get("detail") if isinstance(row.get("detail"), dict) else {}
        finding = row.get("finding") if isinstance(row.get("finding"), dict) else {}
        framework = str(
            row.get("framework") or finding.get("framework") or "hermes"
        ).lower()
        workspace = _workspace_key(
            row.get("workspace") or finding.get("workspace") or detail.get("workspace")
        )
        return framework, workspace

    for row in audit_rows:
        framework, workspace = _identity(row)
        key = (framework, workspace)
        if workspace and key in states:
            states[key]["is_active"] = True
        elif not workspace and framework in canonical:
            legacy_active.add(framework)

    for row in finding_rows:
        framework, workspace = _identity(row)
        key = (framework, workspace)
        if workspace and key in states:
            states[key]["is_active"] = True
            states[key]["findings"] += 1
        elif not workspace and framework in canonical:
            legacy_active.add(framework)
            legacy_findings[framework] = legacy_findings.get(framework, 0) + 1

    for framework, key in canonical.items():
        if framework in legacy_active:
            states[key]["is_active"] = True
        states[key]["findings"] += legacy_findings.get(framework, 0)
    return states


def create_app(*, manage_blackbox: bool = False):
    """Build and return the FastAPI application."""
    from fastapi import Body, FastAPI, Query
    from fastapi.responses import JSONResponse

    from .. import audit, community, ruleset
    from ..kernel.dkg_client import extract_binding

    app = FastAPI(title="Agent Blackbox", docs_url=None, redoc_url=None)
    _wiring = app.state.wiring = engine.Wiring()   # the run's one settings reader, node clients and node probe (I2)

    # Browser-boundary hardening (KI-028 / LES-006): Host + Origin allowlist and a per-process change
    # token on every state-changing request, given only to a browser the person paired (session_gate).
    session_gate.install(app)   # loopback Hosts only
    frame_guard.install(app)   # outermost: no other page frames the dashboard, refusals included (clickjacking)

    _rescan_state: dict[str, Any] = {"stop": False}   # the background loops' "shutting down" flag
    _agent_rescan = agent_coverage_routes.AgentRescan(stopped=lambda: _rescan_state["stop"])
    _blackbox_stop = threading.Event()
    _blackbox_state: dict[str, Any] = {
        "process": None,
        "thread": None,
        "ready": False,
        "error": "",
        "lock": threading.Lock(),
    }

    def _blackbox_profile_dir() -> Path:
        from hermes_cli.profiles import get_profile_dir

        return get_profile_dir(_BLACKBOX_PROFILE)

    def _set_blackbox_state(**updates: Any) -> None:
        with _blackbox_state["lock"]:
            _blackbox_state.update(updates)

    def _blackbox_snapshot() -> dict[str, Any]:
        with _blackbox_state["lock"]:
            process = _blackbox_state.get("process")
            return {
                "managed": bool(manage_blackbox),
                "ready": bool(_blackbox_state.get("ready")),
                "error": str(_blackbox_state.get("error") or ""),
                "pid": process.pid if process is not None and process.poll() is None else None,
                "profile": _BLACKBOX_PROFILE,
                "host": _BLACKBOX_RUNTIME_HOST,
                "port": _BLACKBOX_RUNTIME_PORT,
            }

    def _blackbox_runtime_loop() -> None:
        """Keep one dashboard-owned Agent Blackbox backend alive, fail-open.

        This supervisor only terminates the exact ``Popen`` child it created.
        An occupied port is treated as a conflict; it never searches for or
        stops an unrelated process.
        """
        profile_dir = _blackbox_profile_dir()
        if not profile_dir.is_dir():
            _set_blackbox_state(error="Agent Blackbox profile is not installed")
            logger.warning("agent blackbox runtime: profile not found at %s", profile_dir)
            return
        log_dir = profile_dir / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / "blackbox-dashboard-runtime.log"

        while not _blackbox_stop.is_set():
            if _port_is_listening(_BLACKBOX_RUNTIME_HOST, _BLACKBOX_RUNTIME_PORT):
                _set_blackbox_state(
                    ready=False,
                    error=f"Port {_BLACKBOX_RUNTIME_PORT} is already in use",
                )
                logger.warning(
                    "agent blackbox runtime: port %d is occupied; leaving its process untouched",
                    _BLACKBOX_RUNTIME_PORT,
                )
                _blackbox_stop.wait(_BLACKBOX_RESTART_DELAY_SEC)
                continue

            process = None
            try:
                with log_path.open("a", encoding="utf-8") as log_handle:
                    process = subprocess.Popen(
                        _blackbox_runtime_argv(),
                        cwd=str(attach.repo_root()),
                        env=_blackbox_runtime_env(),
                        stdin=subprocess.DEVNULL,
                        stdout=log_handle,
                        stderr=subprocess.STDOUT,
                    )
                    _set_blackbox_state(process=process, ready=False, error="")
                    logger.info(
                        "agent blackbox runtime: started pid %d on %s:%d",
                        process.pid,
                        _BLACKBOX_RUNTIME_HOST,
                        _BLACKBOX_RUNTIME_PORT,
                    )

                    deadline = time.monotonic() + 30.0
                    while (
                        not _blackbox_stop.is_set()
                        and process.poll() is None
                        and time.monotonic() < deadline
                    ):
                        if _port_is_listening(_BLACKBOX_RUNTIME_HOST, _BLACKBOX_RUNTIME_PORT):
                            _set_blackbox_state(ready=True, error="")
                            break
                        _blackbox_stop.wait(0.2)
                    else:
                        if process.poll() is None and not _blackbox_stop.is_set():
                            _set_blackbox_state(error="Agent Blackbox runtime did not become ready")

                    while not _blackbox_stop.is_set() and process.poll() is None:
                        _blackbox_stop.wait(0.5)
            except Exception as exc:  # pragma: no cover - fail open
                _set_blackbox_state(ready=False, error=str(exc))
                logger.warning("agent blackbox runtime: failed to start: %s", exc)
            finally:
                if process is not None and process.poll() is None and _blackbox_stop.is_set():
                    # Only the child created above is in scope for shutdown.
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=2)
                exit_code = process.poll() if process is not None else None
                _set_blackbox_state(process=None, ready=False)
                if process is not None and not _blackbox_stop.is_set():
                    _set_blackbox_state(error=f"Agent Blackbox runtime exited with code {exit_code}")
                    logger.warning(
                        "agent blackbox runtime: pid %d exited with code %s; restarting",
                        process.pid,
                        exit_code,
                    )
            if not _blackbox_stop.is_set():
                _blackbox_stop.wait(_BLACKBOX_RESTART_DELAY_SEC)

    def _ruleset_sync_loop() -> None:
        """Keep verified VM threat rows network-synced while the dashboard runs.

        ``sync_interval`` is a period, not a post-sync sleep: the sync's own
        duration is deducted from the wait so a refresh *starts* every
        ``sync_interval`` seconds even when the sync itself is slow."""
        last_total: Any = None
        growth = ruleset.GrowthWatch.for_config(_wiring.config)   # new verified assets: refresh now, not hourly
        first_cfg = _wiring.config()   # KI-205: a never-compiled home refreshes soon, not in an hour
        initial_interval = sync_timing.initial_sync_delay(first_cfg, ruleset.peek(first_cfg), _RULESET_MIN_RETRY_SEC, _RULESET_EMPTY_RETRY_SEC)
        if sync_timing.wait_or_wake(initial_interval, lambda: _rescan_state["stop"], lambda: growth.check() and ruleset.request_refresh_now(_wiring.config())):
            return
        while not _rescan_state["stop"]:
            wait = _RULESET_EMPTY_RETRY_SEC
            started = time.monotonic()
            try:
                cfg = _wiring.config()
                result = sync.run_once(lambda: cfg, ruleset)
                counts = result
                total = int(counts.get("total") or 0)
                public = int(counts.get("public") or 0)
                community = int(counts.get("community") or 0)
                elapsed = time.monotonic() - started
                wait = sync_timing.next_sync_delay(cfg, ruleset.peek(cfg), elapsed, _RULESET_MIN_RETRY_SEC)
                if public == 0:
                    wait = min(_RULESET_EMPTY_RETRY_SEC, wait)
                if total != last_total:
                    logger.info(
                        "blackbox automatic graph sync: %d rule(s), %d public, %d community; next sync in %.0fs",
                        total,
                        public,
                        community,
                        wait,
                    )
                    last_total = total
                else:
                    logger.debug(
                        "blackbox automatic graph sync: %d rule(s), %d public, %d community; next sync in %.0fs",
                        total,
                        public,
                        community,
                        wait,
                    )
            except Exception as exc:  # pragma: no cover - fail open
                logger.debug("blackbox automatic graph sync: iteration failed: %s", exc)
                wait = _RULESET_EMPTY_RETRY_SEC
            if sync_timing.wait_or_wake(wait, lambda: _rescan_state["stop"], lambda: growth.check() and ruleset.request_refresh_now(_wiring.config())):
                return

    @lifecycle.on_startup(app)
    def _start_rescanner() -> None:
        threading.Thread(target=_agent_rescan.loop, name="blackbox-rescan", daemon=True).start()
        logger.info("blackbox rescan: background thread started")
        threading.Thread(target=_ruleset_sync_loop, name="blackbox-ruleset-sync", daemon=True).start()
        logger.info("blackbox automatic graph sync: background thread started")
        if manage_blackbox:
            blackbox_thread = threading.Thread(
                target=_blackbox_runtime_loop,
                name="agent-blackbox-runtime",
                daemon=True,
            )
            _set_blackbox_state(thread=blackbox_thread)
            blackbox_thread.start()
            logger.info("agent blackbox runtime: supervisor started")

    @lifecycle.on_shutdown(app)
    def _stop_rescanner() -> None:
        _rescan_state["stop"] = True
        _blackbox_stop.set()
        with _blackbox_state["lock"]:
            blackbox_process = _blackbox_state.get("process")
            blackbox_thread = _blackbox_state.get("thread")
        if blackbox_process is not None and blackbox_process.poll() is None:
            # Wake the supervisor immediately; it still owns final reap/kill.
            blackbox_process.terminate()
        if blackbox_thread is not None:
            blackbox_thread.join(timeout=6)

    _PREFIX = sparql_text.GUARDIAN_PREFIX + " "

    # ---- non-blocking node reads -------------------------------------------
    # Node-backed reads are served stale-while-revalidate: the handler returns
    # the last good value instantly while a background thread recomputes it, and
    # every node call is gated on a cached liveness probe. A slow or dead node
    # never makes a poll wait. TTLs are generous: the poll serves from cache, so
    # the node is queried at most once per TTL per key, and graph data changes
    # slowly enough that ~20s of staleness is invisible.
    _SWR_TTL = 20.0         # refresh a cached node read at most this often
    # Node liveness: cached, debounced, and its outages logged (KI-335). The
    # 5 s check timeout stays generous — /api/status can take a couple of
    # seconds under load, and the debounce absorbs one check that still misses.
    _liveness = _wiring.liveness
    _node_reachable = _wiring.node_reachable
    _node_read_log = RepeatGate()
    _node_reads = NodeReadCache(default_ttl=_SWR_TTL, slow_seconds=_SLOW_NODE_READ_SEC, log_gate=_node_read_log)
    _swr, _swr_store = _node_reads.get, _node_reads.store

    def _community_read(cfg: Any) -> Any:
        """THE community read behind every dashboard statistic (R0d): the whole verified
        CommunityRead (reports counted by signer; disputes, curator view, budget — R2), or
        None before the first lands; stale-while-revalidate, so it never blocks a request."""
        def _load() -> Any:
            if not getattr(cfg, "context_graph_id", "") or not _node_reachable(cfg):
                return None   # keep the cached value; retry next poll
            try:
                read = community.read_verified_reports(_wiring.graph_client(cfg), cfg)
                return read if read.available else None  # unavailable: keep cached
            except Exception as exc:  # pragma: no cover - fail open
                logger.debug("blackbox dashboard: community read failed: %s", exc)
                return None
        return _swr("community:verified", _load, None)

    def _verified_reports(cfg: Any) -> list[Any]:
        read = _community_read(cfg)
        return list(read.reports) if read is not None else []

    page_routes.register(app)   # the page shell, its brand assets, fonts and vendored bundle (I3)

    settings_routes.register(app, _swr_store)   # GET/POST /api/settings (I3)

    assistant_runner.register(app)   # POST /api/blackbox-chat (I3)

    activity_routes.register(app)   # the findings, the activity trail and the sessions (I3)

    graph_status.register(app, _swr, _node_reachable)   # GET /api/graph-status (I3)

    @app.get("/api/agents")
    def agents() -> Any:
        """Local protected agents (``agents``) + community-graph reporters
        (``community_agents``, see :mod:`..community.graph_stats`).

        A "protected agent" is any framework that has written findings into this
        shared blackbox home. Each is shown separately even when several share
        one node wallet, so a Hermes and an OpenClaw on one machine are two
        agents. Fail-open.
        """
        cfg = _wiring.config()
        # Keyed by (framework, lowercased-address) so the same wallet under two
        # frameworks shows as two agents, and the same wallet+framework folds.
        found: dict[tuple, dict[str, Any]] = {}

        # This node's wallet, shared by every local framework. Live node call,
        # so served through the SWR cache.
        def _load_identity() -> Any:
            if not _node_reachable(cfg):
                return None   # retry next poll; don't cache a "down" as empty
            try:
                ident = _wiring.graph_client(cfg).agent_identity() or {}
                return str(ident.get("agentAddress") or ident.get("agentDid") or "")
            except Exception as exc:  # pragma: no cover - fail open
                logger.debug("blackbox dashboard: agent identity failed: %s", exc)
                return None
        local_addr = _swr("agent-identity", _load_identity, "") or ""

        attach_state: dict[str, list[dict[str, Any]]] = {"hermes": [], "openclaw": []}
        try:
            attach_state = attach.attach_all(dry_run=True)
        except Exception as exc:  # pragma: no cover - fail open
            logger.debug("blackbox dashboard: attach-state enumeration failed: %s", exc)
        attach_rows = attach_state.get("hermes", []) + attach_state.get("openclaw", [])
        known_local_fw = {
            str(row.get("kind") or "").lower()
            for row in attach_rows
            if row.get("target")
        }
        protected_local_fw = {
            str(row.get("kind") or "").lower()
            for row in attach_rows
            if row.get("target") and attach.is_protected(row)
        }

        # Read local evidence once, then split it by framework + workspace.
        # Legacy rows without a workspace are attributed once to the default
        # protected profile by _profile_activity_state.
        try:
            local_fw = audit.local_active_frameworks()
        except Exception:  # pragma: no cover - fail open
            local_fw = []
        # KI-031: bounded reads — the logs are size-capped on disk (~an order
        # of 20k lines max after trim), so 50k covers the whole file without
        # ever inviting a hostile/huge log to occupy request memory.
        try:
            audit_rows = audit.read_audit(limit=50_000)
        except Exception:  # pragma: no cover - fail open
            audit_rows = []
        counts_by_fw: dict[str, int] = {}
        try:
            finding_rows = audit.read_findings(limit=50_000)
            for row in finding_rows:
                fw = (row.get("framework") or "hermes").lower()
                counts_by_fw[fw] = counts_by_fw.get(fw, 0) + 1
        except Exception:  # pragma: no cover - fail open
            finding_rows = []
        profile_state = _profile_activity_state(attach_rows, audit_rows, finding_rows)
        blackbox_runtime = _blackbox_snapshot()
        blackbox_workspace = _workspace_key(_blackbox_profile_dir())
        blackbox_host_workspace = _workspace_key(constants.hermes_home())
        if blackbox_runtime["ready"]:
            blackbox_key = ("hermes", blackbox_workspace)
            if blackbox_key in profile_state:
                # The supervised backend is direct liveness evidence for this
                # exact profile even before its next audited chat turn.
                profile_state[blackbox_key]["is_active"] = True
        for fw in local_fw:
            if fw in known_local_fw and fw not in protected_local_fw:
                continue
            key = (fw, local_addr.lower())
            found[key] = {
                "framework": fw,
                "address": local_addr or fw,
                "reports": 0,
                "findings": counts_by_fw.get(fw, 0),
                "is_local": True,
                "is_active": True,
            }

        # Community-graph agents (R0d): verified signers, never the reporter
        # field. They feed the separate `community_agents` list — a remote
        # reporter is NOT an agent connected to this Blackbox.
        reports = _verified_reports(cfg)
        own_author = community_routes.own_reporter_author()
        own_by_framework = Counter(r.framework.lower() for r in reports if own_author and r.author == own_author)
        for (fw, _addr), row in found.items():  # local agents' own (verified) report counts
            row["reports"] = max(row.get("reports", 0), own_by_framework.get(fw, 0))
        community_out = [
            {**agent, "address": safe_text(agent["address"], 128),
             "frameworks": [safe_text(fw, 32) for fw in agent["frameworks"]]}
            for agent in community.community_agents(reports, own_author)
        ]

        # Attached local workspaces — one card per protected workspace, so two
        # OpenClaw profiles on one node wallet render as two agents. Local-wallet
        # entries are absorbed here so the same framework doesn't render twice.
        try:
            attached = [
                (str(row.get("kind") or "").lower(), str(row.get("target") or ""))
                for row in attach_rows
                if attach.is_protected(row) and row.get("target")
            ]
            fw_with_ws = {fw for fw, _ in attached}
            local_addr_lc = local_addr.lower()
            for k in list(found.keys()):
                fw_k, addr_k = k
                if fw_k in fw_with_ws and addr_k == local_addr_lc:
                    found.pop(k, None)
            for fw, ws in attached:
                ws_name = Path(ws).name or ws
                state = profile_state.get(
                    (fw, _workspace_key(ws)), {"is_active": False, "findings": 0}
                )
                key = (fw, ws.lower())
                if key in found:
                    found[key]["workspace"] = ws
                    found[key]["workspace_label"] = ws_name
                    found[key]["is_active"] = bool(state["is_active"])
                    found[key]["findings"] = int(state["findings"])
                    found[key]["blackbox_host"] = (
                        fw == "hermes" and _workspace_key(ws) == blackbox_host_workspace
                    )
                    continue
                found[key] = {
                    "framework": fw,
                    "address": local_addr or fw,
                    "reports": 0,
                    "findings": int(state["findings"]),
                    "is_local": True,
                    # Protection/attachment is persistent configuration; only
                    # activity from this exact workspace marks it active.
                    "is_active": bool(state["is_active"]),
                    "workspace": ws,
                    "workspace_label": ws_name,
                    # The Hermes home that loaded Agent Blackbox gets a distinct
                    # UI identity; other local Hermes profiles remain separate.
                    "blackbox_host": fw == "hermes" and _workspace_key(ws) == blackbox_host_workspace,
                    "dashboard_managed": fw == "hermes" and _workspace_key(ws) == blackbox_workspace,
                }
        except Exception as exc:  # pragma: no cover - fail open
            logger.debug("blackbox dashboard: attached-workspace enumeration failed: %s", exc)

        agents_out = list(found.values())
        connected_count = sum(1 for row in agents_out if row.get("is_active"))
        protected_profile_count = sum(
            1
            for row in agents_out
            if row.get("is_local") and row.get("workspace") and not row.get("is_active")
        )
        return {
            "agents": agents_out,
            "community_agents": community_out,
            "connected_count": connected_count,
            "protected_profile_count": protected_profile_count,
            "blackbox_runtime": blackbox_runtime,
        }

    @app.get("/api/attach-targets")
    def attach_targets() -> Any:
        """Discover local agent configs the dashboard can attach Blackbox to (``attach.agents``)."""
        return {"targets": attach.agents()}

    @app.post("/api/agents/protection")
    def save_agent_protection(payload: dict[str, Any] = Body(...)) -> Any:
        """Apply desired protection for selected targets (``attach.apply_switches``: the agents the approval gate judged)."""
        try:
            wanted = attach.switches(payload.get("targets"))   # every row read before any is applied
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc), "targets": []}, status_code=400)
        rows = attach.apply_switches(wanted)
        ok = all(row.get("ok") for row in rows) if rows else False
        return JSONResponse({"ok": ok, "targets": rows}, status_code=200 if ok else 400)

    @app.post("/api/agents/rescan")
    def rescan_agents() -> Any:
        """Force an immediate re-hook + agent-detection sweep (the manual refresh).

        Re-attaches Blackbox to every local Hermes/OpenClaw workspace
        (idempotent), so a just-installed or upgraded agent is protected and
        shown without waiting for the background rescan loop. The frontend
        re-polls ``/api/agents`` afterwards to render any new cards. Fail-open:
        never 500s the dashboard."""
        try:
            touched = _agent_rescan.once(force=True)
        except Exception as exc:  # pragma: no cover - fail open
            logger.debug("blackbox dashboard: manual rescan failed: %s", exc)
            return JSONResponse({"ok": False, "error": str(exc), "attached": 0, "newly_attached": 0})
        newly = sum(
            1 for row in touched
            if row.get("ok") and row.get("target") and not row.get("already") and not row.get("error")
        )
        return {"ok": True, "attached": len(touched), "newly_attached": newly}

    @app.post("/api/sync")
    def sync_graphs() -> Any:
        """Start the canonical verified network sync without blocking HTTP (``sync.start_background``)."""
        return sync.start_background(_wiring.config, ruleset)

    def _tier_view(tier: str, default: str = "public") -> tuple:
        """Map a UI tier name to a DKG SPARQL view.

        ``public`` → verifiable-memory (the curated source of truth),
        ``community`` → shared-working-memory (the community's reports; flag-only),
        ``local`` → working-memory (this node's own private graph).
        """
        tier = (tier or default).lower()
        views = {
            "public": constants.VIEW_VERIFIABLE_MEMORY,
            "community": constants.VIEW_SHARED_WORKING_MEMORY,
            "local": constants.VIEW_WORKING_MEMORY,
        }
        if tier not in views:
            tier = default
        return tier, views[tier]

    @app.get("/api/graph")
    def graph(
        tier: str = Query("public"),
        limit: int = Query(5000, ge=1, le=50000),
        offset: int = Query(0, ge=0),
        q: str = Query("", max_length=200),
        category: str = Query("", max_length=40),
        ecosystem: str = Query("", max_length=80),
    ) -> Any:
        """Threats from one graph tier: ``public`` | ``community`` | ``local``."""
        tier, _view = _tier_view(tier)
        cfg = _wiring.config()

        if direct_reads.handles(cfg, tier):
            return direct_reads.page(cfg, limit=limit, offset=offset, q=q, category=category, ecosystem=ecosystem)
        if tier in {"public", "community"}:
            rs = ruleset.peek(cfg)
            # One shaping function: category from the identifier, community
            # strings sanitized, R3 stage fields carried (KI-197 / KI-198).
            all_threats = [graph_tier_item(item, community=tier == "community") for item in _graph_entries(rs, tier)]
            needle = str(q or "").strip().casefold()
            wanted_category = str(category or "").strip().casefold()
            wanted_ecosystem = str(ecosystem or "").strip().casefold()
            if wanted_category:
                all_threats = [
                    item for item in all_threats
                    if str(item.get("category") or "other").casefold() == wanted_category
                ]
            if wanted_ecosystem:
                all_threats = [
                    item for item in all_threats
                    if (str(item.get("identifier") or "").split(":")[1:2] or [""])[0].casefold()
                    == wanted_ecosystem
                ]
            if needle:
                all_threats = [
                    item for item in all_threats
                    if needle in " ".join(
                        str(item.get(key) or "")
                        for key in ("identifier", "name", "category", "severity")
                    ).casefold()
                ]
            elif not wanted_category and not wanted_ecosystem:
                all_threats = _balanced_graph_entries(all_threats)
            return graph_pages.page_response(rs, tier, all_threats, needle=needle, category=wanted_category, ecosystem=wanted_ecosystem, offset=offset, limit=limit)

        # The local tier reads the live working-memory view and is served
        # stale-while-revalidate.
        def _load() -> Any:
            if not _node_reachable(cfg):
                return None   # keep the default (empty) cached briefly; retry next poll
            seen: dict[str, dict[str, Any]] = {}
            try:
                client = _wiring.graph_client(cfg)
                agent_address = str(client.agent_identity().get("agentAddress") or "")
                # This machine's private audit records live in its OWN graph (audit.local_graph).
                local_graph = audit.local_audit_graph(client) or cfg.context_graph_id
                rows = ruleset.fetch_local_records(client, local_graph, agent_address) or []
                local_rules = ruleset.build_from_rows(rows, source="local")
                for rule in local_rules.graph_entries("local"):
                    identifier = str(rule.get("identifier") or "")
                    if identifier and identifier not in seen:
                        seen[identifier] = {
                            "identifier": identifier,
                            "category": rule.get("category") or "other",
                            "severity": str(rule.get("severity") or "info").lower(),
                            "name": rule.get("name") or "",
                        }
            except Exception as exc:  # pragma: no cover - fail open
                logger.debug("blackbox dashboard: graph query failed: %s", exc)
            return {"tier": tier, "threats": list(seen.values())}

        return _swr("graph:" + tier, _load, {"tier": tier, "threats": []})

    community_endpoints = community_routes.register_community_routes(app, community_read=_community_read, node_reachable=_node_reachable)
    sync_meter.register_sync_meter_routes(app, load_config=_wiring.config, node_reachable=_node_reachable, verified_rules=lambda cfg: sync.graph_source_count(ruleset.peek(cfg), "public"))
    for routes in _ROUTE_PACKAGES:   # /api/shields* and each shield page; /docs and /api/docs
        routes.register(app, _swr)
    @app.get("/api/threat")
    def threat(identifier: str = Query(..., min_length=1), tier: str = Query("public")) -> Any:
        """Targeted threat detail in the requested tier; unavailable reads are explicit."""
        tier, view = _tier_view(tier, default="public")
        cfg = _wiring.config()
        if direct_reads.handles(cfg, tier):
            return direct_reads.lookup(cfg, identifier, tier)
        if tier == "community":
            return graph_pages.community_threat(ruleset.peek(cfg), identifier)
        category = threat_ids.category_for(identifier)
        detail: dict[str, Any] = {
            "identifier": identifier,
            "tier": tier,
            "category": category,
            "sources": [],
            "references": [],
            "found": False,
        }
        cached_rule = graph_pages.rule_for(ruleset.peek(cfg), tier, identifier)
        if cached_rule:
            detail.update({
                key: value
                for key, value in cached_rule.items()
                if key not in {"pattern", "source"} and value is not None and value != ""
            })
            detail["found"] = True
        # A threat and its ThreatReports share g:identifier; one point-lookup
        # returns both and we separate them in Python. Far cheaper than a SPARQL
        # FILTER NOT EXISTS (~3x slower, re-scans the view per row) and folds the
        # reporter count into the same round-trip.
        lit = sparql_text.sparql_string_literal(identifier)   # the kernel's one escaper: quotes, backslashes, newlines
        rdf_type = constants.RDF_TYPE
        try:
            # Skip the point-lookup on an unreachable node so opening a threat
            # can't hang on a dead node.
            client = _wiring.graph_client(cfg) if _node_reachable(cfg) else None
            if client is None:
                rows = []
            else:
                subject = sparql_text.sparql_iri(cached_rule.get("subject"))   # "" when it cannot be written as <iri>
                if subject:
                    lookup = f"SELECT ?t ?p ?o WHERE {{ VALUES ?t {{ {subject} }} ?t ?p ?o }}"
                else:
                    lookup = _PREFIX + f'SELECT ?t ?p ?o WHERE {{ ?t g:identifier {lit} . ?t ?p ?o }}'
                agent_address = None
                if tier == "local":
                    identity = client.agent_identity()
                    agent_address = str(identity.get("agentAddress") or "")
                graph = (audit.local_audit_graph(client) or cfg.context_graph_id) if tier == "local" else cfg.context_graph_id
                rows = client.query(lookup, graph, view=view, agent_address=agent_address)
            subjects: dict[str, list[Any]] = {}
            for row in rows:
                subjects.setdefault(extract_binding(row.get("t")), []).append(
                    (extract_binding(row.get("p")), extract_binding(row.get("o")))
                )
            reporters = set()
            for pairs in subjects.values():
                types = {obj for (pred, obj) in pairs if pred == rdf_type}
                if constants.REPORT_TYPE_IRI in types:  # a sighting, not the threat
                    for pred, obj in pairs:
                        if pred == constants.REPORTER_PRED and obj:
                            reporters.add(obj)
                        elif pred == constants.FRAMEWORK_PRED and obj:
                            detail.setdefault("framework", obj)
                    continue
                if constants.FALSE_POSITIVE_TYPE_IRI in types:
                    continue
                detail["found"] = True  # the threat asset itself
                for pred, obj in pairs:
                    if pred in {constants.REFERENCE_PRED, "http://schema.org/citation"}:
                        if obj and obj not in detail["references"]:
                            detail["references"].append(obj)
                    elif pred in {constants.SOURCE_PRED, "urn:defender:p:source"}:
                        if obj and obj not in detail["sources"]:
                            detail["sources"].append(obj)
                    elif pred == "urn:defender:p:contributor":
                        detail["contributor"] = obj
                    elif pred in DETAIL_FIELDS:
                        detail[DETAIL_FIELDS[pred]] = obj
            detail["reporters"] = len(reporters)
        except Exception as exc:  # pragma: no cover - fail open
            logger.debug("blackbox dashboard: threat detail query failed: %s", exc)
        return detail

    # Prime the SWR node caches at boot so the first load shows data instead of a "Loading…"
    # window. Liveness first, so the reads see the node's true state; two passes: the first
    # spawns each refresh, the second lands it. Ends with the app (lifecycle.run_in_background).
    lifecycle.run_in_background(app, name="cache warm", passes=2, pause_s=2.5, calls=[
        lambda: _liveness.check_now(_wiring.config()),
        graph_status,
        # Explicit arguments: outside a request the Query(...) defaults are objects (KI-498).
        lambda: graph(tier="public", limit=5000, offset=0, q="", category="", ecosystem=""),
        lambda: community_endpoints.reports(50),
        agents,
    ])

    return app


def start_dashboard(port: int = constants.DEFAULT_DASHBOARD_PORT, prepare: Any = None) -> None:
    """Run the dashboard with uvicorn on ``127.0.0.1:{port}`` (blocking); *prepare* gets the server first."""
    import uvicorn

    server = uvicorn.Server(uvicorn.Config(create_app(manage_blackbox=True), host="127.0.0.1", port=int(port), log_level="warning"))
    if prepare is not None:
        prepare(server)   # e.g. ``command.record_when_serving``: something to do once the port is bound
    server.run()

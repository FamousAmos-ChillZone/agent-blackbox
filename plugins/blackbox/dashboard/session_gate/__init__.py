"""Who gets the dashboard's change token: a browser the person paired, and Blackbox's own programs.

WHY (open security record 2026-12-03-dev-node-dashboard-get-surface-readable-; scorecard M-A7 / X1;
CWE-306, CWE-352; OWASP ASVS V3.4, V4.2.2): ``GET /api/session`` handed the change token to any local
program that sent ``Host: 127.0.0.1``, and the dashboard port stays open to sandboxed agents (DEC-193),
so any agent could take it and switch Blackbox off. What a browser sends (``Origin``,
``Sec-Fetch-Site``) proves nothing — any program can send those headers — so the gate is a secret
the person granted, behind their password:

* a browser is PAIRED once: the person confirms with their password (the approvals system prompt,
  or ``blackbox approve`` in a terminal); it then holds an HttpOnly, SameSite=Strict cookie
  (:data:`BROWSER_COOKIE`) whose hash is kept in :data:`BROWSERS_FILE`, and ``/api/session`` gives the
  token only to a request that carries a paired cookie;
* Blackbox's own programs (its CLI, the companion link, the root helper) read the token from
  ``kernel.session_token``, a key file in Blackbox's home that both layers refuse to agents (``*.key``: the
  hooks refuse a read, the sandbox denies it; a hooks-only agent's script that builds the path at
  run time is the residual every Blackbox key shares);
* the changes whose handler proves its caller itself pass without the token (:data:`OPEN_CHANGES`):
  the pairing steps (the person's password), a hook event (its sending process, DEC-144) and the
  system protection helper's reports (their signature, ``shields.helper_link``).

Usage (``dashboard.server``)::

    token = session_gate.install(app)   # the browser boundary, /api/session, the pairing routes
"""

# No ``from __future__ import annotations``: FastAPI reads the routes' ``Request`` annotations at run time.
import hashlib
import json
import secrets
from pathlib import Path
from typing import Any

from ... import approvals
from ...kernel import constants, session_token
from ...kernel.bounded_files import atomic_write, read_json_object
from ...kernel.browser_boundary import LOOPBACK_HOSTS, BrowserBoundary

#: The hashes of the paired browsers' cookies (a key file too).
BROWSERS_FILE = "dashboard-browsers.key"
#: The cookie a paired browser carries, and how long it lasts (a year: one password per browser).
BROWSER_COOKIE, COOKIE_SECONDS = "blackbox_browser", 365 * 24 * 3600
#: The held change a pairing is, in the approvals store, and how many pairings may wait at once.
PAIR_ROUTE, MAX_PENDING = "/api/browser-pair", 16
#: The pairing card every page loads first (``browser_pair.js``).
SCRIPT_PATH = "/browser-pair.js"
_SCRIPT = Path(__file__).with_name("browser_pair.js")
#: Changes that need no change token: each handler proves its caller itself.
OPEN_CHANGES = frozenset({
    PAIR_ROUTE, PAIR_ROUTE + "/confirm", PAIR_ROUTE + "/claim",
    "/api/agent-hooks/event",
    "/api/shields/network-shield/api/enforcer-report", "/api/shields/network-shield/api/system-report",
    "/api/shields/network-shield/api/incident-collection", "/api/shields/file-shield/api/file-report",
})


def _hash(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _paired_hashes() -> list[str]:
    stored = (read_json_object(constants.blackbox_home() / BROWSERS_FILE) or {}).get("browsers")
    return [str(item) for item in stored] if isinstance(stored, list) else []


def paired_browser(request: Any) -> bool:
    """True when *request* carries the cookie of a browser the person paired."""
    cookie = str(request.cookies.get(BROWSER_COOKIE) or "")
    return bool(cookie) and any(secrets.compare_digest(_hash(cookie), known) for known in _paired_hashes())


def _pair_new_browser() -> str:
    secret = secrets.token_urlsafe(32)
    known = _paired_hashes()[-63:]   # at most 64 browsers remembered
    atomic_write(constants.blackbox_home() / BROWSERS_FILE, json.dumps({"browsers": [*known, _hash(secret)]}), mode=0o600)
    return secret


def _with_cookie(response: Any, secret: str) -> Any:
    response.set_cookie(BROWSER_COOKIE, secret, max_age=COOKIE_SECONDS, httponly=True, samesite="strict", path="/")
    return response


def install(app: Any) -> str:
    """Install the browser boundary (changes need the token, but :data:`OPEN_CHANGES`), ``/api/session``
    and the pairing routes on *app*; write :data:`TOKEN_FILE`; return the change token."""
    from fastapi import Request
    from fastapi.responses import Response

    token = secrets.token_urlsafe(32)
    session_token.write(token)   # for Blackbox's own programs (kernel.session_token)
    BrowserBoundary(LOOPBACK_HOSTS, lambda _request: token, open_changes=OPEN_CHANGES).install(app)

    @app.get("/api/session")
    async def session(request: Request) -> Any:   # async: never waits for a pool thread (KI-552)
        """The change token for a paired browser; ``{"token": "", "pair": "needed"}`` for anyone else."""
        if paired_browser(request):
            return {"token": token}
        return {"token": "", "pair": "needed"}

    @app.get(SCRIPT_PATH, include_in_schema=False)
    def browser_pair_script() -> Any:
        return Response(_SCRIPT.read_text(encoding="utf-8-sig"), media_type="application/javascript", headers={"Cache-Control": "no-store"})

    _install_pairing(app)
    return token


def _install_pairing(app: Any) -> None:
    """The pairing routes: hold a pairing, confirm it with the person's password, or claim one the
    person confirmed in a terminal; each yes sets the paired-browser cookie once."""
    from fastapi import Request
    from fastapi.concurrency import run_in_threadpool
    from fastapi.responses import JSONResponse

    pending: dict[str, str] = {}   # held pairing id -> its code (the held change's body)

    @app.post(PAIR_ROUTE)
    async def pair_start() -> Any:
        """Hold a pairing of the asking browser (no token); the page shows its code and asks the person."""
        code = "SHA256:" + secrets.token_urlsafe(32)[:43]
        held = approvals.STORE.hold(PAIR_ROUTE, code.encode("utf-8"), [f"Pair a web browser with Blackbox's dashboard (code {code[:19]})"])
        for stale in list(pending)[:-MAX_PENDING + 1]:
            pending.pop(stale, None)
        pending[held.id] = code
        return {"id": held.id, "code": code[:19]}

    async def _id_of(request: Request) -> str:
        body = await request.json()
        held_id = str(body.get("id") or "") if isinstance(body, dict) else ""
        return held_id if held_id in pending else ""

    @app.post(PAIR_ROUTE + "/confirm")
    async def pair_confirm(request: Request) -> Any:
        """Ask the person, with their password, to confirm the held pairing; the cookie on yes."""
        held_id = await _id_of(request)
        if not held_id or not approvals.STORE.mark_prompted(held_id):
            return JSONResponse({"error": "no such pairing waits"}, status_code=404)
        reasons = [f"Pair a web browser with Blackbox's dashboard (code {pending[held_id][:19]})"]
        outcome = await run_in_threadpool(approvals.system_prompt.ask, reasons)
        if outcome != approvals.system_prompt.CONFIRMED:
            approvals.STORE.release_prompt(held_id)
            return JSONResponse({"paired": False, "outcome": outcome, "how": "or run `blackbox approve` in a terminal, then try again"},
                                status_code=403)
        approvals.STORE.approve_confirmed(held_id)
        return _claimed(held_id)

    @app.post(PAIR_ROUTE + "/claim")
    async def pair_claim(request: Request) -> Any:
        """The cookie for a pairing the person confirmed in a terminal (``blackbox approve``); 403 before."""
        return _claimed(await _id_of(request))

    def _claimed(held_id: str) -> Any:
        if not held_id or not approvals.STORE.consume(PAIR_ROUTE, pending.get(held_id, "").encode("utf-8")):
            return JSONResponse({"paired": False}, status_code=403)   # not confirmed yet: the code stays, try again
        pending.pop(held_id, None)
        return _with_cookie(JSONResponse({"paired": True}), _pair_new_browser())


__all__ = ["BROWSERS_FILE", "BROWSER_COOKIE", "OPEN_CHANGES", "PAIR_ROUTE", "SCRIPT_PATH", "install", "paired_browser"]

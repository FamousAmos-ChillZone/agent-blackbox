"""A dashboard test client that reads as the page does: with the session token on every request.

Every ``/api`` read but ``session_gate.OPEN_READS`` asks for the token, as every change does (FIX-0919, rebuilt
for W1); the pages send it through the script each loads first (``browser_pair.js``). A test that stands for the
page reads with it; a test proving a tokenless caller is refused sends none (or an empty one) on purpose.

Usage::

    client = dashboard_client(server.create_app(), base_url="http://127.0.0.1:9700")
    with dashboard_client(app, base_url=LOCAL) as client: ...
"""

from __future__ import annotations

from typing import Any

TOKEN_HEADER = "X-Blackbox-Token"
#: The headers of a caller with no token, for the checks that prove such a caller is refused.
NO_TOKEN = {TOKEN_HEADER: ""}


def with_token(client: Any) -> Any:
    """*client* (a TestClient on a loopback address) with the token ``/api/session`` gives a paired browser
    (the test conftest pairs every browser unless a test asks for the real check)."""
    answer = client.get("/api/session")
    client.headers[TOKEN_HEADER] = (answer.json().get("token") or "") if answer.status_code == 200 else ""
    return client


def dashboard_client(app: Any, **options: Any) -> Any:
    """A ``fastapi.testclient.TestClient`` on *app* carrying the page's session token (:func:`with_token`)."""
    from fastapi.testclient import TestClient

    return with_token(TestClient(app, **options))

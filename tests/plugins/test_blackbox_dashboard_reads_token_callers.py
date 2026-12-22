"""The callers of the dashboard's reads still read once every ``/api`` read asks for the session token.

FIX-0919, rebuilt for W1 (a sandboxed agent read the findings, the audit trail and the sessions with a plain
GET): the link Hermes Desktop uses (``desktop/dashboard_link``) sent the token only on POST, so every forwarded
GET would get 403 — proven here against the REAL app, its requests routed into ``create_app()`` in process. The
link reads the token from Blackbox's own key file (``kernel.session_token``), as the CLI does.
"""

from __future__ import annotations

import importlib
import io
import urllib.error

import pytest

# The module, not the package's ``dashboard_link`` function of the same name.
dashboard_link = importlib.import_module("plugins.blackbox.desktop.dashboard_link")


@pytest.fixture
def real_app(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from contextlib import contextmanager
    from _blackbox_loader import load_blackbox

    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bbhome"))
    client = TestClient(load_blackbox("dashboard.server").create_app(), base_url="http://127.0.0.1:9700")

    class _Answer:
        def __init__(self, status, body):
            self.status, self._body = status, body

        def read(self, _limit=None):
            return self._body

    @contextmanager
    def open_direct(request, timeout=None):
        path = request.full_url.split("127.0.0.1:9700", 1)[1]
        answer = client.request(request.get_method(), path, headers=dict(request.header_items()), content=request.data)
        if answer.status_code >= 400:
            raise urllib.error.HTTPError(request.full_url, answer.status_code, "refused", {}, io.BytesIO(answer.content))
        yield _Answer(answer.status_code, answer.content)

    monkeypatch.setattr(dashboard_link.local_http, "open_direct", open_direct)
    return client


@pytest.mark.parametrize("path", ["api/agents", "api/settings", "api/audit", "api/findings"])
def test_the_hermes_desktop_link_reads_through_the_token_gate(real_app, path):
    answer = dashboard_link.DashboardLink(9700).forward("GET", path)
    assert answer.status == 200, f"GET {path} through the Hermes Desktop link: {answer.status} {answer.body}"

"""The numbers a v1 caller writes in a request's query, on the real dashboard app. Contracts:

* a page cursor is ASCII digits (an offset or a sequence a previous page answered) or absent: anything else — a
  superscript digit ``²`` that ``str.isdigit`` accepts and ``int`` refuses, a word, a sign — is a 400
  ``invalid_request`` naming ``cursor`` with the error envelope, on every list route that pages by offset, never a
  bare 500;
* a cursor of more digits than ``int`` reads (4,300) is still answered (past every page), never a 500;
* a valid cursor still pages as before.

Code-quality review of the engine SDK line, engine MUST 3.
"""

from __future__ import annotations

import pytest

from _v1_app import as_plain_program, build_v1

#: Every v1 list route whose cursor is an offset or a sequence number (the live view's with a wait, which reads it too).
CURSOR_ROUTES = (
    "/api/v1/findings",
    "/api/v1/activity",
    "/api/v1/agents/instances/codex:0123456789abcdef/actions",
    "/api/v1/agents/instances?state=live&wait=0.01",
    "/api/v1/settings/history/export",
    "/api/v1/shields/file-shield/changes",
)
#: Cursors no page ever answered: a non-ASCII digit, a word, a sign, a fraction.
BAD_CURSORS = ("²", "٣", "abc", "-1", "1.5")
#: A cursor of more digits than ``int()`` reads (4,300 by default).
LONG_CURSOR = "9" * 5000


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _get(v1, path, **query):
    """The owner's GET; a handler's exception is answered as the app answers it (a 500), never raised into the test."""
    as_plain_program(v1)
    from fastapi.testclient import TestClient
    client = TestClient(v1.app, base_url=str(v1.client.base_url), raise_server_exceptions=False)
    return client.get(path, headers={"X-Blackbox-Token": v1.bearer}, params=query)


@pytest.mark.parametrize("path", CURSOR_ROUTES)
@pytest.mark.parametrize("cursor", BAD_CURSORS)
def test_a_cursor_that_is_not_ascii_digits_is_a_400_naming_the_cursor(v1, path, cursor):
    answer = _get(v1, path, cursor=cursor)
    assert answer.status_code == 400, (answer.status_code, answer.text)
    error = answer.json()["error"]
    assert (error["code"], error["param"]) == ("invalid_request", "cursor"), error


@pytest.mark.parametrize("path", ("/api/v1/findings", "/api/v1/activity", "/api/v1/settings/history/export"))
def test_a_cursor_of_ascii_digits_still_pages(v1, path):
    assert _get(v1, path, cursor="0").status_code == 200
    assert _get(v1, path, cursor="40").status_code == 200


@pytest.mark.parametrize("path", [path for path in CURSOR_ROUTES if "wait=" not in path])
def test_a_cursor_longer_than_int_reads_is_answered_never_a_500(v1, path):
    """Past every page: an empty page (or the route's own not-found), in the envelope when it is an error."""
    answer = _get(v1, path, cursor=LONG_CURSOR)
    assert answer.status_code in (200, 404), (answer.status_code, answer.text)
    if answer.status_code == 200:
        assert answer.json()["items"] == []

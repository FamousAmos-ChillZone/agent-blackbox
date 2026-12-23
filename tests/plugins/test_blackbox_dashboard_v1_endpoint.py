"""How the v1 endpoint runs a request (the review of the v1 routes, findings C and D).

* C — the process lookup (``scope.resolve`` → ``asker_of``: the process table, on Linux every ``/proc/*/fd``) runs on a
  worker thread, never on the event loop: one slow lookup does not stop another request from being answered.
* D — a handler that raises answers 500 ``internal`` in the v1 error envelope (the clients parse every answer as JSON),
  never Starlette's plain-text 500; a change sent with an Idempotency-Key that raised is never kept, so the same key
  applies it again.
"""

from __future__ import annotations

import asyncio
import threading

import httpx
import pytest
from _v1_app import BOUND_PORT, as_plain_program, build_v1

#: How long a blocked lookup may hold before the test gives up on it (an upper bound, never waited on a pass).
HOLD_SECONDS = 10


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def test_a_slow_process_lookup_does_not_stop_another_request(v1, monkeypatch):
    as_plain_program(v1)
    plain = v1.caller["asker"]
    entered, released, order = threading.Event(), threading.Event(), []

    def asker_of(request):
        if request.headers.get("X-Slow"):
            entered.set()
            released.wait(HOLD_SECONDS)
            order.append("slow")
        return plain

    monkeypatch.setattr(v1.routes.scope, "asker_of", asker_of)
    headers = {"X-Blackbox-Token": v1.bearer}

    async def run() -> list[int]:
        transport = httpx.ASGITransport(app=v1.app)
        async with httpx.AsyncClient(transport=transport, base_url=f"http://127.0.0.1:{BOUND_PORT}") as client:
            slow = asyncio.ensure_future(client.get("/api/v1/health", headers={**headers, "X-Slow": "1"}))
            await asyncio.to_thread(entered.wait, HOLD_SECONDS)
            quick = await client.get("/api/v1/health", headers=headers)
            order.append("quick")
            released.set()
            return [quick.status_code, (await slow).status_code]

    assert asyncio.run(run()) == [200, 200]
    assert order == ["quick", "slow"]

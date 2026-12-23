"""The protection settings the companion app's Settings screen changes through v1, owner only (engine SDK): the
detection categories, the protected paths and the switches beside them.

The Settings screen reads ``GET /api/settings`` and saves through ``POST /api/settings``; v1 had only the mode, the
block severity and the notifications. Contracts of ``settings.get`` / ``settings.update``, through the real app and the
real approvals judge:
- the read carries every detection category's policy (``categories``: ``key``, ``enabled``, ``min_severity``) and its
  screen name (``category_labels``), as the dashboard's own read gives them;
- turning a category on, or lowering the severity it flags from, applies at once; turning one off or raising that
  severity waits for the person, in the judge's words, and applies only once they said yes;
- a category there is none of, or one named twice, is refused naming the field;
- an agent, and any program without the owner key, can neither read nor change them.
Red on 7efaf40396 (the move of the settings records): the read had no ``categories``.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

REPO = Path(__file__).resolve().parents[2]
TS_DIST = REPO / "plugins" / "blackbox" / "sdk" / "typescript" / "dist"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def _settings(v1):
    answer = v1.client.get("/api/v1/settings", headers=_owner(v1))
    assert answer.status_code == 200, answer.text
    return answer.json()


def _set(v1, **change):
    return v1.client.post("/api/v1/settings", headers=_owner(v1), json=change)


def _categories(view):
    return {row["key"]: {"enabled": row["enabled"], "min_severity": row["min_severity"]} for row in view["categories"]}


def _saved(**payload):
    kernel = load_blackbox("kernel.settings")
    assert kernel.write_settings(payload)["ok"]


def test_the_read_carries_every_category_and_its_screen_name_as_the_dashboard_reads_them(v1):
    _saved(categories={"secret": {"enabled": False}, "dependency": {"min_severity": "high"}})
    view, dashboard = _settings(v1), load_blackbox("kernel.settings").read_settings()
    assert _categories(view) == dashboard["categories"]
    assert _categories(view)["secret"]["enabled"] is False and _categories(view)["dependency"]["min_severity"] == "high"
    assert view["category_labels"] == dashboard["category_labels"] and view["category_labels"]["ioc"]


def test_a_stricter_category_applies_at_once(v1):
    _saved(categories={"secret": {"enabled": False}, "dependency": {"min_severity": "high"}})
    answer = _set(v1, categories=[{"key": "secret", "enabled": True}, {"key": "dependency", "min_severity": "low"}])
    assert answer.status_code == 200, answer.text
    assert _categories(answer.json())["secret"]["enabled"] is True
    assert _categories(_settings(v1))["dependency"] == {"enabled": True, "min_severity": "low"}


@pytest.mark.parametrize(("change", "words"), [
    ({"key": "injection", "enabled": False}, "Turn off Prompt injection detection"),
    ({"key": "secret", "min_severity": "high"}, "Flag Secret exposure only at high and above"),
])
def test_turning_a_category_down_waits_for_the_person_then_applies_once(v1, change, words):
    approvals = load_blackbox("approvals")
    before = _categories(_settings(v1))
    held = _set(v1, categories=[change])
    assert held.status_code == 428, held.text
    assert words in held.json()["approval"]["reasons"]
    assert _categories(_settings(v1)) == before                      # not before the person says yes
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    applied = _set(v1, categories=[change])
    assert applied.status_code == 200, applied.text
    assert {name: value for name, value in _categories(applied.json())[change["key"]].items()
            if name in change} == {name: value for name, value in change.items() if name != "key"}
    assert _set(v1, categories=[change]).status_code == 200   # sent again: it lowers nothing now, so nothing waits


@pytest.mark.parametrize(("categories", "param"), [
    ([{"key": "telepathy", "enabled": True}], "categories[0].key"),
    ([{"key": "ioc", "enabled": True}, {"key": "ioc", "min_severity": "low"}], "categories[1].key"),
    ([{"key": "ioc"}], "categories[0]"),
    ([{"key": "ioc", "min_severity": "loud"}], ""),
])
def test_a_category_change_that_is_not_one_is_refused_and_nothing_applies(v1, categories, param):
    before = _categories(_settings(v1))
    answer = _set(v1, categories=categories)
    assert answer.status_code == 400, answer.text
    assert answer.json()["error"]["code"] == "invalid_request" and answer.json()["error"]["param"] == param
    assert _categories(_settings(v1)) == before


def test_an_agent_and_a_program_without_the_owner_key_can_neither_read_nor_change_them(v1):
    change = {"categories": [{"key": "ioc", "enabled": False}]}
    as_agent(v1)
    assert v1.client.get("/api/v1/settings").status_code == 403
    assert v1.client.post("/api/v1/settings", json=change).status_code == 403
    v1.caller["asker"] = v1.asker(pid=os.getpid(), program="/usr/bin/claude", signer="", agent="claude-code", read=True)
    assert v1.client.post("/api/v1/settings", json=change, headers={"X-Blackbox-Token": v1.bearer}).status_code == 403
    as_plain_program(v1)
    assert v1.client.post("/api/v1/settings", json=change).status_code in (401, 403)
    assert _categories(_settings(v1))["ioc"]["enabled"] is True


_SETTINGS = {"mode": "block", "categories": [{"key": "ioc", "enabled": False, "min_severity": "high"}],
             "category_labels": {"ioc": "Malicious indicators"}}


class _Stub:
    """A connection that answers every request with *body* and keeps what was asked, with its body."""

    def __init__(self, body):
        self.asked, self.body = [], body

    def request(self, method, path, **request):
        from blackbox.transport import Answer
        self.asked.append((method, path, request.get("body")))
        return Answer(200, json.loads(json.dumps(self.body)))


def test_the_python_client_reads_and_sends_the_categories():
    from blackbox import models, namespaces
    stub = _Stub(_SETTINGS)
    read = namespaces.Settings(stub).get()
    (ioc,) = read.categories
    assert isinstance(ioc, models.CategorySetting) and (ioc.key, ioc.enabled, ioc.min_severity) == ("ioc", False, "high")
    assert read.category_labels == {"ioc": "Malicious indicators"}
    change = namespaces.Settings(stub).update(categories=[models.CategoryChange(key="ioc", enabled=True)])
    assert change.applied
    assert stub.asked[-1] == ("POST", "/api/v1/settings", {"categories": [{"key": "ioc", "enabled": True}]})


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_typescript_client_reads_and_sends_the_categories():
    script = f"""
      const ns = await import({json.dumps((TS_DIST / 'namespaces.js').as_uri())});
      const asked = [];
      const stub = {{ request: async (method, path, options) => {{ asked.push([method, path, options?.body ?? null]);
        return {{ status: 200, body: {json.dumps(_SETTINGS)}, requestId: "r" }}; }} }};
      const read = await new ns.Settings(stub).get();
      await new ns.Settings(stub).update({{ categories: [{{ key: "ioc", enabled: true }}] }});
      console.log(JSON.stringify({{ asked, categories: read.categories, labels: read.category_labels }}));"""
    shown = json.loads(subprocess.run([shutil.which("node"), "--input-type=module", "-e", script], capture_output=True,
                                      text=True, timeout=60, check=True).stdout)
    assert shown["categories"] == _SETTINGS["categories"] and shown["labels"] == _SETTINGS["category_labels"]
    assert shown["asked"][-1] == ["POST", "/api/v1/settings", {"categories": [{"key": "ioc", "enabled": True}]}]

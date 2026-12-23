"""The person's own agent history through v1, owner only (engine SDK; the companion app's Settings screen): whether
the text of their prompts is kept, deleting what was kept, and exporting the history.

The Settings screen read ``GET /api/agent-instances/prompt-text`` and deleted with
``POST /api/agent-instances/prompt-text/delete``, and exported with ``POST /api/agent-instances/export``. Contracts of
``settings.prompt_text``, ``settings.delete_prompt_text`` and ``settings.export_history``, on the real app and the real
instance store:
- the state is the dashboard's own: how many timeline entries hold kept text (``stored``), since when the switch
  stands (``since``; None when it never changed) and the plain sentence the old page shows (``statement``);
- deleting removes the text from every entry that holds one, at once (the dashboard's route asks for no confirmation:
  it is the person's own data, no protection), says how many, and leaves the entries, the findings and the audit
  trail as they were; a body with a field is refused by name;
- the export pages through the dashboard's own export (the same instances in its order, the same timeline entries),
  at most 10 instances a page with the total, and never carries a prompt's text (each entry names its ``entry_id`` for
  the gated kept-prompt read, DEC-290): no answer carries a kept text, so no secret in one can leak;
- an agent, and any program without the owner key, can neither read the state nor delete.
Red on the commit before this one: no v1 route GET /api/v1/settings/prompt-text (404).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

REPO = Path(__file__).resolve().parents[2]
TS_DIST = REPO / "plugins" / "blackbox" / "sdk" / "typescript" / "dist"
KEY = "claude-code:bbbbbbbbbbbbbbbb"
SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
KEPT = f"deploy the zebra-quartz release with AWS_SECRET_ACCESS_KEY={SECRET}"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    built = build_v1(tmp_path, monkeypatch)
    load_blackbox("agent_hooks.instances").store.reset()   # the store of this home only
    yield built
    load_blackbox("agent_hooks.instances").store.reset()


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def _timeline(text=KEPT):
    """One instance: a prompt kept with *text* (written straight to the store, so no redaction ran), then a tool
    call."""
    instances, model = load_blackbox("agent_hooks.instances"), load_blackbox("agent_hooks.instances.model")
    now = time.time()
    instances.store.put(model.Instance(key=KEY, agent="claude-code", kind="session", started=now, last=now,
                                       pid=os.getppid(), folder="project-a"), flush=True)
    for count, action in enumerate((model.Action(ts=now, kind="prompt", what="a prompt", text=text),
                                    model.Action(ts=now + 1, kind="pre_tool", tool="Bash", what="ls")), 1):
        instances.store.append_action(KEY, action, count)


def _entries():
    return load_blackbox("agent_hooks.instances").store.timeline(KEY)


def test_the_state_is_the_dashboards_own(v1):
    _timeline()
    answer = v1.client.get("/api/v1/settings/prompt-text", headers=_owner(v1))
    assert answer.status_code == 200, answer.text
    dashboard = v1.client.get("/api/agent-instances/prompt-text", headers={"X-Blackbox-Token": v1.token}).json()
    assert answer.json() == {"stored": 1, "since": dashboard["since"] or None, "statement": dashboard["statement"]}
    assert answer.json()["statement"].startswith("Prompt text: not recorded. 1 earlier entry still holds text")
    assert SECRET not in answer.text and "zebra-quartz" not in answer.text


def test_deleting_removes_every_kept_text_and_leaves_the_entries_findings_and_audit_trail(v1):
    audit = load_blackbox("audit")
    _timeline()
    audit.record(event="pre_tool_call", detail={"session_id": "s1", "tool_name": "terminal", "tool_call_id": "t1"},
                 findings=[{"identifier": "ioc:domain:evil.example", "category": "ioc", "severity": "high",
                            "title": "a listed domain"}])
    findings, trail = audit.count_findings(), audit.count_audit()
    answer = v1.client.post("/api/v1/settings/prompt-text/delete", headers=_owner(v1))
    assert answer.status_code == 200, answer.text
    assert answer.json()["deleted"] == 1 and answer.json()["prompt_text"]["stored"] == 0
    assert answer.json()["prompt_text"]["statement"] == "Prompt text: not recorded."
    assert [entry.kind for entry in _entries()] == ["prompt", "pre_tool"]      # the entries stay …
    assert not any(entry.text for entry in _entries())                         # … without their text
    assert (audit.count_findings(), audit.count_audit()) == (findings, trail)  # the findings and the audit trail stay
    assert SECRET not in answer.text
    again = v1.client.post("/api/v1/settings/prompt-text/delete", headers=_owner(v1))
    assert again.status_code == 200 and again.json()["deleted"] == 0


def test_a_delete_that_names_a_field_is_refused_by_name_and_deletes_nothing(v1):
    _timeline()
    answer = v1.client.post("/api/v1/settings/prompt-text/delete", headers=_owner(v1), json={"older_than": 0})
    assert answer.status_code == 400 and answer.json()["error"]["param"] == "older_than"
    assert any(entry.text for entry in _entries())


def test_an_agent_and_a_program_without_the_owner_key_can_neither_read_nor_delete(v1):
    _timeline()
    as_agent(v1)
    assert v1.client.get("/api/v1/settings/prompt-text").status_code == 403
    assert v1.client.post("/api/v1/settings/prompt-text/delete").status_code == 403
    v1.caller["asker"] = v1.asker(pid=os.getpid(), program="/usr/bin/claude", signer="", agent="claude-code", read=True)
    assert v1.client.post("/api/v1/settings/prompt-text/delete", headers={"X-Blackbox-Token": v1.bearer}).status_code == 403
    as_plain_program(v1)
    assert v1.client.post("/api/v1/settings/prompt-text/delete").status_code in (401, 403)
    assert any(entry.text for entry in _entries())   # nothing deleted


def _instances(count):
    """*count* instances, started a second apart, each with a kept prompt (secret inside) and a tool call."""
    instances, model = load_blackbox("agent_hooks.instances"), load_blackbox("agent_hooks.instances.model")
    start = time.time() - 3600
    for index in range(count):
        key = f"claude-code:{index:016x}"
        instances.store.put(model.Instance(key=key, agent="claude-code", kind="session", started=start + index,
                                           last=start + index, folder=f"project-{index}"), flush=True)
        for number, action in enumerate((model.Action(ts=start + index, kind="prompt", what="a prompt", text=KEPT),
                                         model.Action(ts=start + index + 0.5, kind="pre_tool", tool="Bash",
                                                      what=f"ls {index}")), 1):
            instances.store.append_action(key, action, number)


def _export(v1, **query):
    answer = v1.client.get("/api/v1/settings/history/export", headers=_owner(v1), params=query)
    assert answer.status_code == 200, answer.text
    return answer.json()


def test_the_export_pages_through_the_dashboards_export_in_its_order_with_its_total(v1):
    _instances(12)
    token = {"X-Blackbox-Token": v1.token}   # the dashboard page's session token
    dashboard = v1.client.post("/api/agent-instances/export", headers=token).json()["instances"]
    first = _export(v1)
    assert first["total"] == 12 and len(first["items"]) == 10 and first["next_cursor"] == "10"   # at most 10 a page
    rest = _export(v1, cursor=first["next_cursor"], limit=50)
    assert rest["next_cursor"] is None and len(rest["items"]) == 2
    exported = first["items"] + rest["items"]
    assert [item["instance"]["id"] for item in exported] == [row["instance"]["key"] for row in dashboard]
    for item, row in zip(exported, dashboard):
        assert [(a["at"], a["kind"], a["what"]) for a in item["actions"]] == [
            (action["ts"], action["kind"], action["what"]) for action in row["actions"]]
        assert all(action["entry_id"] for action in item["actions"])     # each names its kept-prompt read
    assert item["instance"]["project"] == "project-11" and item["instance"]["cwd"] == ""


def test_the_export_carries_no_prompt_text_so_no_secret_in_one_leaks(v1):
    _instances(2)
    body = json.dumps(_export(v1))
    assert SECRET not in body and "zebra-quartz" not in body
    token = {"X-Blackbox-Token": v1.token}   # the dashboard page's session token
    assert "zebra-quartz" in v1.client.post("/api/agent-instances/export", headers=token).text   # the dashboard's has it


def test_an_agent_and_a_program_without_the_owner_key_can_not_export(v1):
    _instances(1)
    as_agent(v1)
    assert v1.client.get("/api/v1/settings/history/export").status_code == 403
    as_plain_program(v1)
    assert v1.client.get("/api/v1/settings/history/export").status_code in (401, 403)
    assert v1.client.get("/api/v1/settings/history/export", headers=_owner(v1), params={"limit": "x"}).status_code == 400


_STATE = {"stored": 2, "since": 1766000000.0, "statement": "Prompt text: recorded on this Mac, kept 30 days."}


class _Stub:
    def __init__(self, body):
        self.asked, self.body = [], body

    def request(self, method, path, **request):
        from blackbox.transport import Answer
        self.asked.append((method, path, request.get("body")))
        return Answer(200, json.loads(json.dumps(self.body)))


def test_the_python_client_reads_the_state_and_deletes():
    from blackbox import models, namespaces
    state = namespaces.Settings(_Stub(_STATE)).prompt_text()
    assert isinstance(state, models.PromptTextState) and (state.stored, state.since) == (2, 1766000000.0)
    stub = _Stub({"deleted": 2, "prompt_text": {**_STATE, "stored": 0}})
    done = namespaces.Settings(stub).delete_prompt_text()
    assert stub.asked == [("POST", "/api/v1/settings/prompt-text/delete", {})]
    assert isinstance(done.prompt_text, models.PromptTextState) and (done.deleted, done.prompt_text.stored) == (2, 0)


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_typescript_client_reads_the_state_and_deletes():
    script = f"""
      const ns = await import({json.dumps((TS_DIST / 'namespaces.js').as_uri())});
      const asked = [];
      const stub = (body) => ({{ request: async (method, path, options) => {{ asked.push([method, path, options?.body ?? null]);
        return {{ status: 200, body, requestId: "r" }}; }} }});
      const state = await new ns.Settings(stub({json.dumps(_STATE)})).promptText();
      const done = await new ns.Settings(stub({{ deleted: 2 }})).deletePromptText();
      console.log(JSON.stringify({{ asked, state, done }}));"""
    shown = json.loads(subprocess.run([shutil.which("node"), "--input-type=module", "-e", script], capture_output=True,
                                      text=True, timeout=60, check=True).stdout)
    assert shown["asked"] == [["GET", "/api/v1/settings/prompt-text", None],
                              ["POST", "/api/v1/settings/prompt-text/delete", {}]]
    assert shown["state"] == _STATE
    assert shown["done"] == {"deleted": 2, "prompt_text": {"stored": 0, "since": None, "statement": ""}}


_EXPORTED = {"items": [{"instance": {"id": "claude-code:1", "agent": "claude-code", "kind": "session", "status": "ended"},
                        "actions": [{"at": 1.0, "kind": "prompt", "entry_id": "e1"}]}],
             "next_cursor": None, "total": 1}


def test_the_python_client_pages_the_export():
    from blackbox import models, namespaces
    stub = _Stub(_EXPORTED)
    page = namespaces.Settings(stub).export_history(limit=5)
    assert stub.asked == [("GET", "/api/v1/settings/history/export", None)] and page.total == 1
    (item,) = page.items
    assert isinstance(item, models.ExportedInstance) and isinstance(item.instance, models.AgentInstance)
    assert item.actions[0].entry_id == "e1"


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_typescript_client_pages_the_export():
    script = f"""
      const ns = await import({json.dumps((TS_DIST / 'namespaces.js').as_uri())});
      const asked = [];
      const stub = {{ request: async (method, path, options) => {{ asked.push([method, path, options?.query ?? null]);
        return {{ status: 200, body: {json.dumps(_EXPORTED)}, requestId: "r" }}; }} }};
      const page = await new ns.Settings(stub).exportHistory({{ limit: 5 }});
      console.log(JSON.stringify({{ asked, items: page.items, total: page.total }}));"""
    shown = json.loads(subprocess.run([shutil.which("node"), "--input-type=module", "-e", script], capture_output=True,
                                      text=True, timeout=60, check=True).stdout)
    assert shown["asked"] == [["GET", "/api/v1/settings/history/export", {"limit": "5"}]] and shown["total"] == 1
    assert shown["items"][0]["actions"][0]["entry_id"] == "e1"

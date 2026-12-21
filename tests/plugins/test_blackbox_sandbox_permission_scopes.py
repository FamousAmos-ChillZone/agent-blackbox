"""Who an allow covers, and what happens when nobody answers (DEC-257; the founder's scope rule, 2026-12-21).

The founder: "anything you allow becomes added for that agent type, so if you allow for Claude it is not allowed for
Codex, but you can also allow for all if you desire." A permission request is answered:

* ``once``: this one action;
* ``agent`` (the default): this agent type, in every project;
* ``all``: every agent, in every project;
* ``keep-blocked``: deny.

``agent`` and ``all`` take a ``project`` tick that keeps the rule to the request's project. ``always`` stays what it was
(F3: this agent in this project), so an older companion app's answers mean the same. Every allow still waits for the
person at the approval gate; a request nobody answers expires as a deny (cooled down, nothing added).
"""

from __future__ import annotations

import pytest

from plugins.blackbox import approvals
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.kernel import settings as kernel_settings
from plugins.blackbox.shields.files import api
from plugins.blackbox.shields.files.sandbox import permissions
from plugins.blackbox.shields.files.sandbox.permissions import BY_ID, Mode, requests


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    (real / "shop").mkdir()
    requests.reset()
    yield real
    requests.reset()


@pytest.fixture
def entry(monkeypatch):
    state: dict = {"shields": {"file-shield": {"enabled": True, "protected": [], "sandboxed": ["claude-code", "codex"]}}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)

    def persist(updates):
        state.update(updates)
        return True

    monkeypatch.setattr(kernel_settings, "_persist", persist)
    return state


def _asked(permission="open-apps", agent="claude-code", project="~/shop"):
    return requests.raise_request(permission, agent, "s-1", project, "Opening files in apps")


def _answer(request, choice, **extra):
    return api.API.writes["permission-answer"](None, {"id": request.id, "choice": choice, **extra})


def _mode(agent, folder):
    return permissions.current().mode(BY_ID["open-apps"], agent, folder)


def test_the_answers_offered_are_once_this_agent_type_all_agents_and_deny():
    assert permissions.answers.choices(_asked())[:4] == ["once", "agent", "all", "keep-blocked"]


def test_allowing_for_this_agent_type_allows_it_in_every_project_and_not_another_agent(entry, home):
    _answer(_asked(), "agent")
    assert entry["agent_sandbox"]["permissions"] == [{"permission": "open-apps", "mode": "allow", "agent": "claude-code"}]
    assert _mode("claude-code", str(home / "elsewhere")) is Mode.ALLOW
    assert _mode("codex", str(home / "shop")) is not Mode.ALLOW


def test_the_project_tick_keeps_the_rule_to_the_requests_project(entry, home):
    _answer(_asked(), "agent", project=True)
    assert entry["agent_sandbox"]["permissions"] == [{"permission": "open-apps", "mode": "allow", "agent": "claude-code",
                                                      "project": "~/shop"}]
    assert _mode("claude-code", str(home / "shop")) is Mode.ALLOW
    assert _mode("claude-code", str(home / "elsewhere")) is not Mode.ALLOW


def test_allowing_for_all_agents_allows_every_agent(entry, home):
    _answer(_asked(), "all")
    assert entry["agent_sandbox"]["permissions"] == [{"permission": "open-apps", "mode": "allow"}]
    assert _mode("codex", str(home / "elsewhere")) is Mode.ALLOW


def test_always_still_means_this_agent_in_this_project(entry, home):
    _answer(_asked(), "always")
    assert entry["agent_sandbox"]["permissions"] == [{"permission": "open-apps", "mode": "allow", "agent": "claude-code",
                                                      "project": "~/shop"}]


def _gate(body):
    return approvals.reasons("/api/shields/file-shield/api/permission-answer", body, approvals.Current())


def test_every_lasting_allow_waits_for_the_person_and_says_whom_it_covers(entry, home):
    request = _asked()
    assert _gate({"id": request.id, "choice": "agent"}) == ['Let Claude Code use Opening files in apps in every project from now on '
                                                            '("Opening files in apps")']
    assert _gate({"id": request.id, "choice": "agent", "project": True})[0].startswith("Let Claude Code in ~/shop use")
    assert _gate({"id": request.id, "choice": "all"})[0].startswith("Let every agent use Opening files in apps in every project")


def test_a_request_nobody_answers_expires_as_a_deny():
    request = requests.raise_request("open-apps", "claude-code", "s-1", "~/shop", "x", now=1000.0)
    assert requests.pending(now=1000.0 + requests.ANSWER_SECONDS - 1) == [request]
    assert requests.pending(now=1000.0 + requests.ANSWER_SECONDS + 1) == []
    assert requests.state("s-1", "open-apps", now=1000.0 + requests.ANSWER_SECONDS + 1) == requests.COOLING   # denied: cooled down
    assert requests.raise_request("open-apps", "claude-code", "s-1", "~/shop", "x", now=1000.0 + requests.ANSWER_SECONDS + 2) is None


def test_applescript_is_still_offered_once_and_deny_only():
    assert permissions.answers.choices(requests.raise_request("applescript", "codex", "s-9", "", "")) == ["once", "keep-blocked"]

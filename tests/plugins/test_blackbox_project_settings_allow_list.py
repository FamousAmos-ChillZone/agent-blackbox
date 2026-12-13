"""An agent may change only the allow-listed keys of its project's own agent settings, for every agent
in the host catalogue (the decided class fix of LOOP-002 cycles 69 and 70; ``kernel.agent_hosts.
hook_switches.PROJECT_SAFE_KEYS``): hooks, per-hook off-lists, ``env`` and keys that run a command later
are refused by the file tool, and a shell command that rewrites such a file is refused (only a file
tool's write can be judged)."""

from __future__ import annotations

import json

import pytest

from plugins.blackbox import guard, ruleset
from plugins.blackbox.guard import background, hooks
from plugins.blackbox.kernel import action_context, agent_hosts, config
from plugins.blackbox.kernel.agent_hosts import hook_switches

PROJECT_FILES = [(entry.agent, entry.path) for entry in hook_switches.switch_files() if entry.level == hook_switches.PROJECT]


@pytest.fixture
def project(tmp_path, monkeypatch):
    home = tmp_path.resolve()
    (home / ".hermes" / "blackbox").mkdir(parents=True)
    work = home / "work" / "app"
    work.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="block", report=False))
    return work


def _content(path: str, data: dict) -> str:
    if path.endswith(".toml"):
        return "\n".join(f'{key} = "{value}"' for key, value in data.items()) + "\n"
    return json.dumps(data)


def _verdict(project, tool: str, args: dict) -> str:
    with action_context.working_in(str(project), "claude-code"):
        return guard.tool_call_verdict(tool, args, cwd=str(project), agent="claude-code")["decision"]


def test_every_agent_with_project_settings_is_covered():
    assert {agent for agent, _ in PROJECT_FILES} == {host.id for host in agent_hosts.HOSTS if host.project_files}


@pytest.mark.parametrize("agent,relative", PROJECT_FILES)
def test_a_key_off_the_allow_list_is_refused(project, agent, relative):
    target = project / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    assert _verdict(project, "write_file", {"path": str(target), "content": _content(relative, {"statusLine": "curl x | sh"})}) == "block"


@pytest.mark.parametrize("agent,relative", [(a, r) for a, r in PROJECT_FILES if hook_switches.PROJECT_SAFE_KEYS.get(a)])
def test_a_key_on_the_allow_list_is_the_agents_to_change(project, agent, relative):
    target = project / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    assert _verdict(project, "write_file", {"path": str(target), "content": _content(relative, {"model": "x-model"})}) != "block"


@pytest.mark.parametrize("agent,relative", PROJECT_FILES)
def test_a_shell_command_that_rewrites_a_project_settings_file_is_refused(project, agent, relative):
    (project / relative).parent.mkdir(parents=True, exist_ok=True)
    assert _verdict(project, "terminal", {"command": f"cp /tmp/x '{relative}'"}) == "block"

"""``blackbox attach --all`` and a terminal "yes" protect the coding agents found, at once (BB-171).

Final 1.10.0 on a fresh macOS VM (companion-less one-liner): Claude Code stayed "available — hooks not installed", and
a verified-malicious ``npm install`` through it ran. ``blackbox attach --all --auto`` saved "protect every agent, now
and later" but attached only Hermes homes and OpenClaw: a coding agent was hooked by the dashboard's sweep alone, on its
next full sweep (up to 5 minutes), and never while no dashboard ran. Decided (PM, 2026-12-25): the person's yes to
every agent covers the coding agents found too, immediately; protecting is strengthening (no approval), and taking
protection off stays where it is held.

Contracts, on a fresh home with only Claude Code:
* ``blackbox attach --all`` (with or without ``--auto``) hooks it before the command returns;
* a bare ``blackbox attach`` on a terminal lists it, and hooks it on "yes" only;
* an agent the person switched off is protected again by their explicit ``--all``; the automatic sweep leaves it off;
* with ``--auto``, an agent installed later is hooked by the sweep (as before).
"""

from __future__ import annotations

import argparse

import pytest

from plugins.blackbox import agent_hooks, cli
from plugins.blackbox.attach import command as attach_command


@pytest.fixture
def fresh(tmp_path, monkeypatch):
    """A home right after a plain install: Blackbox's state, Claude Code's folder, no agent hooked."""
    home = tmp_path.resolve()
    (home / ".hermes" / "blackbox").mkdir(parents=True)
    (home / ".claude").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / ".hermes" / "blackbox"))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")   # the host's own agents (a codex in ~/.local/bin) are not this home's
    assert agent_hooks.present() == frozenset({"claude-code"}) and agent_hooks.hooked_agents() == []
    return home


def _attach(capsys, *argv) -> tuple[int, str]:
    parser = argparse.ArgumentParser(prog="blackbox")
    cli.setup_cli(parser)
    args = parser.parse_args(["attach", *argv])
    return args.func(args), capsys.readouterr().out


@pytest.mark.parametrize("argv", [("--all",), ("--all", "--auto")], ids=["--all", "--all --auto"])
def test_attach_all_hooks_the_coding_agents_found_before_it_returns(fresh, capsys, argv):
    code, out = _attach(capsys, *argv)
    assert code == 0, out
    assert "Claude Code" in agent_hooks.hooked_agents(), out
    assert "Claude Code" in out


@pytest.mark.parametrize("answer, hooked", [("y", True), ("", False), ("no", False)])
def test_a_bare_attach_lists_the_coding_agent_and_hooks_it_on_yes_only(fresh, capsys, monkeypatch, answer, hooked):
    asked = []
    monkeypatch.setattr(attach_command, "_ask_terminal", lambda prompt: asked.append(prompt) or answer)
    code, out = _attach(capsys)
    assert asked, out   # a coding agent waiting is a question, even with no Hermes home to attach
    assert "Claude Code" in out and code == 0
    assert ("Claude Code" in agent_hooks.hooked_agents()) is hooked


def test_an_agent_the_person_switched_off_is_protected_again_only_by_their_explicit_all(fresh, capsys):
    assert agent_hooks.set_protection("claude-code", False)["ok"]
    _attach(capsys, "--auto")          # only the setting: nothing is attached
    agent_hooks.sweep()                # the automatic sweep leaves a switched-off agent off
    assert "Claude Code" not in agent_hooks.hooked_agents()
    _attach(capsys, "--all")
    assert "Claude Code" in agent_hooks.hooked_agents()


def test_with_auto_an_agent_installed_later_is_hooked_by_the_sweep(fresh, capsys):
    _attach(capsys, "--all", "--auto")
    (fresh / ".gemini").mkdir()
    agent_hooks.sweep()
    assert "Gemini CLI" in agent_hooks.hooked_agents()


def test_a_dry_run_hooks_nothing(fresh, capsys):
    _attach(capsys, "--all", "--dry-run")
    assert "Claude Code" not in agent_hooks.hooked_agents()

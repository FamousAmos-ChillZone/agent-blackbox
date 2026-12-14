"""BB-074, the cause (Mira, M4 re-run with c25e977fdc on a SIP-on VM): ``"claude-code's program
/Users/admin/m5/node/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe is not its own install"``.
Claude Code was an npm global under Node's official tarball unpacked at ``~/m5/node`` — no version manager, no
known prefix — so DEC-144's condition 4 refused every real event. Any Node outside the listed places (a tarball,
a custom prefix) hits it.

Contract: "its own install" is decided from what Blackbox RECORDED for that agent — the person's command
(``~/.local/bin/claude`` …) followed to its real file, and the npm package folder above it whose ``package.json``
names the agent's package — never from a list of Node locations alone. The first install is recorded when none
is (as an interpreter's hash is), the person's Protect re-trusts, and the hook watch keeps the record and adds
nothing; a different program, or a look-alike package Blackbox did not record, is still refused; and the
recorded install joins the guarded hook-caller places (an agent may not rewrite the code that runs the hooks).
"""

from __future__ import annotations

import json
import os

import pytest

from plugins.blackbox import agent_hooks
from plugins.blackbox.kernel import agent_hosts

PACKAGE = "@anthropic-ai/claude-code"


@pytest.fixture
def tarball(tmp_path, monkeypatch):
    """Mira's layout: ~/m5/node (Node's tarball), the package's bin/claude.exe, ~/m5/node/bin/claude and
    ~/.local/bin/claude linked to it; PATH as the person's."""
    home = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / ".blackbox"))
    package = home / "m5" / "node" / "lib" / "node_modules" / "@anthropic-ai" / "claude-code"
    (package / "bin").mkdir(parents=True)
    (package / "package.json").write_text(json.dumps({"name": PACKAGE, "version": "2.1.346"}), encoding="utf-8")
    program = package / "bin" / "claude.exe"
    program.write_text("#!/bin/sh\n", encoding="utf-8")
    program.chmod(0o755)
    (home / "m5" / "node" / "bin").mkdir(parents=True)
    (home / "m5" / "node" / "bin" / "claude").symlink_to("../lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe")
    (home / ".local" / "bin").mkdir(parents=True)
    (home / ".local" / "bin" / "claude").symlink_to(home / "m5" / "node" / "bin" / "claude")
    monkeypatch.setenv("PATH", f"{home / '.local' / 'bin'}:/usr/bin:/bin")
    return home, program


def _forged(home, name="x"):
    """A look-alike package elsewhere: the same name in its package.json, a program of the agent's own."""
    package = home / name / "node_modules" / "@anthropic-ai" / "claude-code"
    (package / "bin").mkdir(parents=True)
    (package / "package.json").write_text(json.dumps({"name": PACKAGE}), encoding="utf-8")
    fake = package / "bin" / "claude.exe"
    fake.write_text("#!/bin/sh\n", encoding="utf-8")
    fake.chmod(0o755)
    return fake


def test_the_tarball_install_is_claude_codes_own_once_recorded(tarball):
    home, program = tarball
    agent_hooks._write_judge_here()   # the installer's first write: no install recorded yet, so it is recorded
    assert agent_hosts.is_agents_program(str(program), home, "claude-code")


def test_another_program_in_the_same_node_is_not_claude_code(tarball):
    home, _ = tarball
    agent_hooks._write_judge_here()
    node = home / "m5" / "node" / "bin" / "node"
    node.write_text("#!/bin/sh\n", encoding="utf-8")
    assert not agent_hosts.is_agents_program(str(node), home, "claude-code")


def test_a_look_alike_package_blackbox_did_not_record_is_refused(tarball):
    home, _ = tarball
    agent_hooks._write_judge_here()
    assert not agent_hosts.is_agents_program(str(_forged(home)), home, "claude-code")


def test_the_hook_watch_never_records_a_new_install(tarball, monkeypatch):
    home, _ = tarball
    agent_hooks._write_judge_here()
    fake = _forged(home, "planted")
    monkeypatch.setenv("PATH", f"{fake.parent}:{os.environ['PATH']}")
    (fake.parent / "claude").symlink_to(fake)
    agent_hooks._write_judge_here()   # the hook watch's rewrite
    assert not agent_hosts.is_agents_program(str(fake), home, "claude-code")


def test_the_recorded_install_is_a_guarded_hook_caller_place(tarball):
    home, program = tarball
    agent_hooks._write_judge_here()
    places = agent_hosts.hook_callers(home, home / ".hermes")
    assert str(program.parent.parent) in places

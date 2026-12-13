"""On Linux every file the agent sandbox closes is closed even when it does not exist yet.

Security finding (LOOP-002 cycle 76, map N5 depth 2: the Linux agent sandbox). The Linux launcher
closes a place by mounting over it when the agent starts (helper/src/platform/linux/sandbox plan.rs);
a place missing at that moment gets no mount, so the agent can create it. Round 6 and G62.2 answered
this for run-later settings with empty no-op placeholders (``placeholders.wanted``), but only files
in ``NOOP_FILES`` and the refused run-later settings get one. The sandbox's own policy also closes
Hermes' ``.env`` (credentials Hermes loads outside the sandbox) and the agents' hook settings files
(``own_places``), and those get no placeholder: when one is missing at start the sandboxed agent may
create it, and Hermes or the agent reads it later outside the sandbox. Among them are files those
agents RUN: OpenCode's Blackbox plugin file and Cline's hook scripts. (The shell files of G62.2 are
fixed on their own branch and left out here.) On macOS
the Seatbelt rule names the path whether or not the file exists, so this is Linux only.

Contract: for a home where the policy's closed files do not exist yet, ``placeholders.wanted`` returns
a placeholder for every file the policy closes to writing (``no_write_files``). Red on fcc7e81d31.
Unit level on any OS; the write itself needs a live Linux run (the OS tester's schedule).
"""

from __future__ import annotations

import pytest

from plugins.blackbox.shields.files import mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import platform
from plugins.blackbox.shields.files.sandbox.platform.linux import placeholders


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    (real / ".hermes" / "blackbox").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(real / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(platform, "startup_places", lambda folder: ([], [], []))
    return real


@pytest.mark.parametrize("place", [".hermes/.env", ".hermes/config.yaml", ".claude/settings.json", ".cursor/hooks.json",
                                   ".config/opencode/plugin/blackbox.js", "Documents/Cline/Hooks/PreToolUse"])
def test_a_closed_file_missing_at_start_is_still_closed(home, place):
    places = sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("claude-code",)))
    path = str(home / place)
    assert path in places.no_write_files, f"precondition: the policy closes {place}"
    _folders, made = placeholders.wanted(places, str(home))
    assert path in made, f"{place} is closed only if it exists: a sandboxed agent may create it on Linux"

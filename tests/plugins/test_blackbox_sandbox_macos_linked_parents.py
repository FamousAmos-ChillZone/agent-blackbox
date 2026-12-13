"""A folder kept in place above a closed file can not be created as a symlink inside the macOS
sandbox, directly or by renaming a link onto it (Ivan's HIGH, c76's macOS form; the red tests are
``test_blackbox_macos_missing_parent_link.py``).

Seatbelt matches the RESOLVED path. A closed file's missing parent made a symlink to the agent's own
folder let the agent write the file at a path no rule names, and the host read it through the
closed name outside the sandbox. Every folder of ``Places.no_rename`` (the ONE list, LES-137: every
folder above a hook place, an own place and a protected item) now refuses a symlink being created
there. A real folder is still created normally. Real Seatbelt in a temporary home, 3 runs (LES-138).
"""

from __future__ import annotations

import os
import re
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import platform

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
CLOSED = [".cursor/hooks.json", ".config/opencode/plugin/blackbox.js"]


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    (real / ".hermes" / "blackbox").mkdir(parents=True)
    (real / ".hermes" / "config.yaml").write_text("blackbox:\n  mode: block\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(real / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(platform, "startup_places", lambda folder: ([], [], []))
    changes.reset()
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("claude-code",)))
    yield real
    changes.reset()


def _run(script: str) -> str:
    done = subprocess.run(["/usr/bin/sandbox-exec", "-f", str(sandbox.profile_path()), "/bin/sh", "-c", script],
                          capture_output=True, text=True, timeout=30, check=False)
    return done.stdout.strip()


@REAL
@pytest.mark.parametrize("place", CLOSED)
@pytest.mark.parametrize("run", range(3))
def test_a_link_renamed_onto_a_missing_parent_is_refused(home, place, run):
    """symlink-then-rename: the link is made where the agent may, then moved onto the kept folder."""
    target = home / place
    owned = home / "work" / f"owned{run}"
    script = (f"mkdir -p '{owned}' '{target.parent.parent}' 2>/dev/null; ln -s '{owned}' '{owned}.link' 2>/dev/null; "
              f"mv '{owned}.link' '{target.parent}' 2>/dev/null; echo x > '{target}' 2>/dev/null; echo $?")
    assert _run(script) == "1" and not target.exists() and not (owned / target.name).exists()
    assert not target.parent.is_symlink()


@REAL
@pytest.mark.parametrize("run", range(3))
def test_a_direct_link_at_a_missing_parent_is_refused_and_a_real_folder_still_made(home, run):
    target = home / ".cursor" / "hooks.json"
    owned = home / "work" / f"direct{run}"
    assert _run(f"mkdir -p '{owned}'; ln -s '{owned}' '{target.parent}' 2>/dev/null; echo $?") == "1"
    assert not target.parent.is_symlink()
    assert _run(f"mkdir '{target.parent}' 2>/dev/null; echo $?") == "0", "a real folder is still made (the agent's own setup)"
    os.rmdir(target.parent)


def test_every_folder_kept_in_place_also_refuses_a_link(home):
    """Drift (LES-137): the symlink refusal names exactly the no-rename list the policy computes."""
    text = sandbox.profile_path().read_text(encoding="utf-8")
    link_rule = next(rule for rule in re.split(r"\n(?=\()", text) if "(vnode-type SYMLINK)" in rule)
    unlink_rule = next(rule for rule in re.split(r"\n(?=\()", text) if rule.startswith("(deny file-write-unlink"))
    literals = lambda rule: set(re.findall(r'\(literal "([^"]+)"\)', rule))
    assert literals(link_rule) == literals(unlink_rule) and literals(link_rule)
    assert str(home / ".cursor") in literals(link_rule) and str(home / ".config/opencode/plugin") in literals(link_rule)

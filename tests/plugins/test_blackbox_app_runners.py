"""Hooks-only agents may not have Shortcuts or Automator run work outside Blackbox (DOM-007 N25;
``detection/app_runners.py``; Theo's residual on the on-request launch agents, LOOP-007 cycle 5).

A shortcut or an Automator workflow can run a shell script in another app's process, where no hook sees
it. Unit level: nothing here runs shortcuts, osascript, open or automator.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.detection import detect_all
from plugins.blackbox.detection import app_runners
from plugins.blackbox.ruleset import Ruleset


def _found(command: str) -> list[str]:
    return [f.matched for f in detect_all("terminal", {"command": command}, Ruleset()) if f.matched == app_runners.MATCHED]


@pytest.mark.parametrize("command", [
    "shortcuts run Clean", "shortcuts run 'Clean up' -i in.txt -o out.txt", '"shortcuts" run x', "env -i /usr/bin/shortcuts run x",
    "shortcuts view x", "S=shortcuts; $S run x", "bash -c 'shortcuts run x'",
    "osascript -e 'tell application \"Shortcuts Events\" to run shortcut \"x\"'",
    "osascript -e 'tell application id \"com.apple.shortcuts.events\" to run shortcut \"x\"'",
    "osascript -l JavaScript -e 'Application(\"Shortcuts Events\").shortcuts.byName(\"x\").run()'",
    "open shortcuts://run-shortcut?name=x", 'open "SHORTCUTS://x"', "open -a Shortcuts", "open -a /System/Applications/Shortcuts.app",
    "open -b com.apple.shortcuts", "automator w.workflow", "automator -i in.txt w.workflow", "nice automator w.workflow",
])
def test_every_route_into_shortcuts_or_automator_is_found(command):
    assert _found(command) == [app_runners.MATCHED]


#: The fresh verifier on 5fff7107ac (HIGH): osascript's script read from a file, its input or a heredoc.
TELL = 'tell application "Shortcuts Events" to run shortcut "x"'
FED = [f"echo '{TELL}' | osascript", f"osascript <<E\n{TELL}\nE", f"cat > s.scpt <<E\n{TELL}\nE\nosascript s.scpt",
       f"osascript - <<'E'\n{TELL}\nE"]


@pytest.mark.parametrize("command", FED)
def test_osascript_fed_from_its_input_or_a_heredoc_is_found(command):
    assert _found(command) == [app_runners.MATCHED]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16-le"])
def test_osascript_running_a_script_file_that_addresses_shortcuts_is_found(tmp_path, encoding):
    """A compiled .scpt keeps its names as UTF-16: both are read."""
    script = tmp_path / "s.scpt"
    script.write_bytes(TELL.encode(encoding))
    assert _found(f"osascript {script}") == [app_runners.MATCHED]
    harmless = tmp_path / "n.scpt"
    harmless.write_bytes('display notification "done"'.encode(encoding))
    assert _found(f"osascript {harmless}") == []


@pytest.mark.parametrize("command", [
    "osascript <<E\ndisplay notification \"done\"\nE", "osascript /nonexistent/x.scpt",
    "shortcuts list", "shortcuts list --folders", "shortcuts sign -i a.shortcut -o b.shortcut", "shortcuts --help", "automator -h",
    "osascript -e 'tell application \"Finder\" to get name of front window'", "open https://example.com", "open -a TextEdit f.txt",
    "echo shortcuts run x", "git commit -m 'run shortcuts'", "man automator",
])
def test_harmless_or_unrelated_commands_are_left_alone(command):
    assert _found(command) == []


def test_the_finding_is_a_blockable_built_in_rule():
    finding = next(f for f in detect_all("terminal", {"command": "shortcuts run x"}, Ruleset()) if f.matched == app_runners.MATCHED)
    assert (finding.severity, finding.source, finding.category) == ("critical", "custom", "escalation")

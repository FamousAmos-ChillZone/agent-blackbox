"""Every refusal of the macOS agent sandbox names its kind in the system log (LOOP-001 cycle 21,
map N8: seeing refusals live, not only read back from a tool's output).

The kernel writes ``Sandbox: <program>(<pid>) deny(1) <operation> <target>`` for this sandbox and for
every one of Apple's own sandboxed services alike, and for a refused connection it names the RULE
(``remote:*:*``), never the address dialled. Each Blackbox rule now carries ``(with message
"blackbox:<kind>")``, which Seatbelt writes on the line below the deny (probed on macOS 27.2.1): the
helper can tell its agents' refusals from the system's and say what was refused (internet,
clipboard, a protected place …), live. The canary's no-report rule stays silent (KI-600).
"""

from __future__ import annotations

import datetime
import os
import re
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile
from plugins.blackbox.shields.files.sandbox.platform.macos.egress_profile import INTERNET
from plugins.blackbox.shields.files.sandbox.platform.macos.sbpl import REFUSAL_TAG, tagged
from tests.waiting import wait_until

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK)
                          or not os.access("/usr/bin/log", os.X_OK), reason="a real Seatbelt sandbox and the system log need macOS")
#: Every permission refused, a folder kept out, the internet closed: every rule a profile can hold.
EVERYTHING = Allowances(refused=frozenset({"local-ports", "docker", "clipboard", "camera-mic", "keychain", "internet"}),
                        internet_closed=True, hidden=("/Users/me/clients",), read_only=("/Users/me/Documents",),
                        tool_folders=("/Users/me/.local/bin",))
#: The deny lines the helper reads (sandbox_denials.rs predicate): the sandbox kext, in the kernel
#: (pid 0) — a program named ``Sandbox`` writing the same text never matches.
DENIALS = ('senderImagePath == "/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox" AND processID == 0 '
           'AND eventMessage CONTAINS " deny(" AND eventMessage CONTAINS "{tag}"')


def _rules(text: str) -> list[str]:
    """The profile's top-level rules (a rule may span lines)."""
    return [rule.strip() for rule in re.split(r"\n(?=\()", text) if rule.strip().startswith("(")]


def test_every_deny_of_a_full_profile_names_its_kind(tmp_path):
    places = build([str(tmp_path / "Vault")], [], [], str(tmp_path / "canary"))
    denies = [rule for rule in _rules(macos_profile.render(places, "", EVERYTHING)) if rule.startswith("(deny")]
    untagged = [rule for rule in denies if f'(with message "{REFUSAL_TAG}' not in rule and "(with no-report)" not in rule]
    assert denies and not untagged, untagged
    assert sum("(with no-report)" in rule for rule in denies) == 1, "only the canary is silent"


def test_a_rule_that_says_how_it_is_reported_is_left_as_is():
    assert tagged(["(deny file-read* (literal \"/c\") (with no-report))", "(allow signal)"], "x") == \
        ["(deny file-read* (literal \"/c\") (with no-report))", "(allow signal)"]
    assert tagged(["(deny lsopen)"], "protected") == ['(deny lsopen (with message "blackbox:protected"))']


def _logged(since: str, tag: str) -> list[str]:
    shown = subprocess.run(["/usr/bin/log", "show", "--start", since, "--style", "compact", "--predicate", DENIALS.format(tag=tag)],
                           capture_output=True, text=True, timeout=60, check=False).stdout
    return [line for line in shown.splitlines() if " deny(" in line]


@REAL
def test_each_kind_of_refusal_reaches_the_log_with_its_kind(tmp_path):
    """A refused read of a protected place, a refused connection and a refused clipboard each show
    up as the helper reads them, naming their kind; the same reads outside the sandbox work (LES-165)."""
    vault = tmp_path / "Vault"
    vault.mkdir()
    (vault / "secret.txt").write_text("x", encoding="utf-8")
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([str(vault)], [], [], str(tmp_path / "canary")), "",
                                            Allowances(refused=frozenset({"clipboard", "internet"}), internet_closed=True)),
                       encoding="utf-8")
    probe = ["/bin/sh", "-c", f'/bin/cat "{vault}/secret.txt"; /usr/bin/pbpaste; /usr/bin/nc -z -G 2 1.1.1.1 443; echo done']
    assert subprocess.run(["/bin/cat", str(vault / "secret.txt")], capture_output=True, timeout=30, check=False).returncode == 0
    since = (datetime.datetime.now() - datetime.timedelta(seconds=2)).strftime("%Y-%m-%d %H:%M:%S")
    done = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), *probe], capture_output=True, text=True, timeout=60, check=False)
    assert "done" in done.stdout and "x" not in done.stdout.split("done")[0], done.stdout
    for kind in (macos_profile.PROTECTED, "clipboard", INTERNET):
        lines = wait_until(lambda kind=kind: _logged(since, REFUSAL_TAG + kind), timeout=30, what=f"a {kind} refusal in the log")
        assert lines, kind

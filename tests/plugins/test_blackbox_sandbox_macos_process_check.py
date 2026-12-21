"""Whether a process is really inside a sandbox, asked of macOS itself (the 1.9.1 review's session-start check: the hook
asks the system, so an agent started round Blackbox's launcher — an alias, a function, ZDOTDIR, PATH — is seen).

Contract: ``platform.process_is_sandboxed(pid) -> SandboxCheck`` (exported from the sandbox platform facade):
SANDBOXED for a process under Seatbelt, NOT_SANDBOXED for one that is not, and COULD_NOT_TELL whenever the answer
can not be trusted: a pid of 0 or below, a process that is not there before or after the question (``sandbox_check``
answers 1, "sandboxed", for a pid nobody holds, and 0 for pid 0, measured on macOS 27.2.1). A caller treats
COULD_NOT_TELL as not proven sandboxed (LES-159).
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox import platform
from tests.waiting import wait_until

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
pytestmark = REAL
OPEN_PROFILE = "(version 1)\n(allow default)\n"


@pytest.fixture
def children(tmp_path):
    """A plain child and one under Seatbelt, both waiting on their stdin; stopped at the end."""
    profile = tmp_path / "open.sb"
    profile.write_text(OPEN_PROFILE, encoding="utf-8")
    started = [subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
               for command in (["/bin/cat"], ["/usr/bin/sandbox-exec", "-f", str(profile), "/bin/cat"])]
    try:
        yield started
    finally:
        for child in started:
            child.kill()
            child.wait(timeout=30)


def test_the_answer_is_one_of_three():
    assert {each.name for each in platform.SandboxCheck} == {"SANDBOXED", "NOT_SANDBOXED", "COULD_NOT_TELL"}


@pytest.mark.parametrize("run", range(3))
def test_a_process_under_seatbelt_is_sandboxed_and_a_plain_one_is_not(children, run):
    plain, boxed = children
    wait_until(lambda: platform.process_is_sandboxed(boxed.pid) is platform.SandboxCheck.SANDBOXED,
               what="the sandboxed child under Seatbelt")
    assert platform.process_is_sandboxed(plain.pid) is platform.SandboxCheck.NOT_SANDBOXED


def test_a_process_that_is_gone_is_never_called_sandboxed(children):
    plain, _boxed = children
    plain.kill()
    plain.wait(timeout=30)
    assert platform.process_is_sandboxed(plain.pid) is platform.SandboxCheck.COULD_NOT_TELL


@pytest.mark.parametrize("pid", [0, -1, -5])
def test_a_pid_no_process_can_hold_could_not_tell(pid):
    assert platform.process_is_sandboxed(pid) is platform.SandboxCheck.COULD_NOT_TELL

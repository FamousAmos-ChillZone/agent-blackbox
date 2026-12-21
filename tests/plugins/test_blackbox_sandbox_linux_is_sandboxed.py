"""Linux's ``process_is_sandboxed(pid)``: whether an agent's process really runs inside Blackbox's sandbox, asked by
the dashboard (outside every sandbox) at an agent's session start (DEC-265's guard, the session-start check of the
security review of the 1.9.1 everyday sandbox, §H; the contract is the manager's: ``SandboxCheck`` SANDBOXED /
NOT_SANDBOXED / COULD_NOT_TELL).

SANDBOXED needs every signal the launcher leaves and the agent can not take back: ``NoNewPrivs: 1``, a user and a mount
namespace other than the asker's, and the launcher's cgroup scope (``blackbox-agents.slice/blackbox-agent-….scope``).
One missing is NOT_SANDBOXED (an alias, a function, ``ZDOTDIR`` or a PATH that bypassed the launcher, or another
sandbox such as flatpak's). Anything that can not be read is COULD_NOT_TELL, never SANDBOXED (LES-159), and so is an
asker that is itself inside a sandbox (its namespaces are no reference).

These build a ``/proc`` of their own; the real kernel's is proven on a Linux bench (the last test, gated like the
real-kernel shell-startup test).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from plugins.blackbox.shields.files.sandbox.platform.linux import sandboxed
from plugins.blackbox.shields.files.sandbox.platform.sandbox_check import SandboxCheck

ASKER, AGENT = 100, 200
SCOPE = "0::/user.slice/user-1000.slice/user@1000.service/blackbox.slice/blackbox-agents.slice/blackbox-agent-0123456789ab-5f3c.scope\n"
OUTSIDE = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/vte-spawn-1.scope\n"


def _process(proc: Path, pid: int, *, nnp="1", user="4026532000", mnt="4026532001", cgroup=SCOPE) -> None:
    folder = proc / str(pid)
    (folder / "ns").mkdir(parents=True)
    if nnp is not None:
        (folder / "status").write_text(f"Name:\tclaude\nUid:\t1000\t1000\t1000\t1000\nNoNewPrivs:\t{nnp}\nSeccomp:\t2\n", encoding="utf-8")
    if cgroup is not None:
        (folder / "cgroup").write_text(cgroup, encoding="utf-8")
    for kind, number in (("user", user), ("mnt", mnt)):
        if number is not None:
            os.symlink(f"{kind}:[{number}]", folder / "ns" / kind)


@pytest.fixture
def proc(tmp_path):
    proc = tmp_path / "proc"
    _process(proc, ASKER, nnp="0", user="4026531837", mnt="4026531841", cgroup=OUTSIDE)   # the dashboard
    return proc


def _check(proc: Path, **agent) -> SandboxCheck:
    _process(proc, AGENT, **agent)
    return sandboxed.process_is_sandboxed(AGENT, reference_pid=ASKER, proc=str(proc))


def test_an_agent_with_every_mark_of_the_launcher_is_sandboxed(proc):
    assert _check(proc) is SandboxCheck.SANDBOXED


@pytest.mark.parametrize("change", [{"nnp": "0"}, {"user": "4026531837"}, {"mnt": "4026531841"}, {"cgroup": OUTSIDE},
                                    {"cgroup": "0::/blackbox-agents.slice/not-ours.scope\n"},
                                    {"cgroup": "0::/user.slice/blackbox-agent-0123456789ab-1.scope\n"}],
                         ids=["no no_new_privs", "the asker's user namespace", "the asker's mount namespace",
                              "outside the agents' slice", "another scope in the slice", "a look-alike scope elsewhere"])
def test_one_missing_mark_is_not_sandboxed(proc, change):
    """A launcher bypass (an alias, ZDOTDIR, PATH) or another sandbox (flatpak's bwrap also sets no_new_privs and its
    own namespaces, but not Blackbox's scope)."""
    assert _check(proc, **change) is SandboxCheck.NOT_SANDBOXED


@pytest.mark.parametrize("missing", [{"nnp": None}, {"user": None}, {"mnt": None}, {"cgroup": None}],
                         ids=["status", "user namespace", "mount namespace", "cgroup"])
def test_anything_unreadable_is_could_not_tell_never_sandboxed(proc, missing):
    assert _check(proc, **missing) is SandboxCheck.COULD_NOT_TELL


def test_a_process_that_is_gone_is_could_not_tell(proc):
    assert sandboxed.process_is_sandboxed(4242, reference_pid=ASKER, proc=str(proc)) is SandboxCheck.COULD_NOT_TELL


def test_an_asker_inside_a_sandbox_is_no_reference_could_not_tell(tmp_path):
    proc = tmp_path / "proc"
    _process(proc, ASKER)                                   # the asker carries the launcher's marks itself
    _process(proc, AGENT, user="4026532100", mnt="4026532101")
    assert sandboxed.process_is_sandboxed(AGENT, reference_pid=ASKER, proc=str(proc)) is SandboxCheck.COULD_NOT_TELL


def test_a_status_without_a_no_new_privs_line_is_could_not_tell(proc):
    _process(proc, AGENT)
    (proc / str(AGENT) / "status").write_text("Name:\tclaude\n", encoding="utf-8")
    assert sandboxed.process_is_sandboxed(AGENT, reference_pid=ASKER, proc=str(proc)) is SandboxCheck.COULD_NOT_TELL


def test_a_bad_pid_is_could_not_tell(proc):
    for pid in (0, -1, True, "200"):
        assert sandboxed.process_is_sandboxed(pid, reference_pid=ASKER, proc=str(proc)) is SandboxCheck.COULD_NOT_TELL


def test_the_answer_reads_as_sandboxed_only_when_it_is():
    assert [bool(answer.sandboxed) for answer in SandboxCheck] == [answer is SandboxCheck.SANDBOXED for answer in SandboxCheck]


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the facade exports Linux's check on Linux")
def test_the_platform_facade_exports_it():
    from plugins.blackbox.shields.files.sandbox import platform
    assert platform.process_is_sandboxed is sandboxed.process_is_sandboxed and platform.SandboxCheck is SandboxCheck


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the real /proc is Linux's")
def test_on_the_real_kernel_this_process_is_not_sandboxed_by_itself():
    """Asked about itself, the asker is never sandboxed (same namespaces): NOT_SANDBOXED, or COULD_NOT_TELL where the
    test runs inside some sandbox of its own — never SANDBOXED."""
    assert sandboxed.process_is_sandboxed(os.getpid()) is not SandboxCheck.SANDBOXED

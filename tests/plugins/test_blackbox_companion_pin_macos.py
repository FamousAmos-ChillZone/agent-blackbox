"""macOS: the companion app's pin refuses a program that another can steer (security sweep of the 1.10 line,
finding 4, the engine's half; the key-replacement rule is a separate change).

* ``DYLD_LIBRARY_PATH`` and ``DYLD_FRAMEWORK_PATH`` load code into a program as ``DYLD_INSERT_LIBRARIES`` does (a
  library or framework found first in a folder the caller names), so they are injection variables too: a pinned app
  started with one is "automated", never the companion (``agent_hooks.observe.asker``).
* An app signed with ``get-task-allow``, ``disable-library-validation`` or ``allow-dyld-environment-variables`` lets
  another program change its running code: it is never pinned, and never holds a pin
  (``kernel.code_signing.pinned``).
"""

from __future__ import annotations

import pytest

from plugins.blackbox.agent_hooks.observe import asker

PID, LEADER = 812, 1


@pytest.mark.parametrize("name", ["DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "DYLD_INSERT_LIBRARIES"])
def test_a_program_started_with_a_loader_variable_is_automated(monkeypatch, name):
    monkeypatch.setattr(asker.platform, "process_variable", lambda pid, variable: "/tmp/agent" if (pid, variable) == (PID, name) else "")
    monkeypatch.setattr(asker.os, "getsid", lambda pid: LEADER)
    assert asker.automation_of([PID], []) == name


@pytest.mark.parametrize("name", ["DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH"])
def test_a_loader_variable_the_login_session_set_itself_is_the_persons(monkeypatch, name):
    monkeypatch.setattr(asker.platform, "process_variable", lambda pid, variable: "/opt/lib" if variable == name else "")
    monkeypatch.setattr(asker.os, "getsid", lambda pid: LEADER)
    assert asker.automation_of([PID], []) == ""

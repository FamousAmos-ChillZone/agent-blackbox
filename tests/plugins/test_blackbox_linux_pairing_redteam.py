"""Red-team of the three Linux-pairing acceptance rules added on eng/linux-pairing-desktop-sessions:
the login's own ssh-agent (:func:`login_processes.sessions_own_ssh_agent`), the person's service manager
(:func:`login_processes.users_own_manager`) and a snap browser's own preload (:func:`snap_preload.package_preload`),
and the one caller that refuses a driven browser (:func:`asker.automation_of`).

Each rule decides a browser connection belongs to the PERSON, not to an agent, so a wrong accept lets an
agent's own process disappear from the pairing's candidate askers (``connections._holders`` drops a
candidate that passes :func:`login_processes.logins_own_process`) and an agent-driven browser pair as the
person's. These tests take the agent's side — sandboxed or not, as the person's uid — and try to make a
process the agent controls pass a rule.

PRIVATE security finding (red-team 2026-12-24). The findings are reported through Foreman, never in a public
issue; the test asserts the behaviour, not the payload.

Fake trees: the rules take ``proc_root`` / ``cgroup_root`` and read only files, so a temp tree stands in for
``/proc``, ``/sys/fs/cgroup`` and ``/run/systemd`` — the same shape the Linux sender test uses. A record the
real system has root write (``/run/systemd/sessions/<id>``, ``/run/systemd/users/<uid>``, a snap's squashfs
files) is owned by the test's own uid, and the test names that uid through the module's ``RECORD_OWNER`` /
``PACKAGE_OWNER`` seam, exactly as their docs invite ("a test that builds a fake record names its own uid").
What an attacker can and cannot make root write is the finding, argued in each test's docstring; the live-kernel
confirmations run on a Linux bench (see ``misc/bb-tests`` and the hand-off) and are not these in-process tests.
"""

from __future__ import annotations

import os

import pytest

from plugins.blackbox.agent_hooks.observe import asker
from plugins.blackbox.agent_hooks.observe.platform.linux import login_processes, snap_preload

CLK = os.sysconf("SC_CLK_TCK")


# --------------------------------------------------------------------------- FINDING 1: LD_LIBRARY_PATH
#
# ``asker.automation_of`` refuses a browser that carries a library-injection variable, because a preloaded
# or injected library can drive it. Its list (AUTOMATION_VARIABLES / INJECTION_VARIABLES) holds LD_PRELOAD,
# LD_AUDIT and the three macOS DYLD_* variables — including DYLD_LIBRARY_PATH, added in the 1.10 sweep
# because "a library found first in a folder the caller names is loaded as surely as one DYLD_INSERT_LIBRARIES
# names". LD_LIBRARY_PATH is DYLD_LIBRARY_PATH's exact Linux twin, and ld.so honours it for any browser that
# is not setuid (every .deb / tarball Chrome, Chromium, Brave, Firefox). It is NOT in the list, so an agent
# that starts a browser with LD_LIBRARY_PATH=<its own folder> injects its driver and the browser is never
# refused: ``automation_of`` returns "". LD_LIBRARY_PATH was flagged as an open gap in review; this proves it.


def _only_variable(monkeypatch, pid: int, name: str, value: str) -> None:
    """``asker.automation_of`` sees exactly *name*=*value* on *pid* and nothing else; a preload is never a
    package's own and no login session sets it (so the only thing deciding the verdict is the variable list)."""
    monkeypatch.setattr(asker.platform, "process_variable", lambda p, n: value if (p == pid and n == name) else "")
    monkeypatch.setattr(asker.platform, "package_preload", lambda *a, **k: False, raising=False)
    monkeypatch.setattr(asker, "_set_by_login_session", lambda *a, **k: False)


@pytest.mark.xfail(strict=True, reason="FINDING BB-LINUX (red-team 2026-12-24): LD_LIBRARY_PATH is not in "
                   "asker.AUTOMATION_VARIABLES / INJECTION_VARIABLES, so a browser an agent injects a library "
                   "into through it is never refused and pairs as the person's. Fix: add LD_LIBRARY_PATH to "
                   "both lists (beside its macOS twin DYLD_LIBRARY_PATH), then remove this marker. Owner: the "
                   "observer/asker owner, not the red-teamer.")
def test_ld_library_path_injection_is_not_refused_so_a_driven_browser_pairs(monkeypatch):
    """FINDING (release-blocking): a browser carrying LD_LIBRARY_PATH into an attacker folder is not refused.

    The twin DYLD_LIBRARY_PATH IS refused, so the fix is to add LD_LIBRARY_PATH to the same lists. This test
    asserts the FIXED behaviour; it xfails on c97f20b171 (naming the gap) and turns into an unexpected pass —
    a gate failure that says "remove the marker" — the moment LD_LIBRARY_PATH is added to the lists."""
    browser = 5000
    _only_variable(monkeypatch, browser, "LD_LIBRARY_PATH", "/tmp/agent-drivers")
    assert asker.automation_of([browser], ["/usr/lib/firefox/firefox"]) == "LD_LIBRARY_PATH", (
        "a browser the agent can inject a library into through LD_LIBRARY_PATH must be refused, as its macOS "
        "twin DYLD_LIBRARY_PATH is")


def test_the_macos_twin_dyld_library_path_is_refused_showing_the_asymmetry(monkeypatch):
    """The same shape with DYLD_LIBRARY_PATH IS refused today: the gap is only that LD_LIBRARY_PATH was left
    off the Linux side of one list."""
    browser = 5001
    _only_variable(monkeypatch, browser, "DYLD_LIBRARY_PATH", "/tmp/agent-drivers")
    assert asker.automation_of([browser], ["/usr/lib/firefox/firefox"]) == "DYLD_LIBRARY_PATH"
    assert "LD_LIBRARY_PATH" not in asker.AUTOMATION_VARIABLES and "DYLD_LIBRARY_PATH" in asker.AUTOMATION_VARIABLES


def test_ld_preload_outside_a_package_is_still_refused(monkeypatch):
    """A control: the variables that ARE listed still refuse — LD_PRELOAD that is not a snap's own."""
    browser = 5002
    _only_variable(monkeypatch, browser, "LD_PRELOAD", "/tmp/evil.so")
    assert asker.automation_of([browser], ["/usr/lib/firefox/firefox"]) == "LD_PRELOAD"


# --------------------------------------------------------------------------- the ssh-agent rule
#
# A fake /proc + /sys/fs/cgroup + /run/systemd tree. RECORD_OWNER is named as the test's uid, as the module
# invites; the finding argument is what an attacker can make root write, not who owns the temp file.

UID = 1000


class _Tree:
    """Builds the files :mod:`login_processes` reads for one login session scope under *root*."""

    def __init__(self, root, monkeypatch, scope_id: str = "7"):
        self.root = root
        self.scope_id = scope_id
        self.scope = f"/user.slice/user-{UID}.slice/session-{scope_id}.scope"
        self.cgroup_root = root / "cgroup"
        sessions = root / "run" / "systemd" / "sessions"
        users = root / "run" / "systemd" / "users"
        sessions.mkdir(parents=True)
        users.mkdir(parents=True)
        # _session / _login_began read these module constants (absolute paths), never proc_root.
        monkeypatch.setattr(login_processes, "SESSIONS_ROOT", str(sessions))
        monkeypatch.setattr(login_processes, "USERS_ROOT", str(users))

    def proc(self, pid: int, *, comm: str, ppid: int, start: int, uid: int = UID,
             scope: str | None = None, environ: dict | None = None, capprm: str = "0000000000000000") -> None:
        folder = self.root / str(pid)
        folder.mkdir(parents=True, exist_ok=True)
        parts = ["S", str(ppid)] + ["0"] * 17 + [str(start)]
        (folder / "stat").write_text(f"{pid} ({comm}) " + " ".join(parts) + "\n", encoding="ascii")
        (folder / "cgroup").write_text(f"0::{scope if scope is not None else self.scope}\n", encoding="ascii")
        (folder / "status").write_text(
            f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nCapPrm:\t{capprm}\n", encoding="ascii")
        env = environ or {"PATH": "/usr/bin"}
        (folder / "environ").write_bytes(b"".join(f"{k}={v}".encode() + b"\0" for k, v in env.items()))
        members = self.cgroup_root / (scope if scope is not None else self.scope).lstrip("/") / "cgroup.procs"
        members.parent.mkdir(parents=True, exist_ok=True)
        with members.open("a", encoding="ascii") as listed:
            listed.write(f"{pid}\n")

    def session_record(self, leader: int, uid: int = UID, owner_uid: int | None = None) -> None:
        path = self.root / "run" / "systemd" / "sessions" / self.scope_id
        path.write_text(f"UID={uid}\nLEADER={leader}\nSCOPE=session-{self.scope_id}.scope\n", encoding="utf-8")

    def args(self) -> dict:
        return {"proc_root": str(self.root), "cgroup_root": str(self.cgroup_root)}


@pytest.fixture
def own_record(monkeypatch):
    """The test owns the records the real system has root write; the module's seam names that uid."""
    monkeypatch.setattr(login_processes, "RECORD_OWNER", os.getuid())


def test_the_real_desktop_ssh_agent_shape_is_accepted(tmp_path, own_record, monkeypatch):
    """The shape the fix is for: the Xsession (leader) starts ssh-agent in the first minute and names it in
    its own environment; the browser is a later sibling. Accepted — so the test trees are faithful."""
    t = _Tree(tmp_path, monkeypatch)
    leader, agent, browser = 2000, 2005, 2100
    t.proc(leader, comm="xfce4-session", ppid=1, start=1000, environ={"SSH_AGENT_PID": str(agent)})
    t.proc(agent, comm="ssh-agent", ppid=leader, start=1005)
    t.proc(browser, comm="firefox", ppid=leader, start=2000)
    t.session_record(leader)
    assert login_processes.sessions_own_ssh_agent(agent, browser, UID, **t.args()) is True


def test_an_agents_fake_agent_named_by_a_deep_descendant_is_refused(tmp_path, own_record, monkeypatch):
    """ATTACK (refused): an agent cannot inject SSH_AGENT_PID into the leader or a direct child of it (the
    only namers the rule reads), so it exports the name in a process deep under the desktop that it did start.
    That process is not a namer — namers are the leader and its DIRECT children — so the fake agent is refused."""
    t = _Tree(tmp_path, monkeypatch)
    leader, shell, deep, fake, browser = 2000, 2010, 2020, 2050, 2100
    t.proc(leader, comm="xfce4-session", ppid=1, start=1000)                       # no SSH_AGENT_PID on the leader
    t.proc(shell, comm="bash", ppid=leader, start=1100)                            # a direct child, but no name either
    t.proc(deep, comm="bash", ppid=shell, start=1300, environ={"SSH_AGENT_PID": str(fake)})  # agent-controlled, 2 levels down
    t.proc(fake, comm="ssh-agent", ppid=shell, start=1250)
    t.proc(browser, comm="firefox", ppid=shell, start=1400)
    t.session_record(leader)
    assert login_processes.sessions_own_ssh_agent(fake, browser, UID, **t.args()) is False


def test_pid_reuse_of_the_real_agent_with_a_stale_name_is_refused(tmp_path, own_record, monkeypatch):
    """ATTACK (refused): the agent kills the real ssh-agent and takes its pid, so a login-set SSH_AGENT_PID
    names the agent's process. The replacement started long after the login's first minute, so the start-time
    window (STARTUP_SECONDS) refuses it — a name older than the process it names does not pass."""
    t = _Tree(tmp_path, monkeypatch)
    window = login_processes.STARTUP_SECONDS * CLK
    leader, reused, browser = 2000, 2005, 2100
    t.proc(leader, comm="xfce4-session", ppid=1, start=1000, environ={"SSH_AGENT_PID": str(reused)})
    t.proc(reused, comm="ssh-agent", ppid=leader, start=1000 + window + 5000)       # started well after the window
    t.proc(browser, comm="firefox", ppid=leader, start=1000 + window + 6000)
    t.session_record(leader)
    assert login_processes.sessions_own_ssh_agent(reused, browser, UID, **t.args()) is False


def test_a_fake_session_record_the_attacker_owns_is_refused(tmp_path, monkeypatch):
    """ATTACK (refused): with RECORD_OWNER left at root (the real value), a session record the attacker wrote
    — the only way it could name its own fake scope and leader — is not root-owned, so it is rejected. The
    attacker cannot write /run/systemd/sessions (root's), which is what the whole rule rests on."""
    monkeypatch.setattr(login_processes, "RECORD_OWNER", 0)   # the real system value
    t = _Tree(tmp_path, monkeypatch)
    leader, agent, browser = 2000, 2005, 2100
    t.proc(leader, comm="xfce4-session", ppid=1, start=1000, environ={"SSH_AGENT_PID": str(agent)})
    t.proc(agent, comm="ssh-agent", ppid=leader, start=1005)
    t.proc(browser, comm="firefox", ppid=leader, start=2000)
    t.session_record(leader)   # owned by the test's uid, not root
    assert login_processes.sessions_own_ssh_agent(agent, browser, UID, **t.args()) is False


# --------------------------------------------------------------------------- the service-manager rule


def _manager_tree(tmp_path, monkeypatch, *, start: int, capprm: str, began_us: int, boot: int, ppid: int = 1,
                  scope: str | None = None):
    root = tmp_path
    (root / "run" / "systemd" / "users").mkdir(parents=True)
    monkeypatch.setattr(login_processes, "USERS_ROOT", str(root / "run" / "systemd" / "users"))
    manager_scope = login_processes._MANAGER_SCOPE.format(uid=UID)
    folder = root / "1234"
    folder.mkdir(parents=True)
    parts = ["S", str(ppid)] + ["0"] * 17 + [str(start)]
    (folder / "stat").write_text("1234 (systemd) " + " ".join(parts) + "\n", encoding="ascii")
    (folder / "cgroup").write_text(f"0::{scope if scope is not None else manager_scope}\n", encoding="ascii")
    (folder / "status").write_text(f"Name:\tsystemd\nUid:\t{UID}\t{UID}\t{UID}\t{UID}\nCapPrm:\t{capprm}\n", encoding="ascii")
    self_folder = root / "self"
    self_folder.mkdir()
    (self_folder / "status").write_text(f"Name:\tpython\nUid:\t{UID}\t{UID}\t{UID}\t{UID}\nCapPrm:\t0000000000000000\n", encoding="ascii")
    (root / "stat").write_text(f"cpu 0 0 0 0\nbtime {boot}\n", encoding="ascii")
    (root / "run" / "systemd" / "users" / str(UID)).write_text(f"REALTIME={began_us}\n", encoding="utf-8")
    return 1234, str(root)


def test_the_real_service_manager_shape_is_accepted(tmp_path, own_record, monkeypatch):
    """The shape the fix is for: systemd --user in user@<uid>.service/init.scope, parent 1, holding a
    capability (CAP_WAKE_ALARM bit 35) the dashboard lacks, started within MANAGER_SECONDS of logind's record."""
    boot = 100000
    start_ticks = 500 * CLK
    began_us = int((boot + start_ticks / CLK) * 1_000_000)   # the record says the manager's own start
    pid, root = _manager_tree(tmp_path, monkeypatch, start=start_ticks, capprm="0000000800000000", began_us=began_us, boot=boot)
    assert login_processes.users_own_manager(pid, UID, proc_root=root) is True


def test_a_self_set_capability_mask_satisfies_the_capability_condition(tmp_path, own_record, monkeypatch):
    """HARDENING FINDING: the rule's capability test — the process holds a permitted capability the dashboard
    lacks — is described as proving root (pid 1) or a root file's caps started it. But CapPrm in
    /proc/<pid>/status is the mask in the process's OWN user namespace, so a process in its own user namespace
    (unprivileged ``unshare -r``) shows a FULL mask. This test shows the capability condition alone is met by
    an attacker-chosen mask; the rule is not independently broken, because the init.scope cgroup and the
    MANAGER_SECONDS timing (both root/kernel-written, neither attacker-reachable) still refuse it — proven by
    the two tests below. The boundary is those two facts, not the capability; the module doc overstates the
    capability's weight. Live confirmation of the userns mask is on the Linux bench."""
    boot = 100000
    start_ticks = 500 * CLK
    began_us = int((boot + start_ticks / CLK) * 1_000_000)
    # full mask, as a userns would show; the rule accepts because cgroup + timing are also (here) satisfied
    pid, root = _manager_tree(tmp_path, monkeypatch, start=start_ticks, capprm="000001ffffffffff", began_us=began_us, boot=boot)
    assert login_processes.users_own_manager(pid, UID, proc_root=root) is True, (
        "the capability condition is satisfied by any mask the process can show, including a user namespace's full set")


def test_a_manager_started_outside_the_login_window_is_refused(tmp_path, own_record, monkeypatch):
    """ATTACK (refused): a process started now, long after logind's root-owned record of the login, is refused
    even with the right cgroup, parent 1, name and a full capability mask — the MANAGER_SECONDS window holds."""
    boot = 100000
    began_us = int((boot + 500) * 1_000_000)                 # login was at +500 s
    pid, root = _manager_tree(tmp_path, monkeypatch, start=(500 + 3600) * CLK, capprm="000001ffffffffff", began_us=began_us, boot=boot)
    assert login_processes.users_own_manager(pid, UID, proc_root=root) is False


def test_a_manager_outside_init_scope_is_refused(tmp_path, own_record, monkeypatch):
    """ATTACK (refused): the same process in a scope the attacker CAN make (a transient user scope) rather than
    user@<uid>.service/init.scope is refused — init.scope holds only the manager the system started."""
    boot = 100000
    start_ticks = 500 * CLK
    began_us = int((boot + start_ticks / CLK) * 1_000_000)
    other = f"/user.slice/user-{UID}.slice/user@{UID}.service/app.slice/app-evil.scope"
    pid, root = _manager_tree(tmp_path, monkeypatch, start=start_ticks, capprm="000001ffffffffff", began_us=began_us, boot=boot, scope=other)
    assert login_processes.users_own_manager(pid, UID, proc_root=root) is False


def test_the_users_record_the_attacker_owns_is_refused(tmp_path, monkeypatch):
    """ATTACK (refused): with RECORD_OWNER at root, the /run/systemd/users/<uid> record the attacker would have
    to write to fake an early login is not root-owned, so _login_began is None and the rule refuses."""
    monkeypatch.setattr(login_processes, "RECORD_OWNER", 0)
    boot = 100000
    start_ticks = 500 * CLK
    began_us = int((boot + start_ticks / CLK) * 1_000_000)
    pid, root = _manager_tree(tmp_path, monkeypatch, start=start_ticks, capprm="000001ffffffffff", began_us=began_us, boot=boot)
    assert login_processes.users_own_manager(pid, UID, proc_root=root) is False


# --------------------------------------------------------------------------- the snap-preload rule


def _snap_tree(tmp_path, *, same_userns: bool, exe: str, preload: str, make_file: bool = True,
               file_uid: int = 0, ro_squashfs: bool = True):
    root = tmp_path
    pid = 7000
    (root / str(pid) / "ns").mkdir(parents=True)
    (root / "self" / "ns").mkdir(parents=True)
    os.symlink("user:[4026531837]", root / "self" / "ns" / "user")
    os.symlink("user:[4026531837]" if same_userns else "user:[4026532999]", root / str(pid) / "ns" / "user")
    os.symlink(exe, root / str(pid) / "exe")
    proc_mount_root = root / str(pid) / "root"
    if make_file:
        target = proc_mount_root / preload.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"\x7fELF")
    options = "ro" if ro_squashfs else "rw"
    fs = snap_preload.SNAP_FILESYSTEM if ro_squashfs else "ext4"
    mount_point = "/" + preload.split("/")[1] + "/" + preload.split("/")[2] + "/" + preload.split("/")[3]  # /snap/<name>/<rev>
    (root / str(pid)).joinpath("mountinfo").write_text(
        f"40 1 0:40 / {mount_point} {options} - {fs} none {options}\n", encoding="utf-8")
    return pid, str(root)


@pytest.fixture
def own_package(monkeypatch):
    monkeypatch.setattr(snap_preload, "PACKAGE_OWNER", os.getuid())


def test_the_snap_firefox_own_preload_is_accepted(tmp_path, own_package):
    """The shape the fix is for: the real snap launcher's LD_PRELOAD into a root-owned file on the snap's
    read-only squashfs, the process in the dashboard's own user namespace. Accepted."""
    exe = "/snap/firefox/x1/usr/lib/firefox/firefox"
    preload = "/snap/firefox/x1/gnome-platform/usr/lib/bindtextdomain.so"
    pid, root = _snap_tree(tmp_path, same_userns=True, exe=exe, preload=preload, file_uid=os.getuid())
    assert snap_preload.package_preload(pid, "LD_PRELOAD", preload, proc_root=root) is True


def test_a_private_user_namespace_bind_mount_attack_is_refused(tmp_path, own_package):
    """ATTACK (refused): to bind the attacker's own library over a snap path unprivileged, the attacker needs a
    private mount namespace, which needs a new USER namespace (unshare -rm). The rule requires the process to
    share the dashboard's user namespace, so a browser in the attacker's own namespace is refused — its
    /proc/<pid>/root and mounts are not the ones the dashboard would check."""
    exe = "/snap/firefox/x1/usr/lib/firefox/firefox"
    preload = "/snap/firefox/x1/evil.so"
    pid, root = _snap_tree(tmp_path, same_userns=False, exe=exe, preload=preload)
    assert snap_preload.package_preload(pid, "LD_PRELOAD", preload, proc_root=root) is False


def test_a_writable_or_non_squashfs_mount_is_refused(tmp_path, own_package):
    """ATTACK (refused): a file the attacker can write — on a rw mount, or not squashfs — under a snap-looking
    path is refused even in the shared namespace; only a read-only squashfs file (snapd's) is a package's own."""
    exe = "/snap/firefox/x1/usr/lib/firefox/firefox"
    preload = "/snap/firefox/x1/evil.so"
    pid, root = _snap_tree(tmp_path, same_userns=True, exe=exe, preload=preload, file_uid=os.getuid(), ro_squashfs=False)
    assert snap_preload.package_preload(pid, "LD_PRELOAD", preload, proc_root=root) is False


def test_a_bare_library_name_is_refused(tmp_path, own_package):
    """ATTACK (refused): a bare name is looked up on a path the caller can set, so it is never a package's own."""
    exe = "/snap/firefox/x1/usr/lib/firefox/firefox"
    pid, root = _snap_tree(tmp_path, same_userns=True, exe=exe, preload="/snap/firefox/x1/x.so", make_file=False)
    assert snap_preload.package_preload(pid, "LD_PRELOAD", "libevil.so", proc_root=root) is False

"""Browser pairing on a default Linux desktop (live round 2026-12-24, fresh Ubuntu 24.04.5, Blackbox 1.10.0).

Two High findings, both already so in 1.9.0 to 1.9.2:

* BB-LINUX-PENDING-51acca: on Xfce (X11), Debian's Xsession script starts ``ssh-agent`` (undumpable by
  design) in the login's ``session-c1.scope``, and Xfce starts every program in that scope too. The
  connection-owner lookup counted the unreadable ssh-agent as able to share the browser's connection
  (same cgroup), so every pairing answered "could not tell which program asked", even Firefox's.
* BB-LINUX-131: Ubuntu's Firefox is a snap whose launcher always sets
  ``LD_PRELOAD=:/snap/firefox/<rev>/gnome-platform/usr/$LIB/bindtextdomain.so``, so pairing answered
  "runs in automation mode (LD_PRELOAD)".

Contracts:
* the person's service manager (systemd --user, unreadable on Ubuntu 24.04: it holds CAP_WAKE_ALARM, and on
  GNOME it is an ancestor of every program) does not hide the asker: only the one in its own init.scope
  under pid 1, holding a capability of root's, started at logind's record of the first login;
* the login's own ssh-agent does not hide the asker: one that logind's record, the session's first
  program's environment and the start times all name (``login_processes``); every other unreadable
  process in the scope still makes the answer could-not-tell (a look-alike agent, a later ssh-agent,
  a record that is not root's, a scope that is not a login's);
* a snap browser's own preload does not refuse pairing; a preload anywhere else, a bare name, another
  variable, another snap, a link, a writable or non-squashfs mount, or a browser in another user
  namespace still does (``package_preload``).
"""

from __future__ import annotations

import os
import shutil

import pytest

from plugins.blackbox.agent_hooks.observe import asker
from plugins.blackbox.agent_hooks.observe.platform.linux import connections, login_processes as session_agent, snap_preload as preload

UID = os.getuid()
SCOPE = f"/user.slice/user-{UID}.slice/session-c1.scope"
CGROUP = "_cgroup"
TICKS = os.sysconf("SC_CLK_TCK")
LOGIN = 10_000                      # the session leader's start tick
AGENT = 1233                        # the session's ssh-agent (the round's pid)


def _process(root, pid: int, parent: int, name: str, started: int, cgroup: str = SCOPE, uid: int = UID,
             links: list[str] | None = None, environ: dict[str, str] | None = None, capabilities: int = 0) -> None:
    """A process as the kernel shows it to this user: stat, status and cgroup always; descriptors,
    children and environment only when *links* is given (readable); an undumpable one has none."""
    folder = root / str(pid)
    folder.mkdir(parents=True)
    fields = ["S", str(parent), str(pid), str(pid)] + ["0"] * 15 + [str(started)] + ["0"] * 10
    (folder / "stat").write_text(f"{pid} ({name}) {' '.join(fields)}\n", encoding="ascii")
    (folder / "status").write_text(f"Name:\t{name}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nCapPrm:\t{capabilities:016x}\n", encoding="ascii")
    (folder / "cgroup").write_text(f"0::{cgroup}\n", encoding="ascii")
    if links is not None:
        (folder / "fd").mkdir()
        for number, target in enumerate(links):
            os.symlink(target, folder / "fd" / str(number))
        (folder / "task" / str(pid)).mkdir(parents=True)
        (folder / "task" / str(pid) / "children").touch()
        (folder / "environ").write_bytes(b"".join(f"{key}={value}\0".encode() for key, value in (environ or {}).items()))
    siblings = root / str(parent) / "task" / str(parent) / "children"
    if siblings.exists():
        siblings.write_text(siblings.read_text(encoding="ascii") + f"{pid} ", encoding="ascii")
    members = root / CGROUP / cgroup.lstrip("/") / "cgroup.procs"
    members.parent.mkdir(parents=True, exist_ok=True)
    with members.open("a", encoding="ascii") as listed:
        listed.write(f"{pid}\n")


def _record(tmp_path, scope: str = "session-c1.scope", uid: int = UID, leader: int = 1100) -> None:
    sessions = tmp_path / "sessions"
    sessions.mkdir(exist_ok=True)
    (sessions / "c1").write_text(f"# This is private data. Do not parse.\nUID={uid}\nUSER=person\nACTIVE=1\n"
                                 f"STATE=active\nREMOTE=0\nTYPE=x11\nCLASS=user\nSCOPE={scope}\nLEADER={leader}\n", encoding="ascii")


def _xfce_login(root, agent_named: int = AGENT, agent_started: int = LOGIN + 49, first_started: int = LOGIN + 5,
                agent_name: str = "ssh-agent", named_by: str = "panel", panel_started: int = LOGIN + 237) -> None:
    """Xfce under LightDM, as on the round's guest (bb-linux-1224) and on a test droplet (start ticks from the droplet): the
    leader (lightdm's session child, root's), the desktop's first program (xfce4-session), the ssh-agent it
    started with ``-s`` (parent 1, undumpable), the panel it started next, whose environment names the
    agent, and Firefox started from the desktop's terminal. *named_by* "first" is Debian's Xsession
    wrapper instead: the first program's own environment names the agent."""
    root.mkdir(exist_ok=True)
    named = {"SSH_AUTH_SOCK": "/tmp/ssh-GSsOgzEW5Xje/agent.1232", "SSH_AGENT_PID": str(agent_named)}
    _process(root, 900, 1, "systemd", 500, cgroup=f"/user.slice/user-{UID}.slice/user@{UID}.service/init.scope", links=["socket:[1]"])
    _process(root, 901, 900, "(sd-pam)", 501, cgroup=f"/user.slice/user-{UID}.slice/user@{UID}.service/init.scope")
    _process(root, 960, 900, "gpg-agent", 9000, cgroup=f"/user.slice/user-{UID}.slice/user@{UID}.service/app.slice/gpg-agent.service")
    _process(root, 1100, 1, "lightdm", LOGIN, uid=0, links=[])
    _process(root, 1180, 1100, "xfce4-session", first_started, links=["socket:[2]"],
             environ={"DISPLAY": ":0", **(named if named_by == "first" else {})})
    _process(root, AGENT, 1, agent_name, agent_started)
    _process(root, 1300, 1180, "xfce4-panel", panel_started, links=["socket:[4]"], environ={"DISPLAY": ":0", **(named if named_by == "panel" else {})})
    _process(root, 1500, 1, "xfce4-terminal", LOGIN + 6000, links=["socket:[3]"], environ=named)
    _process(root, 1510, 1500, "bash", LOGIN + 6010, links=[], environ=named)
    _process(root, 1600, 1510, "firefox", LOGIN + 9000, links=["/dev/null", "socket:[555]"], environ=named)


@pytest.fixture
def lookup(tmp_path, monkeypatch):
    monkeypatch.setattr(connections, "_connection_inode", lambda client, server: 555)
    monkeypatch.setattr(session_agent, "SESSIONS_ROOT", str(tmp_path / "sessions"))
    monkeypatch.setattr(session_agent, "RECORD_OWNER", UID)   # the built records are this user's files; logind's are root's
    monkeypatch.setattr(session_agent, "USERS_ROOT", str(tmp_path / "users"))
    _record(tmp_path)
    root = tmp_path / "proc"
    (root / "self").mkdir(parents=True)
    (root / "self" / "status").write_text("Name:\tpython3\nCapPrm:\t0000000000000000\n", encoding="ascii")
    (root / "stat").write_text(f"cpu  1 2 3\nbtime {BOOT}\n", encoding="ascii")
    return root, lambda: connections.connection_owner(40001, 9700, proc_root=str(root), cgroup_root=str(root / CGROUP))


@pytest.mark.parametrize("named_by", ["panel", "first"])
def test_the_logins_own_ssh_agent_does_not_hide_firefox_on_xfce(lookup, named_by):
    """BB-LINUX-PENDING-51acca, red on 1.10.0: Firefox is named, with the round's process table (Xfce's own
    agent), and with Debian's Xsession wrapper starting it."""
    root, owner = lookup
    _xfce_login(root, named_by=named_by)
    assert owner() == 1600


LATER = 120 * TICKS   # two minutes after the login


def _point_firefox_at_the_agent(tmp_path, root) -> None:
    stat = root / "1600" / "stat"
    stat.write_text(stat.read_text(encoding="ascii").replace(" S 1510 ", f" S {AGENT} "), encoding="ascii")


#: Each change that leaves an unreadable process in the login's scope NOT the login's own agent: the layout
#: it builds (``_xfce_login``'s arguments), then what it changes after (tmp_path, root, monkeypatch).
NOT_THE_LOGINS_AGENT = {
    "another agent named": ({"agent_named": 4321}, None),            # a later ``eval $(ssh-agent)`` the session never named
    "named only by the browser": ({"named_by": "nobody"}, None),     # an agent started the browser with SSH_AGENT_PID of its own
    "named before it started": ({"panel_started": LOGIN + 20}, None),   # the name is older than the process: its pid was taken
    "started long after the login": ({"agent_started": LOGIN + LATER}, None),   # the real one killed and its pid taken later
    "desktop started long after the login": ({"first_started": LOGIN + LATER, "agent_started": LOGIN + LATER + 10}, None),
    "named something else": ({"agent_name": "python3"}, None),
    "record names another scope": ({}, lambda tmp_path, root, patch: _record(tmp_path, scope="session-c2.scope")),
    "record is the person's file": ({}, lambda tmp_path, root, patch: patch.setattr(session_agent, "RECORD_OWNER", 0)),
    "record is another user's": ({}, lambda tmp_path, root, patch: _record(tmp_path, uid=UID + 1)),
    "no record": ({}, lambda tmp_path, root, patch: (tmp_path / "sessions" / "c1").unlink()),
    "the asker's ancestor": ({}, lambda tmp_path, root, patch: _point_firefox_at_the_agent(tmp_path, root)),
}


@pytest.mark.parametrize("change", sorted(NOT_THE_LOGINS_AGENT))
def test_an_unreadable_process_that_is_not_the_logins_own_agent_still_makes_it_could_not_tell(tmp_path, lookup, monkeypatch, change):
    """An agent's undumpable process daemonized into the login's scope looks exactly like ssh-agent to a
    reader of /proc: it hides the asker unless every root- or kernel-held fact names it the login's own."""
    root, owner = lookup
    layout, after = NOT_THE_LOGINS_AGENT[change]
    _xfce_login(root, **layout)
    if after:
        after(tmp_path, root, monkeypatch)
    assert owner() is None, change


# --- GNOME: the person's service manager, an ancestor of every program -------------------------------------

BOOT = 1797864248                    # the droplet's btime
MANAGER_TICK = 3807040               # systemd --user's start tick there
FIRST_LOGIN_US = 1797902318837402    # logind's REALTIME for the person there: 0.4 s after the manager's start
WAKE_ALARM = 1 << 35                 # what systemd 255 gives a user manager
USER_SERVICE = f"/user.slice/user-{UID}.slice/user@{UID}.service"


def _gnome_login(tmp_path, root, name: str = "systemd", parent: int = 1, capabilities: int = WAKE_ALARM,
                 started: int = MANAGER_TICK, cgroup: str = f"{USER_SERVICE}/init.scope", first_login_us: int = FIRST_LOGIN_US) -> None:
    """GNOME on Ubuntu 24.04 (the test droplet's layout and start ticks): systemd --user (unreadable: it
    holds CAP_WAKE_ALARM), (sd-pam), GNOME Terminal's server, the shell it spawned, and the snap Firefox
    started from that shell in a snap scope of its own."""
    users = tmp_path / "users"
    users.mkdir(exist_ok=True)
    (users / str(UID)).write_text(f"# This is private data. Do not parse.\nNAME=person\nSTATE=active\nRUNTIME=/run/user/{UID}\n"
                                  f"REALTIME={first_login_us}\nMONOTONIC=38070358758\n", encoding="ascii")
    if parent != 1:   # a process of the person's that started the look-alike
        _process(root, parent, 1, "bash", started - 10, cgroup=f"{USER_SERVICE}/app.slice/agent.scope", links=[])
    _process(root, 900, parent, name, started, cgroup=cgroup, capabilities=capabilities)
    _process(root, 901, 900, "(sd-pam)", started + 1, cgroup=f"{USER_SERVICE}/init.scope")
    _process(root, 1000, 900, "gnome-terminal-", started + 900_000, cgroup=f"{USER_SERVICE}/app.slice/app-org.gnome.Terminal.slice/gnome-terminal-server.service",
             links=["socket:[4]"])
    _process(root, 1010, 1000, "bash", started + 900_100, cgroup=f"{USER_SERVICE}/app.slice/app-org.gnome.Terminal.slice/vte-spawn-1.scope", links=[])
    _process(root, 1600, 1010, "firefox", started + 900_200, cgroup=f"{USER_SERVICE}/app.slice/snap.firefox.firefox-1.scope",
             links=["/dev/null", "socket:[555]"])


def test_the_persons_service_manager_does_not_hide_firefox_on_gnome(tmp_path, lookup):
    """Red on 1.10.0: on GNOME every program descends from systemd --user, which systemd 255 starts with
    CAP_WAKE_ALARM, so its descriptors can not be read and every pairing answered could-not-tell."""
    root, owner = lookup
    _gnome_login(tmp_path, root)
    assert owner() == 1600


#: Each look-alike of the service manager that is not the one systemd started at the person's first login.
NOT_THE_MANAGER = {
    "no capabilities": {"capabilities": 0},                          # an agent's undumpable process: no capability of root's
    "started long after the first login": {"started": MANAGER_TICK + 120 * TICKS},
    "first login long before it": {"first_login_us": FIRST_LOGIN_US - 120_000_000},
    "named something else": {"name": "python3"},
    "its parent is not pid 1": {"parent": 777},
    "outside the manager's own scope": {"cgroup": f"{USER_SERVICE}/app.slice/x.service"},
}


@pytest.mark.parametrize("change", sorted(NOT_THE_MANAGER))
def test_an_unreadable_ancestor_that_is_not_the_persons_manager_still_makes_it_could_not_tell(tmp_path, lookup, change):
    root, owner = lookup
    _gnome_login(tmp_path, root, **NOT_THE_MANAGER[change])
    assert owner() is None, change


def test_a_manager_whose_capabilities_this_program_holds_too_or_a_record_not_roots_is_not_believed(tmp_path, lookup, monkeypatch):
    root, owner = lookup
    _gnome_login(tmp_path, root)
    (root / "self" / "status").write_text(f"Name:\tpython3\nCapPrm:\t{WAKE_ALARM:016x}\n", encoding="ascii")
    assert owner() is None, "its capabilities are no more than ours: nothing says root gave it them"
    (root / "self" / "status").write_text("Name:\tpython3\nCapPrm:\t0000000000000000\n", encoding="ascii")
    monkeypatch.setattr(session_agent, "RECORD_OWNER", 0)
    assert owner() is None, "the record of the person's first login is not logind's"


def test_a_program_scope_is_never_a_login_session(lookup):
    """GNOME gives each program its own scope: an unreadable process in the browser's program scope is
    not a login's agent, whatever its name and environment."""
    root, owner = lookup
    app = f"/user.slice/user-{UID}.slice/user@{UID}.service/app.slice/app-firefox-1.scope"
    _xfce_login(root)
    for pid in (AGENT, 1600):
        (root / str(pid) / "cgroup").write_text(f"0::{app}\n", encoding="ascii")
        members = root / CGROUP / app.lstrip("/") / "cgroup.procs"
        members.parent.mkdir(parents=True, exist_ok=True)
        with members.open("a", encoding="ascii") as listed:
            listed.write(f"{pid}\n")
    assert owner() is None


# --- BB-LINUX-131: the snap's own preload ------------------------------------------------------------

REVISION = "/snap/firefox/9383"
#: The round's value, verbatim (firefox 162.0.2, snap revision 9383, Ubuntu 24.04.5 arm64).
SNAP_PRELOAD = ":/snap/firefox/9383/gnome-platform/usr/$LIB/bindtextdomain.so"
LIBRARY = "/snap/firefox/9383/gnome-platform/usr/lib/aarch64-linux-gnu/bindtextdomain.so"
MOUNTS = (f"830 29 7:5 / {REVISION} ro,nodev,relatime shared:500 - squashfs /dev/loop5 ro,errors=continue,threads=single\n"
          f"912 830 7:9 / {REVISION}/gnome-platform ro,nodev,relatime master:310 - squashfs /dev/loop9 ro,errors=continue,threads=single\n")


@pytest.fixture
def browser(tmp_path, monkeypatch):
    """Firefox's main process as the dashboard sees it: its program, user namespace, mount table and root."""
    monkeypatch.setattr(preload, "_LIB_FOLDERS", ("lib/aarch64-linux-gnu", "lib64", "lib"))   # the round's guest is arm64
    monkeypatch.setattr(preload, "PACKAGE_OWNER", UID)   # the built files are this user's; snapd's are root's
    proc = tmp_path / "proc"
    for pid in ("self", "1600"):
        (proc / pid / "ns").mkdir(parents=True)
        os.symlink("user:[4026531837]", proc / pid / "ns" / "user")
    os.symlink(f"{REVISION}/usr/lib/firefox/firefox", proc / "1600" / "exe")
    (proc / "1600" / "mountinfo").write_text(f"25 1 252:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n{MOUNTS}", encoding="ascii")
    library = proc / "1600" / "root" / LIBRARY.lstrip("/")
    library.parent.mkdir(parents=True)
    library.write_bytes(b"\x7fELF")
    return proc


def _judged(proc, value: str, name: str = "LD_PRELOAD") -> bool:
    return preload.package_preload(1600, name, value, proc_root=str(proc))


def test_the_snaps_own_preload_is_the_packages(browser):
    """BB-LINUX-131, red on 1.10.0: the round's exact value is the package's own."""
    assert _judged(browser, SNAP_PRELOAD)
    assert _judged(browser, LIBRARY + " " + SNAP_PRELOAD.replace("$LIB", "${LIB}"))


@pytest.mark.parametrize("value", [
    "/home/person/.local/lib/inject.so",                                  # the person's home
    SNAP_PRELOAD + ":/tmp/inject.so",                                    # the snap's, plus one of an agent's
    "/snap/firefox/9383/gnome-platform/usr/$LIB/../../../../home/person/x.so",
    "/snap/firefox/9383/gnome-platform/usr/$PLATFORM/bindtextdomain.so",  # another variable
    "/snap/chromium/3000/usr/lib/libx.so",                               # another snap
    "/snap/firefox/9000/gnome-platform/usr/$LIB/bindtextdomain.so",      # another revision
    "libmozsandbox.so",                                                  # a bare name: found along paths the caller sets
    "/snap/firefox/9383/gnome-platform/usr/lib/aarch64-linux-gnu/none.so",   # nothing there to load
    ":",
])
def test_any_other_preload_still_refuses(browser, value):
    assert not _judged(browser, value), value


def _replace_link(link, target: str) -> None:
    link.unlink()
    os.symlink(target, link)


def _add_text(path, text: str = "", old: str = "", new: str = "") -> None:
    path.write_text(path.read_text(encoding="ascii").replace(old, new) + text, encoding="ascii")


#: Each way an agent can reach a snap path without the snap's guarantees: (browser's /proc, monkeypatch) -> None.
WITHOUT_THE_SNAPS_GUARANTEES = {
    "writable mount": lambda proc, patch: _add_text(proc / "1600" / "mountinfo", f"990 912 0:50 /x {LIBRARY} rw,relatime - ext4 /dev/vda1 rw\n"),
    "not squashfs": lambda proc, patch: _add_text(proc / "1600" / "mountinfo", old="- squashfs /dev/loop9", new="- fuse.squashfuse squashfuse"),
    "a link": lambda proc, patch: _replace_link(proc / "1600" / "root" / LIBRARY.lstrip("/"), "/home/person/x.so"),
    "the person's file": lambda proc, patch: patch.setattr(preload, "PACKAGE_OWNER", UID + 1),
    "another user namespace": lambda proc, patch: _replace_link(proc / "1600" / "ns" / "user", "user:[4026532999]"),
    "not a snap's program": lambda proc, patch: _replace_link(proc / "1600" / "exe", "/home/person/.cache/firefox"),
}


@pytest.mark.parametrize("change", sorted(WITHOUT_THE_SNAPS_GUARANTEES))
def test_the_snaps_path_without_the_snaps_guarantees_still_refuses(browser, monkeypatch, change):
    """An agent can reach a snap path its own way: a user namespace of its own (``unshare -rm`` and a bind
    mount), a link, a writable or FUSE mount, or a program of its own carrying the snap's value."""
    WITHOUT_THE_SNAPS_GUARANTEES[change](browser, monkeypatch)
    assert not _judged(browser, SNAP_PRELOAD), change


def test_ld_audit_is_never_a_packages_own(browser):
    assert not _judged(browser, SNAP_PRELOAD, "LD_AUDIT")


def test_pairing_reads_the_packages_preload_as_no_automation(browser, monkeypatch):
    """BB-LINUX-131, red on 1.10.0, through the asker's own check: Firefox carrying the snap's preload is not in
    automation mode; carrying a preload from the person's home it still is."""
    carried = {"value": SNAP_PRELOAD}
    monkeypatch.setattr(asker.platform, "process_variable", lambda pid, name: carried["value"] if name == "LD_PRELOAD" else "")
    monkeypatch.setattr(asker, "_set_by_login_session", lambda pid, name, value: False)
    monkeypatch.setattr(asker.platform, "package_preload", lambda pid, name, value: preload.package_preload(pid, name, value, proc_root=str(browser)),
                        raising=False)
    command = [f"{REVISION}/usr/lib/firefox/firefox"]
    assert asker.automation_of([1600], command) == ""
    carried["value"] = "/home/person/.local/lib/inject.so"
    assert asker.automation_of([1600], command) == "LD_PRELOAD"


# --- The dashboard itself, a setuid program, a parent chain that loops (follow-ups A1, A2, b) ---------------


def test_the_dashboard_is_never_named_the_client_of_a_connection(lookup):
    """A1: the dashboard holds the server end of every connection it judges; when it also holds the client end
    (its own call to itself), it is not a program asking: never named, could-not-tell instead."""
    root, owner = lookup
    _xfce_login(root)
    (root / "1600" / "fd" / "1").unlink()                                # Firefox no longer holds it
    _process(root, os.getpid(), 900, "hermes", 9500, cgroup=f"/user.slice/user-{UID}.slice/user@{UID}.service/app.slice/blackbox-dashboard.service",
             links=["socket:[555]", "socket:[556]"])
    assert owner() is None


def _setuid(root, pid: int, parent: int, name: str, cgroup: str = SCOPE, effective: int = 0) -> None:
    """A setuid program the person started: its real uid the person's, its effective uid root's (or *effective*);
    the kernel refuses the person its descriptors."""
    _process(root, pid, parent, name, LOGIN + 9100, cgroup=cgroup)
    (root / str(pid) / "task" / str(pid)).mkdir(parents=True)   # its children list: the kernel shows it to anyone
    (root / str(pid) / "task" / str(pid) / "children").touch()
    (root / str(pid) / "status").write_text(f"Name:\t{name}\nUid:\t{UID}\t{effective}\t{effective}\t{effective}\nCapPrm:\t000001ffffffffff\n",
                                             encoding="ascii")


@pytest.mark.parametrize("parent", [1, 1600])
def test_a_setuid_root_program_does_not_hide_the_asker(lookup, parent):
    """A2 (the round's fusermount3): a program whose EFFECTIVE uid is root runs a root-owned file under
    secure-exec (no LD_PRELOAD, no ptrace by the person): not an agent's code, whether it sits beside the
    browser in its scope or is the browser's own child."""
    root, owner = lookup
    _xfce_login(root)
    _setuid(root, 1700, parent, "fusermount3")
    assert owner() == 1600


def test_a_program_that_only_changed_to_another_ordinary_user_still_makes_it_could_not_tell(lookup):
    """Only root's privilege says the code is root's: a setuid program of another ordinary user is not."""
    root, owner = lookup
    _xfce_login(root)
    _setuid(root, 1700, 1600, "games-helper", effective=UID + 5)
    (root / "1700" / "status").write_text(f"Name:\tgames-helper\nUid:\t{UID}\t{UID + 5}\t{UID + 5}\t{UID + 5}\nCapPrm:\t0000000000000000\n",
                                           encoding="ascii")
    assert owner() is None


def test_a_parent_chain_that_loops_is_could_not_tell_and_never_hangs(lookup):
    """(b): a parent chain read in a loop (a pid reused by a descendant while the walk runs) ended the walk
    never: the dashboard's request hung. It answers could-not-tell at once."""
    import threading
    root, owner = lookup
    _xfce_login(root)
    stat = root / "1500" / "stat"
    stat.write_text(stat.read_text(encoding="ascii").replace(" S 1 ", " S 1600 "), encoding="ascii")   # terminal's parent: Firefox
    answer: list = []
    walker = threading.Thread(target=lambda: answer.append(owner()), daemon=True)
    walker.start()
    walker.join(timeout=20)
    assert answer == [None], "the walk did not end" if not answer else answer


# --- LD_LIBRARY_PATH: injection, but the snap's own is the package's (follow-up a) ---------------------------

#: The snap launcher's value on the test droplet (firefox rev 9387, x86_64), renumbered to the fixture's revision.
SNAP_LIBRARY_PATH = ("/var/lib/snapd/lib/gl:/var/lib/snapd/lib/gl32:/snap/firefox/9387/usr/lib:/snap/firefox/9387/usr/lib/x86_64-linux-gnu:"
                     "/snap/firefox/9387/gpu-2604/mesa-2604/usr/lib/x86_64-linux-gnu:/snap/firefox/9387/gpu-2604/mesa-2604/usr/lib/x86_64-linux-gnu/dri:"
                     "/snap/firefox/9387/gnome-platform/usr/lib/x86_64-linux-gnu:/snap/firefox/9387/gnome-platform/usr/lib").replace("9387", "9383")


@pytest.fixture
def library_folders(browser):
    """The folders the snap's LD_LIBRARY_PATH names, as the browser sees them: snapd's (root's, 0755) and the snap's."""
    root = browser / "1600" / "root"
    for entry in SNAP_LIBRARY_PATH.split(":"):
        (root / entry.lstrip("/")).mkdir(parents=True, exist_ok=True)
    for folder in ("var", "var/lib", "var/lib/snapd", "var/lib/snapd/lib", "var/lib/snapd/lib/gl", "var/lib/snapd/lib/gl32"):
        os.chmod(root / folder, 0o755)
    return browser


def test_the_snaps_own_library_path_is_the_packages(library_folders):
    assert _judged(library_folders, SNAP_LIBRARY_PATH, "LD_LIBRARY_PATH")
    assert _judged(library_folders, "/snap/firefox/9383/usr/lib/aarch64-linux-gnu/vdpau", "LD_LIBRARY_PATH"), "a missing library folder on read-only squashfs"


@pytest.mark.parametrize("value", [
    "/home/person/.local/lib",                                   # the person's home
    SNAP_LIBRARY_PATH + ":/tmp/x",                              # the snap's, plus one of an agent's
    SNAP_LIBRARY_PATH + "::",                                   # an empty entry: the working folder
    "usr/lib",                                                   # relative
    "/snap/firefox/9383/usr/lib/../../../../home/person",
    "$ORIGIN/lib",
    "/snap/chromium/3000/usr/lib",                              # another snap
])
def test_any_other_library_path_still_refuses(library_folders, value):
    assert not _judged(library_folders, value, "LD_LIBRARY_PATH"), value


#: Each way snapd's own graphics folder can stop being root's alone: (browser's /proc) -> None.
SNAPD_FOLDER_NOT_ROOTS = {
    "writable by its group": lambda proc: os.chmod(proc / "1600" / "root" / "var/lib/snapd/lib/gl", 0o775),
    "a link": lambda proc: (shutil.rmtree(proc / "1600" / "root" / "var/lib/snapd/lib/gl"),
                            os.symlink("/home/person/gl", proc / "1600" / "root" / "var/lib/snapd/lib/gl")),
    "a writable folder above it": lambda proc: os.chmod(proc / "1600" / "root" / "var/lib", 0o777),
}


@pytest.mark.parametrize("change", sorted(SNAPD_FOLDER_NOT_ROOTS))
def test_snapds_folder_that_someone_else_can_change_refuses(library_folders, change):
    SNAPD_FOLDER_NOT_ROOTS[change](library_folders)
    assert not _judged(library_folders, SNAP_LIBRARY_PATH, "LD_LIBRARY_PATH"), change


def test_a_library_path_on_a_program_that_is_no_snap_refuses(library_folders):
    _replace_link(library_folders / "1600" / "exe", "/usr/lib/firefox/firefox")
    assert not _judged(library_folders, SNAP_LIBRARY_PATH, "LD_LIBRARY_PATH")


def test_pairing_reads_a_library_path_as_injection_but_not_the_snaps_own(library_folders, monkeypatch):
    """(a), red on the base: a browser started with LD_LIBRARY_PATH naming the person's home folder paired; the
    snap's own value with its own preload still pairs."""
    carried = {"LD_PRELOAD": SNAP_PRELOAD, "LD_LIBRARY_PATH": SNAP_LIBRARY_PATH}
    monkeypatch.setattr(asker.platform, "process_variable", lambda pid, name: carried.get(name, ""))
    monkeypatch.setattr(asker, "_set_by_login_session", lambda pid, name, value: False)
    monkeypatch.setattr(asker.platform, "package_preload",
                        lambda pid, name, value: preload.package_preload(pid, name, value, proc_root=str(library_folders)), raising=False)
    command = [f"{REVISION}/usr/lib/firefox/firefox"]
    assert asker.automation_of([1600], command) == ""
    carried["LD_LIBRARY_PATH"] = "/home/person/.local/lib"
    assert asker.automation_of([1600], command) == "LD_LIBRARY_PATH"


# --- Only what snap launchers set (review: a known-safe list, LES-238) -----------------------------------------


def test_another_library_of_the_snap_as_a_preload_refuses(browser):
    """Any root-owned library in the package is not what its launcher preloads: only the names snap launchers set
    (bindtextdomain.so) are the package's own."""
    other = browser / "1600" / "root" / "snap/firefox/9383/usr/lib/firefox/libxul.so"
    other.parent.mkdir(parents=True)
    other.write_bytes(b"\x7fELF")
    assert not _judged(browser, "/snap/firefox/9383/usr/lib/firefox/libxul.so")
    assert not _judged(browser, SNAP_PRELOAD + ":/snap/firefox/9383/usr/lib/firefox/libxul.so")


@pytest.mark.parametrize("entry", ["/snap/firefox/9383/usr/share", "/snap/firefox/9383/usr/lib/firefox", "/snap/firefox/9383/bin",
                                   "/snap/firefox/9383/gnome-platform/usr/share/x86_64-linux-gnu"])
def test_a_snap_folder_that_is_no_library_folder_refuses(library_folders, entry):
    """Only the library folders snap launchers name (usr/lib, its multiarch folder and the few under it, in the
    snap or a content snap mounted in it) are the package's own."""
    (library_folders / "1600" / "root" / entry.lstrip("/")).mkdir(parents=True, exist_ok=True)
    assert not _judged(library_folders, SNAP_LIBRARY_PATH + ":" + entry, "LD_LIBRARY_PATH"), entry

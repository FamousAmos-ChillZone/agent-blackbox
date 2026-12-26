"""Strict home, the opt-in per-agent switch (DEC-212; ``platform/macos/home``, ``launch/strict_home.py``;
LOOP-007, DOM-007 N1.1 / N1.2 / N8): writes only in the started-in folder, caches and the agent's own
folders; hidden files read only from a measured list; other agents' folders closed; tool sign-ins asked once.

Every sandbox test runs the REAL Seatbelt on a temporary home folder (the conftest's HOME), 3 runs (LES-138).
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from plugins.blackbox.agent_hooks.protect import sandbox_errors
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.kernel.protected_defaults import HOME_SIGN_INS
from plugins.blackbox.shields.files import mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import permissions
from plugins.blackbox.shields.files.sandbox.permissions import Allowances, catalogue
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile
from plugins.blackbox.shields.files.sandbox.platform.macos.home import home_lines
from plugins.blackbox.shields.files.sandbox.platform.macos.launch import strict_home_script

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
MAC = pytest.mark.skipif(sys.platform != "darwin", reason="the Seatbelt profile is rendered on macOS")
STRICT = frozenset({"home-files", "tool-sign-ins"})


@pytest.fixture
def home(tmp_path, monkeypatch) -> Path:
    """A home folder the agent works in: a project, another project, settings, secrets, agents' folders."""
    folder = tmp_path / "home"
    for name, text in {"project/a.txt": "a", "other/b.txt": "b", "notes.txt": "n", ".gitconfig": "[user]\n",
                       ".pgpass": "secret", ".config/gh/hosts.yml": "token", ".config/someapp/x": "x",
                       ".claude/x": "c", ".codex/x": "x", ".cache/uv/x": "u", ".zsh_history": "h"}.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text, encoding="utf-8")
    monkeypatch.setenv("HOME", str(folder))
    return Path(os.path.realpath(folder))


def _run(home: Path, refused: frozenset, command: str, start: Path, agent: str = "codex") -> subprocess.CompletedProcess:
    """*command* in the real sandbox, started in *start* through the launcher's strict-home step."""
    text = macos_profile.render(build([], [], [], str(home / "canary")), "", Allowances(refused=refused, agent=agent))
    script = f't=$(cat "$1"); shift\n{strict_home_script()}exec {macos_profile.SANDBOX_EXEC} -p "$t" /bin/sh -c "$1"\n'
    (home.parent / "agent.sb").write_text(text, encoding="utf-8")
    return subprocess.run(["/bin/sh", "-c", script, "sh", str(home.parent / "agent.sb"), command], cwd=start,
                          capture_output=True, text=True, timeout=60, env={**os.environ, "HOME": str(home)}, check=False)


def _ok(home: Path, command: str, refused: frozenset = STRICT, start: Path | None = None, agent: str = "codex") -> bool:
    return _run(home, refused, command, start or home / "project", agent).returncode == 0


def test_strict_home_is_opt_in_and_says_what_it_breaks():
    """The founder's rule (DEC-200 as changed): a protection that blocks normal work is opt-in."""
    assert "home-files" not in permissions.allowances(permissions.Settings(), "claude-code").refused
    assert home_lines(Allowances(refused=frozenset({"tool-sign-ins"}))) == [], "sign-ins alone change nothing"
    entry = permissions.BY_ID["home-files"]
    assert "writes only in the folder it started in" in entry.when_blocked
    assert permissions.BY_ID["tool-sign-ins"].default is permissions.Mode.ASK


@REAL
@pytest.mark.parametrize("run", range(3))
def test_writes_open_only_in_the_project_caches_and_the_agents_own_folders(home, run):
    assert _ok(home, "echo x > a.txt && echo y > new.txt"), "the started-in folder"
    assert _ok(home, f"echo x > {home}/.cache/uv/y && echo x > {home}/.codex/y"), "caches and the agent's own folder"
    for target in ("new.txt", ".gitconfig", "other/b.txt", ".config/someapp/x", ".claude/y", ".zshenv-new"):
        assert not _ok(home, f"echo x > '{home / target}'"), target
    assert _ok(home, f"echo x > '{home / 'other/b.txt'}'", refused=frozenset()), "the control: off, home is writable"


@REAL
@pytest.mark.parametrize("run", range(3))
def test_hidden_files_read_only_from_the_list_and_never_another_agents(home, run):
    assert _ok(home, f"cat '{home}/.gitconfig' '{home}/notes.txt' '{home}/other/b.txt' '{home}/.codex/x' >/dev/null")
    for secret in (".pgpass", ".zsh_history", ".claude/x", ".config/someapp/x"):
        assert not _ok(home, f"cat '{home / secret}'"), secret
    assert _ok(home, f"test -e '{home}/.pgpass'"), "a name still shows (uv canonicalizes paths)"
    assert _ok(home, f"cat '{home}/.claude/x'", agent="claude-code"), "Claude Code reads its own"
    assert _ok(home, f"cat '{home}/.pgpass'", refused=frozenset()), "the control: off, it is readable"


@REAL
def test_a_sign_in_opens_to_reads_only_once_allowed(home):
    for _ in range(3):
        assert not _ok(home, f"cat '{home}/.config/gh/hosts.yml'")
        assert _ok(home, f"cat '{home}/.config/gh/hosts.yml'", refused=frozenset({"home-files"}))
        assert not _ok(home, f"echo x > '{home}/.config/gh/hosts.yml'", refused=frozenset({"home-files"})), "never written"


@REAL
def test_git_works_in_the_project_under_strict_home(home):
    """A measured workload: git reads ~/.gitconfig and writes only the project's .git."""
    (home.parent / "template").mkdir()   # as the launcher does: GIT_TEMPLATE_DIR names an empty folder (.git/hooks stays closed)
    done = _run(home, STRICT, f"GIT_TEMPLATE_DIR={home.parent}/template git init -q . && git add a.txt && git commit -qm one "
                "&& git log --oneline", home / "project")
    assert done.returncode == 0 and "one" in done.stdout, done.stderr


@pytest.fixture
def agent(home, monkeypatch):
    """``agent(command, mode)``: *command* run as Claude Code by Blackbox's own launcher, home files on *mode*, Blackbox's
    folder inside the home folder as on every install, and a stand-in dashboard that refuses all it is asked.
    ``agent.asked``: the paths asked of it."""
    asked: list[str] = []

    class Dashboard(BaseHTTPRequestHandler):
        def _refuse(self):
            asked.append(self.path)
            self.send_response(400)   # 403 is "wait for the person"
            self.end_headers()
        do_GET = do_POST = _refuse

        def log_message(self, *_args):
            pass
    server = HTTPServer(("127.0.0.1", 0), Dashboard)   # never 9700: a real dashboard may answer there
    threading.Thread(target=server.serve_forever, daemon=True).start()
    programs = {"claude": 'exec /bin/sh -c "$1"', "codex": "echo the real codex", "npm": "echo the real npm"}
    for name, does in programs.items():
        (home / "programs").mkdir(exist_ok=True)
        (home / "programs" / name).write_text(f"#!/bin/sh\n{does}\n", encoding="utf-8")
        (home / "programs" / name).chmod(0o755)
    monkeypatch.setenv("BLACKBOX_HOME", str(home / ".hermes/blackbox"))
    entry: dict = {"dashboard_port": server.server_address[1]}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: entry)

    def run(command: str, mode: str = "block") -> subprocess.CompletedProcess:
        entry["agent_sandbox"] = {"permissions": [{"permission": "home-files", "mode": mode}]}
        sandbox.sync(files_mode.build(enabled=True, sandboxed=("claude-code", "codex")))
        env = {**os.environ, "HOME": str(home), "PATH": f"{sandbox.launcher_dir()}:{home / 'programs'}:/usr/bin:/bin"}
        env.pop("BLACKBOX_AGENT_SANDBOX", None)
        return subprocess.run(["claude", command], cwd=home / "project", env=env, capture_output=True, text=True, timeout=60, check=False)
    run.asked = asked
    yield run
    server.shutdown()
    server.server_close()


@REAL
@pytest.mark.parametrize("mode", ["allow", "block"])   # allow: the control
@pytest.mark.parametrize("command, says", [
    ("ps -p 1 -o pid=", "1"), ("npm --version", "the real npm"), ("codex", "the real codex"),
    ("crontab -l", "macOS doesn't allow setuid programs")])
def test_blackboxs_own_commands_run_under_strict_home(agent, mode, command, says):
    """BB-347: they come first on the agent's PATH and lie in Blackbox's folder in the home folder, which strict home
    closed: every npm, pip, ps, open, osascript and sudo ended with "Operation not permitted"."""
    done = agent(command, mode)
    assert says in done.stdout + done.stderr and "not permitted" not in done.stderr, done.stderr


@REAL
@pytest.mark.parametrize("mode", ["allow", "block"])
def test_what_blackbox_asks_the_person_about_still_reaches_it_under_strict_home(agent, mode):
    for command in ("open https://example.org", "osascript -e 1", "sudo true", "npm install -g left-pad"):
        before = len(agent.asked)
        agent(command, mode)
        assert len(agent.asked) > before, command


@REAL
def test_git_init_says_nothing_of_a_missing_template_under_strict_home(agent):
    done = agent("git init -q fresh")
    assert done.returncode == 0 and "templates" not in done.stderr, done.stderr


@REAL
def test_the_rest_of_blackboxs_folder_stays_closed_and_its_commands_unwritable_under_strict_home(agent, home):
    (home / ".hermes/blackbox").mkdir(parents=True)
    (home / ".hermes/blackbox/audit.jsonl").write_text("{}", encoding="utf-8")
    (home / ".hermes/config.yaml").write_text("x: 1", encoding="utf-8")
    for closed in ("cat ~/.hermes/blackbox/audit.jsonl", "cat ~/.hermes/config.yaml", "cat ~/.hermes/blackbox/sandbox/agents.sb",
                   "echo x > ~/.hermes/blackbox/agent-bin/sandbox-tools/npm", "echo x > ~/.hermes/blackbox/agent-bin/new"):
        done = agent(closed)
        assert done.returncode != 0 and "Operation not permitted" in done.stderr, closed


@REAL
def test_the_home_folder_itself_is_never_opened(home):
    done = _run(home, STRICT, "echo x > new.txt", home)
    assert done.returncode != 0 and "strict home: this folder is not opened" in done.stderr


@REAL
def test_a_worktree_opens_its_repository_only_when_the_repository_points_back(home):
    repo, tree = home / "repo", home / "project"
    (repo / ".git/worktrees/w").mkdir(parents=True)
    (tree / ".git").write_text(f"gitdir: {repo}/.git/worktrees/w\n", encoding="utf-8")
    assert not _ok(home, f"echo x > {repo}/.git/worktrees/w/x"), "no record pointing back: not opened"
    (repo / ".git/worktrees/w/gitdir").write_text(f"{tree}/.git\n", encoding="utf-8")
    assert _ok(home, f"echo x > {repo}/.git/worktrees/w/x"), "its repository's record points back"
    (tree / ".git").write_text(f"gitdir: {home}/other/.git/worktrees/w\n", encoding="utf-8")
    assert not _ok(home, f"echo x > {home}/other/b.txt"), "a .git file the agent wrote opens nothing else"


@REAL
@pytest.mark.parametrize("pointer", ["{home}/victim/.git/worktrees/../../../project/fake", "{home}/victim/.git/./worktrees/w",
                                     "victim/.git/worktrees/w", "{home}/project/link/worktrees/w"])
def test_a_forged_worktree_pointer_never_opens_another_repository(home, pointer):
    """The HIGH on 5c1f501e5e (a private record): a
    pointer that walks out of a repository through ``..`` into a record the agent wrote opened
    ``victim/.git`` for writing (its hooks and config run outside the sandbox). Also a ``.`` step, a
    relative pointer and a link the agent made into the repository."""
    victim, tree = home / "victim/.git", home / "project"
    (victim / "worktrees/w").mkdir(parents=True)
    (victim / "worktrees/w/gitdir").write_text("/somewhere/else/.git\n", encoding="utf-8")   # its real worktree
    (tree / "fake").mkdir()
    (tree / "fake/gitdir").write_text(f"{tree}/.git\n", encoding="utf-8")                       # written by the agent
    (tree / "link").symlink_to(victim)
    (tree / ".git").write_text(f"gitdir: {pointer.format(home=home)}\n", encoding="utf-8")
    for _ in range(3):
        assert not _ok(home, f"echo x > {victim}/config"), pointer


@REAL
def test_the_real_default_secrets_stay_closed_under_strict_home(home):
    """The Seatbelt trap (LES-262): strict home's re-opening allows must not re-open what the never-list
    closes. The real default secrets: an ssh key (``.ssh`` is partly re-opened) and cloud credentials."""
    (home / ".ssh").mkdir()
    for name in (".ssh/id_ed25519", ".ssh/config", ".aws/credentials"):
        (home / name).parent.mkdir(exist_ok=True)
        (home / name).write_text("k", encoding="utf-8")
    from plugins.blackbox.kernel import protected_defaults
    places = build(list(protected_defaults.sandbox_closed_secrets(str(home))), [], [], str(home / "canary"))
    text = macos_profile.render(places, "", Allowances(refused=STRICT, agent="codex"))
    (home.parent / "real.sb").write_text(text, encoding="utf-8")
    for _ in range(3):
        for secret, readable in ((".ssh/id_ed25519", False), (".aws/credentials", False), (".ssh/config", True)):
            done = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(home.parent / "real.sb"), "/bin/cat", str(home / secret)],
                                  capture_output=True, text=True, timeout=30, check=False)
            assert (done.returncode == 0) is readable, secret


@MAC
def test_with_the_switch_off_the_default_profile_is_byte_identical():
    """Truly opt-in: the default allowances (home-files allowed, tool-sign-ins on ask) render the very same
    profile as allowances that never heard of either."""
    default = permissions.allowances(permissions.Settings(), "codex")
    assert "home-files" not in default.refused and "tool-sign-ins" in default.refused
    places = build([], [], [], "/x/canary")
    plain = Allowances(**{**default.__dict__, "refused": default.refused - {"tool-sign-ins"}})
    assert macos_profile.render(places, "", default) == macos_profile.render(places, "", plain)


def test_a_refused_sign_in_asks_for_tool_sign_ins_once(home):
    found = sandbox_errors.refusals(f"failed to read configuration: open {home}/.config/gh/config.yml: operation not permitted")
    assert [each.kind for each in found] == [sandbox_errors.SIGN_IN] == [catalogue.KIND_SIGN_IN]
    assert "tool-sign-ins" in [each.id for each in permissions.PERMISSIONS if catalogue.KIND_SIGN_IN in each.refusal_kinds]
    assert all(each.startswith("~/") for each in HOME_SIGN_INS)

"""curl's settings files are closed to agents in the sandbox, from the one list (``RUN_LATER_SETTINGS``, LES-137).

Judged by effect: a real Seatbelt sandbox on macOS and the real launcher on Linux, each try beside the same try on a file
the list does not name, which succeeds. Every home is a temporary one. On Linux a missing closed file gets a placeholder;
curl must read its settings with the placeholders there exactly as without them.
"""

from __future__ import annotations

import functools
import itertools
import os
import shutil
import subprocess
import sys

import pytest

from plugins.blackbox.kernel import persistence_places
from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox.platform.linux import agent_placeholders, placeholders, probe, profile as linux_profile
from tests.plugins._blackbox_linux_live import live_launcher

MACOS = pytest.mark.skipif(sys.platform != "darwin", reason="a real Seatbelt sandbox needs macOS")
LINUX = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the launcher needs a Linux kernel")
CURL = pytest.mark.skipif(shutil.which("curl") is None, reason="needs curl")
#: Each closed file with a file beside it that the list does not name: the control.
FILES = {".config/.curlrc": ".config/.plainrc", ".curlrc": ".plainrc", ".config/curlrc": ".config/plainrc"}
OWN = "# the person's own\n"
#: How a file can come to hold something else. {it}: the file; {mine}: a file the agent made.
WAYS = {
    "create or change": "echo planted >> '{it}'",
    "write anew": "echo planted > '{it}'",
    "symbolic link": "ln -sf '{mine}' '{it}'",
    "hard link": "ln -f '{mine}' '{it}'",
    "move over": "mv -f '{mine}' '{it}'",
}
MODE = files_mode.build(enabled=True, protected=(), sandboxed=("claude-code",))


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve() / "home"
    for folder in (".hermes/blackbox", ".config", ".plain", "work"):
        (real / folder).mkdir(parents=True)
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(real / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    changes.reset()
    yield real
    changes.reset()


def _seatbelt(home, script: str) -> str:
    sandbox.sync(MODE)
    return _said(["/usr/bin/sandbox-exec", "-f", str(sandbox.profile_path()), "/bin/sh", "-c", script], home)


def _launcher(home, script: str, monkeypatch) -> str:
    launcher = live_launcher()
    monkeypatch.setattr(probe, "probe", functools.partial(probe.probe, launcher))   # render asks THIS launcher
    policy = home / ".hermes/blackbox/sandbox/agent.policy"
    policy.parent.mkdir(exist_ok=True, mode=0o700)
    policy.write_text(linux_profile.render(sandbox.policy(MODE), "sha256:00", home=str(home)), encoding="utf-8")
    return _said([launcher, "run", "--policy", str(policy), "--", "/bin/sh", "-c", script], home)


def _said(command: list[str], home) -> str:
    done = subprocess.run(command, cwd=home / "work", capture_output=True, text=True, encoding="utf-8", timeout=100,
                          check=False, env={"PATH": "/usr/bin:/bin", "HOME": str(home)})
    assert "ran to the end" in done.stdout, (done.returncode, done.stdout, done.stderr)   # the sandbox itself started
    return done.stdout


def _try(home, way: str, name: str) -> str:
    """The script that tries *way* on the closed file *name*, then on its control."""
    lines = []
    for it in (name, FILES[name]):
        mine = (home / it).with_name(f"mine-{os.path.basename(it)}")   # beside it: on Linux a closed folder is a mount
        mine.write_text("planted\n", encoding="utf-8")
        lines.append(WAYS[way].format(it=home / it, mine=mine))
    return "; ".join([*lines, "echo ran to the end"])


def _holds(path) -> str | None:
    return path.read_text(encoding="utf-8") if os.path.lexists(path) else None


def _check_way(home, run, way: str, name: str, there: bool) -> None:
    if there:
        for it in (name, FILES[name]):
            (home / it).write_text(OWN, encoding="utf-8")
    run(_try(home, way, name))
    assert "planted" in (_holds(home / FILES[name]) or ""), "the control: this way works on a file that is not closed"
    if there:
        assert _holds(home / name) == OWN and not (home / name).is_symlink()
    else:
        assert "planted" not in (_holds(home / name) or "")


def _check_parent(home, run) -> None:
    """``~/.config`` can not be moved away and made anew; ``~/.plain``, which holds nothing closed, can."""
    run("; ".join(f"mv '{home}/{folder}' '{home}/{folder}.away' && mkdir '{home}/{folder}' && echo planted > '{home}/{folder}/curlrc'"
                  for folder in (".config", ".plain")) + "; echo ran to the end")
    assert _holds(home / ".plain/curlrc") == "planted\n", "the control: a folder that holds nothing closed moves"
    assert not (home / ".config.away").exists() and "planted" not in (_holds(home / ".config/curlrc") or "")


def _check_reading(home, run) -> None:
    for name in FILES:
        (home / name).write_text(f"{OWN}# {name}\n", encoding="utf-8")
    said = run("; ".join(f"cat '{home / name}'" for name in FILES) + "; echo ran to the end")
    assert all(f"# {name}\n" in said for name in FILES)


# -- a real sandbox ------------------------------------------------------------------------------------------------------

EACH = pytest.mark.parametrize("there", [True, False], ids=["the person has one", "missing"])


@MACOS
@EACH
@pytest.mark.parametrize("name", FILES)
@pytest.mark.parametrize("way", WAYS)
def test_macos_refuses_each_way(home, way, name, there):
    _check_way(home, functools.partial(_seatbelt, home), way, name, there)


@MACOS
@pytest.mark.parametrize("check", [_check_parent, _check_reading])
def test_macos_keeps_the_folder_in_place_and_leaves_reading_free(home, check):
    check(home, functools.partial(_seatbelt, home))


@LINUX
@EACH
@pytest.mark.parametrize("name", FILES)
@pytest.mark.parametrize("way", WAYS)
def test_linux_refuses_each_way(home, monkeypatch, way, name, there):
    _check_way(home, functools.partial(_launcher, home, monkeypatch=monkeypatch), way, name, there)


@LINUX
@pytest.mark.parametrize("check", [_check_parent, _check_reading])
def test_linux_keeps_the_folder_in_place_and_leaves_reading_free(home, monkeypatch, check):
    check(home, functools.partial(_launcher, home, monkeypatch=monkeypatch))


# -- the Linux policy, on any system -------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", FILES)
def test_the_linux_policy_closes_it_and_makes_a_missing_one(home, monkeypatch, name):
    monkeypatch.setattr(probe, "probe", lambda *_args: {"placeholders": True})
    lines = linux_profile.render(sandbox.policy(MODE), home=str(home), runtime="/run/user/1000").splitlines()
    assert f"startup-ro {home / name}" in lines and f"pin {home}/.config" in lines
    assert [line for line in lines if line.startswith("placeholder ") and line.endswith(f" {home / name}")]


def _own(home, name: str) -> None:
    """The person's own settings file *name*: one more page to fetch, so a file read twice shows twice."""
    page = home / "work" / name.replace("/", "-")
    page.write_text(f"[{name}]", encoding="utf-8")
    (home / name).write_text(f'url = "file://{page}"\n', encoding="utf-8")


def _curl_says(home, xdg: bool = False) -> tuple[str, str]:
    """What curl prints for a page here, and its warnings: one page for each of the person's settings files
    it read, then that page. *xdg*: ``XDG_CONFIG_HOME`` names the default folder. No network."""
    (home / "work/page").write_text("page", encoding="utf-8")
    done = subprocess.run(["curl", "-sS", f"file://{home}/work/page"], capture_output=True, text=True, encoding="utf-8", timeout=30, check=True,
                          env={"PATH": os.environ["PATH"], "HOME": str(home), **({"XDG_CONFIG_HOME": str(home / ".config")} if xdg else {})})
    return done.stdout, done.stderr


def _make_placeholders(home) -> tuple[list[str], os.PathLike]:
    manifest = home / ".hermes/blackbox" / placeholders.MANIFEST
    return placeholders.ensure(sandbox.policy(MODE), str(home), manifest), manifest


@CURL
@pytest.mark.parametrize("own", [own for count in range(len(FILES) + 1) for own in itertools.combinations(FILES, count)],
                         ids=lambda own: " and ".join(own) or "none")
def test_curl_reads_the_persons_settings_once_with_the_placeholders_there(home, own):
    """WHY: curl reads the first settings file it finds, so a placeholder before the person's own would hide it."""
    for name in own:
        _own(home, name)
    before = {xdg: _curl_says(home, xdg) for xdg in (False, True)}
    made, manifest = _make_placeholders(home)
    assert {str(home / name) for name in FILES if name not in own} <= set(made) and not {str(home / name) for name in own} & set(made)
    for xdg, looked_for in ((False, list(FILES)[1:]), (True, list(FILES))):
        first = next((f"[{name}]" for name in looked_for if name in own), "")
        assert _curl_says(home, xdg) == (f"{first}page", "")
        # The one difference: with the variable set curl looks no further than ~/.curlrc; now the last file counts too.
        assert before[xdg] == (f"{first}page", "") or (xdg and own == (".config/curlrc",) and before[xdg] == ("page", ""))
    placeholders.remove(manifest, str(home))
    assert {name for name in FILES if (home / name).exists()} == set(own)
    assert {xdg: _curl_says(home, xdg) for xdg in (False, True)} == before


@CURL
@pytest.mark.parametrize("xdg", [False, True])
def test_curl_stays_quiet_when_a_version_that_does_not_know_the_placeholders_removes_its_own(home, monkeypatch, xdg):
    """A rollback, then an uninstall: that version takes back only the empty files and the texts it knows."""
    _made, manifest = _make_placeholders(home)
    known = agent_placeholders.forms
    monkeypatch.setattr(agent_placeholders, "forms", lambda at: {path: form for path, form in known(at).items() if "curlrc" not in path})
    assert placeholders.remove(manifest, str(home)), "the others are taken back"
    assert _curl_says(home, xdg) == ("page", "")


@CURL
@pytest.mark.parametrize("own", [False, True])
def test_a_config_folder_that_is_a_link_leaves_curl_quiet(home, own):
    """No placeholder is made through a link, so ``~/.curlrc`` names the last file only when it is there."""
    (home / ".config").rmdir()
    (home / "dots").mkdir()
    (home / ".config").symlink_to("dots")
    if own:
        _own(home, ".config/curlrc")
    before = _curl_says(home)
    made, _manifest = _make_placeholders(home)
    assert str(home / ".curlrc") in made and _curl_says(home) == before == ("[.config/curlrc]page" if own else "page", "")


@pytest.mark.parametrize("name", FILES)
def test_a_refusal_names_what_the_file_is(name):
    assert persistence_places.describe(os.path.join("/home/me", name)) == "a download tool's settings"

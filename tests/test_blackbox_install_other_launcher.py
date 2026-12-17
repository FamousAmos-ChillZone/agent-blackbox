"""An install where ~/.local/bin already holds a hermes or hermes-acp that is not this checkout's (KI-714).

A teammate's install stopped with "launcher publication failed" (2026-12-17). Hermes's setup skips a
command it does not recognise as this checkout's, counts too few published, and exits 1 — twice, with
nothing about the cause. Now the installer looks at both names before anything is cloned or changed:

* a DEAD one (its program is gone) is set aside, and comes back if the install rolls back;
* a LIVE one of something else is never touched: the install stops, naming the file, its owner and
  the next step;
* a normal Hermes is still handed over to first, as before.

These run the installer's real main(), install record and rollback in a temporary HOME, with Hermes's
real launcher publisher as the setup step. The network, the node and the services are stand-ins.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests.plugins._blackbox_installer_shell import functions_with_callees
from tests.test_blackbox_install_all_or_nothing import RECORD, REPO, TEXT, _isolated_bin, _sandbox, _script

#: main's steps that are not under test: they only say their name.
QUIET = ("banner detect_os check_install_user take_install_lock release_install_lock preflight_disk preflight_memory "
         "preflight_network preflight_store_choice check_git check_python ensure_node "
         "drop_stale_hermes_install_record narrow_checkout_after_setup link_hermes refresh_blackbox_plugin_copy "
         "run_hermes_setup use_running_hermes install_dkg enable_and_configure configure_blackbox_mode "
         "attach_all_agents confirm_plugin_enabled setup_llm sync_ruleset register_boot_service "
         "register_read_front_service start_dashboard register_dashboard_service register_curator_service "
         "register_curate_watch register_lab_tunnel register_key_console offer_system_protection "
         "install_native_notifier next_steps offer_model_connect move_onto_existing_hermes").split()
#: Stand-ins the sandbox script (or this file) defines itself.
PROVIDED = {*QUIET, "step", "ok", "warn", "err", "heading", "sudo_with_tty", "blackbox_dkg_answers",
            "blackbox_has_dkg_state", "blackbox_dkg_control", "blackbox_dkg", "resolve_repo", "install_python_env",
            "verify_install", "install_uses_local_checkout", "blackbox_dashboard_supervisor", "forget_sudo"}

#: Hermes's own publication step (setup-hermes.sh runs the same function and counts its answer).
PUBLISH = """
import sys
from pathlib import Path
from hermes_cli._launchers import WINDOWS_BIN_LAUNCHERS, _publish_conveniences
done = _publish_conveniences(Path(sys.argv[1]).resolve(), Path(sys.argv[2]), WINDOWS_BIN_LAUNCHERS)
sys.exit(0 if len(done) == len(WINDOWS_BIN_LAUNCHERS) else "launcher publication failed")
"""


@pytest.fixture()
def machine(tmp_path: Path) -> dict[str, Path]:
    paths = _sandbox(tmp_path)
    paths["commands"] = paths["home"] / ".local" / "bin"
    return paths


def _executable(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)
    return path


def _launcher(machine: dict[str, Path], name: str, program: Path | str) -> Path:
    """~/.local/bin/<name> as Hermes writes it: one line that runs *program*."""
    return _executable(machine["commands"] / name, f'#!/bin/sh\nexec {shlex.quote(str(program))} "$@"\n')


def _hermes_at(folder: Path, *, blackbox: bool = False, says_where: bool = True) -> Path:
    """A working Hermes in *folder*; returns its program."""
    (folder / "plugins" / "blackbox").mkdir(parents=True, exist_ok=True)
    if blackbox:
        (folder / "plugins" / "blackbox" / "plugin.yaml").write_text("name: blackbox\n", encoding="utf-8")
        _executable(folder / "scripts" / "blackbox-install.sh", "#!/bin/sh\n")
    where = f'echo "Install directory: {folder}"' if says_where else ":"
    for name in ("hermes", "hermes-acp"):
        _executable(folder / ".hermes" / "bin" / name,
                    f'#!/bin/sh\n[ "$1" = --version ] && {{ echo "Hermes Agent v0.22.7"; {where}; exit 0; }}\n'
                    f'echo "RAN $*"\n')
    return folder / ".hermes" / "bin" / "hermes"


def _install(machine: dict[str, Path], *, fails_at_the_end: bool = False, local_checkout: bool = False,
             env: str = "", bash: str = "/bin/bash") -> subprocess.CompletedProcess[str]:
    """main() as `curl … | bash` runs it, or from a clone with *local_checkout*."""
    _isolated_bin(machine["bin"], machine["service_calls"])
    for tool in ("mv", "readlink", "basename", "rmdir", "env", "uname", "shasum", "sha256sum"):
        real = shutil.which(tool, path="/usr/bin:/bin:/usr/sbin:/sbin")
        if real and not (machine["bin"] / tool).exists():
            (machine["bin"] / tool).symlink_to(real)
    quiet = "\n".join(f"{name}() {{ :; }}" for name in QUIET)
    body = f"""
{functions_with_callees(TEXT, ["main"], provided=PROVIDED)}
{RECORD}
{quiet}
BLACKBOX_SETUP_ONLY=false
SKIP_DKG=false
BLACKBOX_DKG_STORE_BACKEND=auto
BLACKBOX_REMOVE_SYSTEM_PROTECTION=false
blackbox_dashboard_supervisor() {{ :; }}
forget_sudo() {{ :; }}
install_uses_local_checkout() {{ return {0 if local_checkout else 1}; }}
resolve_repo() {{
    echo CLONED
    REPO_DIR="$BLACKBOX_INSTALL_ROOT"
    mkdir -p "$REPO_DIR/plugins/blackbox" "$REPO_DIR/.hermes/bin"
    echo "name: blackbox" >"$REPO_DIR/plugins/blackbox/plugin.yaml"
}}
install_python_env() {{
    PYTHONPATH={shlex.quote(str(REPO))} {shlex.quote(sys.executable)} -c {shlex.quote(PUBLISH)} "$REPO_DIR" "$HOME/.local/bin"
}}
verify_install() {{ {'echo "the last check failed"; return 1' if fails_at_the_end else 'echo INSTALLED'}; }}
{env}
BLACKBOX_INSTALLED_CHECKOUT="$(our_installed_hermes_dir || true)"
[ -z "$BLACKBOX_INSTALLED_CHECKOUT" ] || BLACKBOX_INSTALL_ROOT="$BLACKBOX_INSTALLED_CHECKOUT"
main
"""
    script = machine["home"].parent / "install.sh"
    script.write_text(_script(machine, body), encoding="utf-8")
    return subprocess.run([bash, str(script)], capture_output=True, text=True, check=False, timeout=90,
                          cwd=machine["home"])


def _snapshot(folder: Path) -> dict[str, str]:
    """Every entry of *folder*: a link by its target, a file by its text."""
    if not folder.is_dir():
        return {}
    return {p.name: f"-> {os.readlink(p)}" if p.is_symlink() else p.read_text(encoding="utf-8")
            for p in sorted(folder.iterdir())}


def _assert_installed(machine: dict[str, Path], result: subprocess.CompletedProcess[str]) -> None:
    assert result.returncode == 0 and "INSTALLED" in result.stdout, result.stdout + result.stderr
    for name in ("hermes", "hermes-acp"):
        text = (machine["commands"] / name).read_text(encoding="utf-8")
        assert str(machine["root"].resolve() / ".hermes" / "bin" / name) in text


# ── A dead launcher: set aside, the install goes on ─────────────────────────────────────────────

def _deleted_checkout(machine):
    _launcher(machine, "hermes", machine["home"] / "old" / ".hermes" / "bin" / "hermes")
    _launcher(machine, "hermes-acp", machine["home"] / "old" / ".hermes" / "bin" / "hermes-acp")
    return ["hermes", "hermes-acp"]


def _dead_link(machine):
    machine["commands"].mkdir(parents=True)
    (machine["commands"] / "hermes").symlink_to(machine["home"] / "gone" / "venv" / "bin" / "hermes")
    return ["hermes"]


def _only_an_old_acp(machine):
    _launcher(machine, "hermes-acp", machine["home"] / "old" / "venv" / "bin" / "hermes-acp")
    return ["hermes-acp"]


def _deleted_checkout_behind_a_living_python(machine):
    """Earlier Hermes launchers named the store Python, which outlives the checkout it loads."""
    gone = machine["home"] / "old"
    code = f"import sys; sys.path.insert(0, {str(gone)!r}); import hermes_bootstrap"
    _executable(machine["commands"] / "hermes",
                f'#!/bin/sh\nexec {shlex.join([sys.executable, "-I", "-c", code])} "$@"\n')
    return ["hermes"]


def _acp_of_this_very_checkout_in_an_old_form(machine):
    """This checkout's own, but in a form Hermes's setup does not recognise."""
    old = _executable(machine["root"] / "venv" / "bin" / "hermes-acp", "#!/bin/sh\n")
    _launcher(machine, "hermes-acp", old)
    return ["hermes-acp"]


def _acp_that_forwards_to_hermes(machine):
    _executable(machine["commands"] / "hermes-acp",
                f'#!/bin/sh\nunset PYTHONPATH\nexec "{machine["commands"]}/hermes" acp "$@"\n')
    return ["hermes-acp"]


def _link_an_earlier_blackbox_made_into_the_environment_store(machine):
    """KI-400's link; its checkout is gone, so the program is there and answers nothing."""
    old = _executable(machine["hermes"] / "installs" / "0123" / "environments" / "1" / "venv" / "bin" / "hermes",
                      "#!/bin/sh\nexit 1\n")
    machine["commands"].mkdir(parents=True)
    (machine["commands"] / "hermes").symlink_to(old)
    return ["hermes"]


DEAD = [_deleted_checkout, _dead_link, _only_an_old_acp, _deleted_checkout_behind_a_living_python,
        _acp_of_this_very_checkout_in_an_old_form, _acp_that_forwards_to_hermes,
        _link_an_earlier_blackbox_made_into_the_environment_store]


@pytest.mark.parametrize("arrange", DEAD, ids=lambda case: case.__name__.strip("_"))
def test_a_dead_launcher_is_set_aside_and_the_install_finishes(machine, arrange):
    names = arrange(machine)
    before = _snapshot(machine["commands"])

    result = _install(machine)

    _assert_installed(machine, result)
    after = _snapshot(machine["commands"])
    for name in names:
        assert after[f"{name}.before-blackbox"] == before[name]
        assert f"Set aside {machine['commands'] / name}" in result.stdout


@pytest.mark.parametrize("arrange", DEAD, ids=lambda case: case.__name__.strip("_"))
def test_a_rollback_puts_the_set_aside_launcher_back(machine, arrange):
    arrange(machine)
    before = _snapshot(machine["commands"])

    result = _install(machine, fails_at_the_end=True)

    assert result.returncode != 0 and "the last check failed" in result.stdout, result.stdout + result.stderr
    assert _snapshot(machine["commands"]) == before
    assert "Nothing from this install attempt was left behind." in result.stdout


def test_an_earlier_set_aside_file_is_never_overwritten(machine):
    _dead_link(machine)
    earlier = machine["commands"] / "hermes.before-blackbox"
    earlier.write_text("mine\n", encoding="utf-8")

    _assert_installed(machine, _install(machine))

    assert earlier.read_text(encoding="utf-8") == "mine\n"
    assert (machine["commands"] / "hermes.before-blackbox.2").is_symlink()


def test_uninstall_is_told_the_new_command_is_the_installers(machine):
    """The command existed before, but what is there now is this install's: the manifest lists it."""
    _dead_link(machine)
    _assert_installed(machine, _install(machine, env='mkdir -p "$BLACKBOX_HOME"'))

    manifest = (machine["hermes"] / "blackbox" / "install-manifest" / "manifest.tsv").read_text(encoding="utf-8")
    assert f"host\t{machine['commands'] / 'hermes'}\n" in manifest


# ── A live launcher of something else: never touched, the install stops first ───────────────────

def _assert_stopped_before_any_change(machine, result, before):
    assert result.returncode == 1, result.stdout + result.stderr
    assert "CLONED" not in result.stdout and not machine["root"].exists()
    assert _snapshot(machine["commands"]) == before
    assert "launcher publication failed" not in result.stdout + result.stderr


def test_a_link_to_another_hermes_stops_the_install_and_says_what_to_do(machine):
    """Run from a clone, where the existing Hermes is not handed over to."""
    other = machine["home"] / "other-hermes"
    program = _hermes_at(other)
    machine["commands"].mkdir(parents=True)
    link = machine["commands"] / "hermes"
    link.symlink_to(program)
    before = _snapshot(machine["commands"])

    result = _install(machine, local_checkout=True)

    _assert_stopped_before_any_change(machine, result, before)
    assert f"{link} already belongs to the Hermes at {other.resolve()}" in result.stdout
    assert f"{link} plugins install blackbox --yes-deps --enable && {link} blackbox setup" in result.stdout
    assert f"mv {link} {link}.old" in result.stdout


def test_a_live_hermes_acp_alone_stops_the_install(machine):
    other = machine["home"] / "other-hermes"
    _hermes_at(other)
    acp = _launcher(machine, "hermes-acp", other / ".hermes" / "bin" / "hermes-acp")
    before = _snapshot(machine["commands"])

    result = _install(machine)

    _assert_stopped_before_any_change(machine, result, before)
    assert f"{acp} already belongs to the Hermes at {other}" in result.stdout
    assert f"mv {acp} {acp}.old" in result.stdout and "plugins install" not in result.stdout


def test_a_dead_one_beside_a_live_one_is_left_alone_too(machine):
    """Both names are looked at before either is touched."""
    _dead_link(machine)
    _hermes_at(machine["home"] / "other-hermes")
    _launcher(machine, "hermes-acp", machine["home"] / "other-hermes" / ".hermes" / "bin" / "hermes-acp")
    before = _snapshot(machine["commands"])

    _assert_stopped_before_any_change(machine, _install(machine), before)


def test_a_broken_blackbox_checkout_elsewhere_is_named_with_its_own_installer(machine):
    """It does not answer --version, so only the launcher can say which checkout it runs."""
    other = machine["home"] / "projects" / "agent-blackbox"
    _executable(_hermes_at(other, blackbox=True), "#!/bin/sh\nexit 127\n")
    _launcher(machine, "hermes", other / ".hermes" / "bin" / "hermes")
    before = _snapshot(machine["commands"])

    result = _install(machine)

    _assert_stopped_before_any_change(machine, result, before)
    assert f"belongs to the Agent Blackbox checkout at {other}" in result.stdout
    assert f"{other}/scripts/blackbox-install.sh" in result.stdout


def test_a_program_on_a_drive_that_is_not_plugged_in_is_not_called_dead(machine):
    _launcher(machine, "hermes", "/Volumes/blackbox-test-no-such-drive/hermes/.hermes/bin/hermes")
    before = _snapshot(machine["commands"])

    _assert_stopped_before_any_change(machine, _install(machine), before)


@pytest.mark.parametrize("text", [
    "#!/bin/sh\nif [ -x /gone/hermes ]; then\n  exec /gone/hermes \"$@\"\nfi\nexec /bin/echo \"$@\"\n",
    "#!/bin/sh\nexec \"$HOME/my hermes\" \"$@\"\n",
    "#!/usr/bin/env python3\nprint('mine')\n",
    "#!/bin/sh\necho mine\n",
    "#!/bin/sh\nexec '/it'\"'\"'s/hermes' \"$@\"\n",
], ids=["two-programs", "variable", "own-script", "own-shell-script", "quoted-quote"])
def test_a_launcher_that_can_not_be_read_for_certain_counts_as_live(machine, text):
    mine = _executable(machine["commands"] / "hermes", text)
    before = _snapshot(machine["commands"])

    result = _install(machine)

    _assert_stopped_before_any_change(machine, result, before)
    assert f"{mine} is already there, and Blackbox could not tell what it belongs to" in result.stdout


# ── What worked before still works ──────────────────────────────────────────────────────────────

def test_a_clean_machine_installs(machine):
    result = _install(machine)
    _assert_installed(machine, result)
    assert "Set aside" not in result.stdout


def test_a_healthy_rerun_changes_no_command(machine):
    _hermes_at(machine["root"], blackbox=True)
    for name in ("hermes", "hermes-acp"):
        _launcher(machine, name, machine["root"].resolve() / ".hermes" / "bin" / name)
    before = _snapshot(machine["commands"])

    result = _install(machine)

    _assert_installed(machine, result)
    assert _snapshot(machine["commands"]) == before and "Set aside" not in result.stdout


def test_a_checkout_deleted_and_installed_again_at_the_same_place(machine):
    for name in ("hermes", "hermes-acp"):
        _launcher(machine, name, machine["root"].resolve() / ".hermes" / "bin" / name)
    result = _install(machine)
    _assert_installed(machine, result)
    assert "Set aside" not in result.stdout


@pytest.mark.parametrize("elsewhere", [False, True], ids=["its-launcher", "behind-a-dead-launcher"])
def test_a_normal_existing_hermes_is_still_handed_over_to_first(machine, elsewhere):
    """Blackbox goes INTO it: nothing is cloned and no command changes. Also when a dead launcher
    hides it: the working Hermes further along PATH is the one the person has."""
    program = _hermes_at(machine["home"] / "stock-hermes")
    if elsewhere:
        _deleted_checkout(machine)
        (machine["bin"] / "hermes").symlink_to(program)
    else:
        _launcher(machine, "hermes", program)
    before = _snapshot(machine["commands"])

    result = _install(machine, env='PATH="$HOME/.local/bin:$PATH"')

    assert result.returncode == 0, result.stdout + result.stderr
    assert "RAN blackbox setup" in result.stdout and "CLONED" not in result.stdout
    assert _snapshot(machine["commands"]) == before

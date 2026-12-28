"""``blackbox uninstall`` tells a Hermes the person installed from one Blackbox's installer set up (BB-472, BB-471).

The install list holds more than Hermes (a telemetry id, a cache, lines in a shell startup file), and any of it made
uninstall say that Blackbox had set Hermes up. A "yes" then skipped the step that takes the plugin out of the Hermes
that stayed: Blackbox loaded again at its next start and made its files anew. Contracts:

* with the person's own Hermes the question is not asked and nothing says that Blackbox set it up;
* the plugin is taken out of every Hermes home that stays on disk, whatever was answered or asked for;
* with the installer's Hermes the question says what goes with it, only a "yes" (or ``--remove-host``) removes it, and
  ``--yes`` alone never does.

The real command runs, in a temporary home; the services, sudo and Hermes itself are fakes that record.
"""

from __future__ import annotations

import argparse
import dataclasses
from pathlib import Path

import pytest

from plugins.blackbox.setup import uninstall
from plugins.blackbox.setup.platform import macos as platform_macos

BLOCK = "\n# added while Blackbox was installed\nexport ADDED=1\n"
THEIRS = {".hermes/notes.md": "my notes\n", ".hermes/skills/mine/SKILL.md": "my skill\n", ".hermes/sessions/one.json": "{}\n",
          ".zshrc": "alias ll='ls -la'\n"}
WHAT_GOES = "your notes, skills, sessions and settings"


class Machine:
    """A home with Hermes and Blackbox in it, and what an uninstall ran and printed."""

    def __init__(self, home: Path) -> None:
        self.home, self.hermes = home, home / ".hermes"
        self.questions: list[str] = []
        self.plugin_removed: list[str] = []
        self.said = ""

    def write(self, name: str, text: str) -> None:
        (self.home / name).parent.mkdir(parents=True, exist_ok=True)
        (self.home / name).write_text(text, encoding="utf-8")

    def install(self, *listed: str) -> None:
        """Blackbox put into this Hermes by Hermes itself; *listed*: the install list's own lines."""
        for name, text in THEIRS.items():
            self.write(name, text)
        self.write(".hermes/config.yaml", "plugins:\n  enabled:\n    - blackbox\n")
        self.write(".hermes/plugins/.install-metadata.json", '{"blackbox": {}}')
        self.write(".hermes/plugins/blackbox/plugin.yaml", "name: blackbox\n")
        self.write(".config/openui/telemetry.json", "{}")
        self.write(".zshrc", THEIRS[".zshrc"] + BLOCK)
        self.write(".hermes/blackbox/install-manifest/blocks/one", BLOCK)
        rows = [f"host\t{self.home}/{name}" for name in (".config/openui/telemetry.json", *listed)]
        self.write(".hermes/blackbox/install-manifest/manifest.tsv", "\n".join([*rows, f"host-append\t{self.home}/.zshrc\tone"]) + "\n")
        self.write(".hermes/blackbox/install-manifest/installed-at", "")

    def set_up_hermes(self) -> None:
        """The checkout Blackbox's installer runs Hermes from, with the command that leads into it."""
        self.write("agent-blackbox/hermes_cli/__init__.py", "")
        self.write("agent-blackbox/venv/bin/hermes", "#!/bin/sh\n")
        (self.home / ".local" / "bin").mkdir(parents=True)
        (self.home / ".local" / "bin" / "hermes").symlink_to(self.home / "agent-blackbox" / "venv" / "bin" / "hermes")

    def ran(self, command) -> int:
        if list(command)[-3:] == ["plugins", "remove", "blackbox"]:
            home = next(part.split("=", 1)[1] for part in command if part.startswith("HERMES_HOME="))
            assert Path(home).is_dir(), "Hermes was asked to act in a home that is gone"
            self.plugin_removed.append(home)
        return 0

    def theirs_stay(self) -> bool:
        return all((self.home / name).is_file() for name in THEIRS)


@pytest.fixture
def machine(tmp_path, monkeypatch, capsys):
    home = (tmp_path / "user").resolve()
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.delenv("BLACKBOX_DKG_HOME", raising=False)
    monkeypatch.setattr(uninstall, "os_platform", platform_macos)
    made = Machine(home)
    build, execute = uninstall.build_plan, uninstall.execute
    monkeypatch.setattr(uninstall, "build_plan", lambda **asked: dataclasses.replace(
        build(homes=[made.hermes], **asked), system="Darwin", system_helper=None))
    monkeypatch.setattr(uninstall, "execute", lambda plan, **asked: execute(
        plan, run=made.ran, stop_dashboard=lambda port: [], run_as_admin=lambda command: 0, **asked))

    def run(*answers: str, yes: bool = False, remove_host: bool = False) -> Machine:
        left = list(answers)
        monkeypatch.setattr(uninstall.terminal_question, "ask", lambda text: (made.questions.append(text), left.pop(0))[1])
        assert uninstall.cmd_uninstall(argparse.Namespace(purge=True, keep_logs=False, dry_run=False, yes=yes, remove_host=remove_host)) == 0
        made.said = capsys.readouterr().out
        return made

    made.run = run
    return made


# ------------------------------------------------------------------ the person's own Hermes


@pytest.mark.parametrize("answers, asked", [(("y", "y"), {}), (("y", "n"), {}), ((), {"yes": True}), ((), {"yes": True, "remove_host": True})],
                         ids=["yes", "no", "--yes", "--remove-host"])
def test_the_plugin_leaves_the_persons_own_hermes_and_nothing_else_of_theirs_goes(machine, answers, asked):
    machine.install()
    machine.run(*answers, **asked)
    assert machine.plugin_removed == [str(machine.hermes)], "the plugin stayed: Blackbox comes back at the next start"
    assert machine.questions == ([] if asked else ["Remove Blackbox? [y/N] "]), "asked about a Hermes the person installed"
    assert machine.theirs_stay()
    assert "set up the Hermes host" not in machine.said and "installer set up" not in machine.said
    assert "Your Hermes itself" in machine.said


def test_what_the_install_left_beside_the_persons_hermes_is_still_named(machine):
    machine.install()
    machine.run("y")
    assert (machine.home / ".config" / "openui" / "telemetry.json").is_file(), "never removed without being asked for"
    assert "telemetry.json" in machine.said and "export ADDED=1" in machine.said


# ------------------------------------------------------------------ the Hermes the installer set up


def test_the_installers_hermes_goes_on_a_yes_and_the_question_says_what_goes_with_it(machine):
    machine.install("agent-blackbox", ".hermes", ".local/bin/hermes")
    machine.set_up_hermes()
    machine.run("y", "yes")
    question = machine.questions[-1]
    assert "~/.hermes" in question and WHAT_GOES in question and question.endswith("[y/N] ")
    assert not (machine.home / "agent-blackbox").exists() and not machine.hermes.exists()
    assert machine.plugin_removed == [], "a step in a Hermes home that goes whole: failing, it asks the person to finish it there"
    assert (machine.home / ".zshrc").read_text(encoding="utf-8") == THEIRS[".zshrc"]


@pytest.mark.parametrize("answers, asked", [(("y", "n"), {}), (("y", ""), {}), ((), {"yes": True})], ids=["no", "enter", "--yes"])
def test_the_installers_hermes_stays_without_the_plugin_unless_the_answer_is_yes(machine, answers, asked):
    machine.install("agent-blackbox", ".hermes", ".local/bin/hermes")
    machine.set_up_hermes()
    machine.run(*answers, **asked)
    assert machine.plugin_removed == [str(machine.hermes)] and machine.theirs_stay()
    assert (machine.home / "agent-blackbox").is_dir()
    assert "Kept the Hermes host Blackbox's installer set up" in machine.said


def test_a_hermes_home_from_before_stays_without_the_plugin_when_the_installers_hermes_goes(machine):
    """The installer set Hermes up over a ~/.hermes the person had: the home is not on the list, so it stays."""
    machine.install("agent-blackbox", ".local/bin/hermes")
    machine.set_up_hermes()
    machine.run("y", "y")
    assert WHAT_GOES not in machine.questions[-1], "it says a folder goes that stays"
    assert not (machine.home / "agent-blackbox").exists()
    assert machine.plugin_removed == [str(machine.hermes)] and machine.theirs_stay()

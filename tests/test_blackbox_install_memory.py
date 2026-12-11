"""The installer warns on a machine with less memory than the threat-graph node needs (FIX-0623),
and does not set the node up where it can not run (BB-011).

BB-LINUX-036: on a 6 GB Linux machine with no swap the kernel's out-of-memory killer stopped
Blackbox's DKG node during a sync. Owner decision D-17: say 8 GB is needed and warn below it; the
install goes on (the node restarts by itself, agents keep working). The node's memory caps wait for
a measurement on a 6 GB VM.

BB-011 / BBD-015: on 2 GB the node and its store never fit (measured working set during the first
sync about 3.7-4.4 GB): 21-81 out-of-memory kills per machine in 14 h, the machine starved, and
every install or update rolled back. Below the 4 GB floor (the founder's 4 GB minimum, 2026-12-03)
the installer stops before changing anything, unless the person chose an install without the node.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

INSTALLER = Path(__file__).resolve().parents[1] / "scripts" / "blackbox-install.sh"
TEXT = INSTALLER.read_text(encoding="utf-8")


def _function(name: str) -> str:
    start = TEXT.index(f"\n{name}() {{\n") + 1
    return TEXT[start:TEXT.index("\n}\n", start) + 3]


def _assignment(name: str) -> str:
    return next(line for line in TEXT.splitlines() if line.startswith(f"{name}="))


#: What /proc/meminfo's MemTotal reports on the machines the reports came from (the kernel keeps some).
TWO_GB_DROPLET_KB = "2005000"
FOUR_GB_DROPLET_KB = "4005000"


def _preflight(memory_kb: str, *, skip_dkg: bool = False, setup_only: bool = False) -> subprocess.CompletedProcess[str]:
    script = "\n".join([
        'ok() { echo "OK $1"; }', 'warn() { echo "WARN $1"; }', 'step() { echo "STEP $1"; }', 'err() { echo "ERR $1"; }',
        f"SKIP_DKG={str(skip_dkg).lower()}", f"BLACKBOX_SETUP_ONLY={str(setup_only).lower()}",
        _assignment("BLACKBOX_RECOMMENDED_MEMORY_GB"), _assignment("BLACKBOX_MEMORY_WARN_BELOW_KB"),
        _assignment("BLACKBOX_MINIMUM_MEMORY_GB"), _assignment("BLACKBOX_MEMORY_REFUSE_BELOW_KB"),
        _function("preflight_memory"), f'machine_memory_kb() {{ echo "{memory_kb}"; }}', "preflight_memory", "echo DONE"])
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False)


def test_six_gigabytes_is_warned_and_the_install_goes_on():
    done = _preflight(str(6 * 1024 * 1024))
    assert done.returncode == 0 and "WARN Memory: this machine has 6 GB" in done.stdout and "8 GB" in done.stdout
    assert done.stdout.strip().endswith("DONE")


def test_an_eight_gigabyte_machine_passes_quietly_and_an_unreadable_size_is_not_a_warning():
    eight_reported = str(7_900_000)   # what an 8 GB machine's /proc/meminfo reports (the kernel keeps some)
    assert "OK Memory: 8 GB" in _preflight(eight_reported).stdout
    for unreadable in ("", "n/a"):
        assert "WARN" not in _preflight(unreadable).stdout


def test_the_reader_answers_on_this_machine():
    reader = subprocess.run(["bash", "-c", _function("machine_memory_kb") + "\nmachine_memory_kb"], capture_output=True,
                            text=True, timeout=30, check=False)
    assert reader.stdout.strip().isdigit() and int(reader.stdout) > 1024 * 1024


def test_a_two_gigabyte_machine_is_refused_before_anything_changes_and_told_its_way_out():
    refused = _preflight(TWO_GB_DROPLET_KB)
    assert refused.returncode != 0 and "DONE" not in refused.stdout          # BB-011: it never reaches the node setup
    assert "ERR Memory: this machine has 2 GB" in refused.stdout and "at least 4 GB" in refused.stdout
    assert "--skip-dkg" in refused.stdout                                     # the install without the node still works


def test_an_install_without_the_node_is_not_held_by_the_floor_but_setup_only_installs_the_node_and_is():
    chosen = _preflight(TWO_GB_DROPLET_KB, skip_dkg=True)
    assert chosen.returncode == 0 and chosen.stdout.strip().endswith("DONE") and "ERR" not in chosen.stdout
    # Installing into an existing Hermes sets the node up whatever --skip-dkg says: refused, and not told to use it.
    setup = _preflight(TWO_GB_DROPLET_KB, skip_dkg=True, setup_only=True)
    assert setup.returncode != 0 and "DONE" not in setup.stdout and "--skip-dkg" not in setup.stdout


def test_a_four_gigabyte_machine_installs_with_the_eight_gigabyte_warning():
    four = _preflight(FOUR_GB_DROPLET_KB)
    assert four.returncode == 0 and four.stdout.strip().endswith("DONE")
    assert "WARN Memory: this machine has 4 GB" in four.stdout and "ERR" not in four.stdout


#: BB-021: the Windows installer holds the same floor and warning line (its behaviour is driven
#: through pwsh in tests/plugins/test_blackbox_installer_windows.py; this guard needs no pwsh).
WINDOWS_INSTALLER = INSTALLER.with_name("blackbox-install.ps1")


def _product(expression: str) -> int:
    """The value of an installer constant written as whole numbers joined by * and / (left to right)."""
    assert set(expression) <= set("0123456789*/ "), expression
    parts = expression.replace("/", " / ").replace("*", " * ").split()
    value, operator = int(parts[0]), ""
    for part in parts[1:]:
        if part in "*/":
            operator = part
        else:
            value = value * int(part) if operator == "*" else value // int(part)
    return value


def _ps_number(name: str) -> int:
    lines = WINDOWS_INSTALLER.read_text(encoding="utf-8").splitlines()
    return _product(next(line for line in lines if line.startswith(f"${name} = ")).split("=", 1)[1].strip())


def _sh_number(name: str) -> int:
    return _product(_assignment(name).split("=", 1)[1].removeprefix("$((").removesuffix("))"))


def test_the_windows_installer_holds_the_same_memory_floor_and_warning_line():
    assert _ps_number("MinimumMemoryGB") == _sh_number("BLACKBOX_MINIMUM_MEMORY_GB") == 4
    assert _ps_number("MemoryRefuseBelowKB") == _sh_number("BLACKBOX_MEMORY_REFUSE_BELOW_KB")
    assert _ps_number("RecommendedMemoryGB") == _sh_number("BLACKBOX_RECOMMENDED_MEMORY_GB")
    assert _ps_number("MemoryWarnBelowKB") == _sh_number("BLACKBOX_MEMORY_WARN_BELOW_KB")

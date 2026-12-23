"""The installer's one root step, asked through the system's own password dialog when nobody is at a terminal
(DEC-355, superseding DEC-354): the dashboard's Set up runs setup in the background, where sudo can not ask.

The installer runs ``python -m plugins.blackbox.setup.elevate install|uninstall`` in place of ``sudo -n`` (its
``BLACKBOX_ROOT_RUNNER``). Every word of what root runs is decided here, never by the caller. WHY each rule (the
security review of DEC-354): an AI agent running as the person must not raise a real administrator dialog, change
what root runs while the dialog waits, or replay a click.

* **A ticket, once** (:func:`issue`, :func:`run`): the dashboard's Set up writes a single-use ticket in Blackbox's
  home after its asker check (no agent-started browser), bound to the action and to the helper's version and
  checksum from the release manifest, for :data:`TICKET_SECONDS`. A run takes it first by renaming it away, so it is
  used up whatever happens next: a cancelled dialog is never asked again on the same click.
* **Nothing from the caller** (:func:`root_command`): the root script is the installer's own ``helper_as_root_script``
  (read from the installer, one copy). The helper is the file in this module's own download folder, checked against
  the manifest before anyone is asked; root re-checks its own copy. The checksum and version come from the manifest,
  the key folder from ``kernel.system_helper`` and the owner is this process's uid. The variables that name another
  helper (:data:`REFUSED_VARIABLES`) refuse the run.
* **No agent behind it**: an AI agent among this process's parents, an agent's sandbox scope, or parents that can not
  be read refuse the run (``agent_hooks.process_asker``, the rule the browser pairing applies).
* **One dialog at a time**: a lock in Blackbox's home; a second run while one is open is refused, never queued.
* **Audited**: each request leaves one row, ``refused`` (with the reason) or ``asked``, then ``answered`` (the exit).

The dialog is the kernel's (``kernel.admin_prompt.run_fixed``). The password never reaches Blackbox.

Usage::

    elevate.issue("install")                            # the dashboard's Set up, after its asker check
    code, said = elevate.run("install", dialog=admin_prompt.run_fixed,
                             parents=lambda: agent_hooks.process_asker(os.getpid()), env=os.environ)
    python -m plugins.blackbox.setup.elevate install    # what the installer runs (exit code: the root step's)
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import platform
import re
import secrets
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Iterator, Mapping, Optional

from ...kernel import constants, system_helper
from ...kernel.bounded_files import atomic_write, read_small_text

#: What the installer asks root to do.
ACTIONS = ("install", "uninstall")
#: How long a ticket the dashboard wrote stays good: one click's setup reaches its root step well within it.
TICKET_SECONDS = 120
#: The helper's file name in the download folder (and the name root runs it under).
HELPER_NAME = "blackbox-netd"
#: Variables that name another helper, checksum or a downgrade: honoured at a terminal, never on the dialog path.
REFUSED_VARIABLES = ("BLACKBOX_HELPER_PATH", "BLACKBOX_HELPER_SHA256", "BLACKBOX_HELPER_ALLOW_DOWNGRADE")
#: The exit code of a run refused before any dialog (as a shell says "can not execute").
REFUSED = 126
#: The most a ticket file holds (its five short fields).
TICKET_BYTES = 4096
_SCRIPT = re.compile(r"^helper_as_root_script\(\) \{\n    cat <<'ROOT'\n(.*?\n)ROOT\n\}$", re.DOTALL | re.MULTILINE)
_MACHINES = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "x86_64", "amd64": "x86_64"}


@dataclass(frozen=True)
class Release:
    """The helper the release manifest names for this machine: its *version*, *sha256* and *asset* file name."""

    version: str
    sha256: str
    asset: str


@dataclass(frozen=True)
class Ticket:
    """One click's permission for one root step: the *action*, the helper it is for, when it ends, its *nonce*."""

    action: str
    version: str
    sha256: str
    expires: float
    nonce: str


def _folder() -> Path:
    return constants.blackbox_home() / "setup"


def ticket_file() -> Path:
    return _folder() / "root-ticket.json"


def download_folder() -> Path:
    """Where the installer puts the checked helper download for this module (the person's, 0700)."""
    return _folder() / "helper-download"


def _plugin() -> Path:
    return Path(__file__).resolve().parents[2]


def release() -> Release:
    """This machine's helper in ``helper/release-manifest.txt`` (ValueError when the manifest has none)."""
    system = {"Darwin": "darwin", "Linux": "linux"}.get(platform.system(), "")
    asset = f"{HELPER_NAME}-{system}-{_MACHINES.get(platform.machine().lower(), '')}"
    text = (_plugin() / "helper" / "release-manifest.txt").read_text(encoding="utf-8-sig")
    version = re.search(r"^version (\S+)$", text, re.MULTILINE)
    sha = re.search(rf"^([0-9a-f]{{64}})  {re.escape(asset)}$", text, re.MULTILINE)
    if not (version and sha):
        raise ValueError(f"the release manifest names no helper for {asset}")
    return Release(version.group(1), sha.group(1), asset)


def root_script() -> str:
    """The installer's ``helper_as_root_script`` text: the one copy of what root runs."""
    found = _SCRIPT.search((_plugin() / "setup" / "blackbox-install.sh").read_text(encoding="utf-8-sig"))
    if not found:
        raise ValueError("the installer holds no helper_as_root_script")
    return found.group(1)


def issue(action: str) -> Ticket:
    """Write the ticket for one *action* (the dashboard's Set up, after its asker check); replaces an older one."""
    if action not in ACTIONS:
        raise ValueError(f"not an action: {action!r}")
    helper = release()
    ticket = Ticket(action, helper.version, helper.sha256, time.time() + TICKET_SECONDS, secrets.token_hex(16))
    atomic_write(ticket_file(), json.dumps(asdict(ticket)), mode=0o600)
    return ticket


def _take(action: str, helper: Release) -> str:
    """Use the ticket up and say why it does not allow *action* for *helper* ("" when it does)."""
    taken = ticket_file().with_name(f"root-ticket.taken-{os.getpid()}")
    try:
        os.replace(ticket_file(), taken)   # WHY first: a second run, or a retry, finds no ticket
    except OSError:
        return "no ticket from the dashboard's Set up (a click on its page writes one)"
    try:
        data = json.loads(read_small_text(taken, TICKET_BYTES) or "")
    except ValueError:
        data = None
    finally:
        taken.unlink(missing_ok=True)
    if not isinstance(data, dict):
        return "the ticket could not be read"
    wanted = {"action": action, "version": helper.version, "sha256": helper.sha256}
    if any(data.get(key) != value for key, value in wanted.items()):
        return "the ticket is for another step or another helper"
    expires = data.get("expires")
    if not isinstance(expires, (int, float)) or time.time() > expires:
        return "the ticket ran out (click Set up again)"
    return ""


def root_command(action: str, helper: Release) -> list[str]:
    """What root runs for *action*: ``/bin/sh -c <the installer's root script>`` and its fixed arguments."""
    argv = ["/bin/sh", "-c", root_script(), HELPER_NAME, str(download_folder() / HELPER_NAME), helper.sha256, action]
    if action == "install":
        argv += ["--key-for", str(system_helper.user_key_folder()), "--owner", str(os.getuid())]   # windows-footgun: ok -- macOS and Linux only
    return argv


def _download_refusal(helper: Release) -> str:
    path = download_folder() / HELPER_NAME
    try:
        if path.is_symlink() or not path.is_file():
            return "the helper download is missing"
        got = hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return "the helper download could not be read"
    return "" if got == helper.sha256 else "the helper download is not the release's (its checksum differs)"


def _parents_refusal(parents: Callable[[], object]) -> str:
    asker = parents()
    if not getattr(asker, "pid", 0):
        return "Blackbox could not tell which program started this step"
    if getattr(asker, "agent", "") or getattr(asker, "scope", ""):
        return "an AI agent started this step"
    return "" if getattr(asker, "read", False) else "Blackbox could not read which programs started this step"


@contextlib.contextmanager
def _one_dialog() -> Iterator[bool]:
    """Holds the one-dialog lock while the block runs; yields False when another run holds it."""
    import fcntl   # WHY here: POSIX only, and this step runs only on macOS and Linux (a Windows import must not fail)
    path = _folder() / "root-dialog.lock"
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _audit(event: str, **detail: object) -> None:
    from ... import audit   # WHY here: only a real run writes the log
    audit.record(event=f"setup_root_{event}", detail=dict(detail))


def _prompt(action: str, helper: Release) -> str:
    verb = "install" if action == "install" else "remove"
    return (f"Blackbox wants to {verb} its system protection helper v{helper.version} "
            f"(checksum {helper.sha256[:12]}…). Type your password to allow it.")


Dialog = Callable[[list[str], str], tuple[int, str]]


def run(action: str, *, dialog: Optional[Dialog], parents: Callable[[], object],
        env: Mapping[str, str]) -> tuple[int, str]:
    """Run the root step for *action* through *dialog* (see the module doc): ``(exit code, what to say)``."""
    with _one_dialog() as mine:
        if not mine:
            _audit("refused", action=action, reason="already open")
            return REFUSED, "A password window for Blackbox's system protection is already open."
        helper = release()
        why = (_take(action, helper) if action in ACTIONS else f"not an action: {action}") \
            or next((f"{name} names another helper; it is honoured only at a terminal" for name in REFUSED_VARIABLES
                     if env.get(name)), "") \
            or _parents_refusal(parents) or _download_refusal(helper) \
            or ("" if dialog is not None else "this system has no password dialog Blackbox can use")
        if why:
            _audit("refused", action=action, reason=why)
            return REFUSED, f"Nothing was run as administrator: {why}."
        _audit("asked", action=action, version=helper.version, sha256=helper.sha256)
        code, output = dialog(root_command(action, helper), _prompt(action, helper))
        _audit("answered", action=action, exit=code)
        return code, output


__all__ = ["ACTIONS", "HELPER_NAME", "REFUSED", "REFUSED_VARIABLES", "TICKET_SECONDS", "Release", "Ticket",
           "download_folder", "issue", "release", "root_command", "root_script", "run", "ticket_file"]
